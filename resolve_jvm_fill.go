package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Where Maven artifacts are fetched from, in order. Google's mirror of Maven Central comes first so the scan jobs don't
// load Maven Central itself (it rate-limits by IP); Central is the fallback, skipped for an hour after it answers 429;
// Google's Maven repository holds the Android artifacts (androidx, com.android, Firebase, Play services).
var (
	mavenMirror = "https://maven-central.storage-download.googleapis.com/maven2/"
	googleMaven = "https://dl.google.com/android/maven2/"
)

var googleGroups = []string{"androidx.", "com.android.", "com.google.android.", "com.google.firebase", "com.google.gms",
	"com.google.mlkit", "com.google.ar.", "com.crashlytics.", "com.google.testing.platform", "android.arch."}

func mavenRepos(group string) []string {
	var out []string
	for _, p := range googleGroups {
		if strings.HasPrefix(group+".", p) || strings.HasPrefix(group, p) {
			out = append(out, googleMaven)
			break
		}
	}
	return append(out, mavenMirror, mavenBase)
}

var errNotFound = errors.New("not found")

// mvnMissing: paths no Maven repository has (an artifact that only lived on JCenter, or a company's own). A tree whose
// direct dependency is missing is still resolved; that dependency can't be checked, so it is reported as unchecked.
var mvnMissing sync.Map

func mvnPomMissing(ga, v string) bool {
	g, a, _ := strings.Cut(ga, ":")
	_, m := mvnMissing.Load(strings.ReplaceAll(g, ".", "/") + "/" + a + "/" + v + "/" + a + "-" + v + ".pom")
	return m
}

// missFile marks a URL that answered 404, so the jobs don't ask again for a week.
func missFile(url string) string {
	d := cacheDir()
	if d == "" {
		return ""
	}
	h := sha256.Sum256([]byte(url))
	return filepath.Join(d, "registry-miss", hex.EncodeToString(h[:1]), hex.EncodeToString(h[:]))
}

const centralBackoff = time.Hour

func centralPaused() bool {
	d := cacheDir()
	if d == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(d, "central-429"))
	return err == nil && time.Since(st.ModTime()) < centralBackoff
}

func pauseCentral() {
	if d := cacheDir(); d != "" {
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "central-429"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)
	}
}

// mvnGet fetches a path under the Maven repositories (a POM or maven-metadata.xml), first repository that has it.
func mvnGet(group, path string, immutable bool) ([]byte, error) {
	missing := true // every repository answered 404 (or did before): the artifact is in none of them
	defer func() {
		if missing {
			mvnMissing.Store(path, true)
		}
	}()
	for _, base := range mavenRepos(group) {
		if base == "" {
			continue
		}
		central := base == mavenBase
		if central && centralPaused() {
			continue // the mirror carries everything Central does, so a 404 there already says "missing"
		}
		url := base + path
		mf := missFile(url)
		if mf != "" {
			if st, err := os.Stat(mf); err == nil && time.Since(st.ModTime()) < 7*24*time.Hour {
				continue
			}
		}
		b, err := fetchCachedOnce(url, immutable)
		if err == nil {
			missing = false
			return b, nil
		}
		msg := err.Error()
		if !strings.Contains(msg, "404") {
			missing = false
		}
		switch {
		case strings.Contains(msg, "429"):
			if central {
				pauseCentral()
			}
		case strings.Contains(msg, "404") && mf != "":
			os.MkdirAll(filepath.Dir(mf), 0o755)
			os.WriteFile(mf, nil, 0o644)
		}
	}
	return nil, errNotFound
}

// fetchCachedOnce is fetchCached without its retries on 429: a rate-limited repository is passed over, not hammered.
func fetchCachedOnce(url string, immutable bool) ([]byte, error) {
	noRetry429.Store(url, true)
	defer noRetry429.Delete(url)
	return fetchCached(url, immutable)
}

var noRetry429 sync.Map

func (s *Scanner) setMvnProp(k, v string) {
	if k == "" || v == "" {
		return
	}
	if s.mvnProps == nil {
		s.mvnProps = map[string]string{}
	}
	if _, set := s.mvnProps[k]; !set {
		s.mvnProps[k] = v
	}
}

var gradleRef = regexp.MustCompile(`\$\{([^}]+)\}|\$([A-Za-z_]\w*)`)

// mvnInterpolate replaces ${x}, $x, ${versions.x}, ${rootProject.ext.x}, ${libs.versions.x.get()} with the
// properties found in the repo (and in imported BOMs and parents).
func (s *Scanner) mvnInterpolate(v string) string {
	for i := 0; i < 5 && strings.Contains(v, "$"); i++ {
		v = gradleRef.ReplaceAllStringFunc(v, func(m string) string {
			k := strings.TrimSuffix(strings.TrimSuffix(strings.Trim(m, "${}"), ".get()"), ".get")
			if r, ok := s.mvnProps[k]; ok {
				return r
			}
			if i := strings.LastIndex(k, "."); i >= 0 {
				if r, ok := s.mvnProps[k[i+1:]]; ok {
					return r
				}
			}
			return m
		})
	}
	return strings.TrimSpace(v)
}

// prepareMaven applies the BOMs and registry parents the repo imports: their managed versions and properties fill in
// what the repo's own files leave out (the repo's own settings win). A parent that is one of the repo's own modules
// is skipped: its settings were read from the repo.
func (s *Scanner) prepareMaven() {
	s.harvestGradleVars()
	seen := map[string]bool{}
	for i := 0; i < len(s.mvnBoms); i++ {
		b := s.mvnBoms[i]
		b[2] = s.mvnInterpolate(b[2])
		key := b[0] + ":" + b[1]
		if seen[key] || !mvnExact(b[2]) {
			continue
		}
		seen[key] = true
		if d := s.deps["maven\x00"+normName("maven", key)]; d != nil && d.Visibility == "private" {
			continue
		}
		e := mvnEffectivePom(b[0], b[1], b[2], 0)
		if e == nil {
			resolveDebug("maven", "bom or parent not found", key, b[2], "")
			continue
		}
		if s.mvnManaged == nil {
			s.mvnManaged = map[string]string{}
		}
		for k, v := range e.managed {
			if _, set := s.mvnManaged[k]; !set && mvnExact(v) {
				s.mvnManaged[k] = v
			}
		}
		for k, v := range e.props {
			s.setMvnProp(k, v)
		}
	}
}

// mvnFill turns a declared version into one the resolver can fetch: properties interpolated, a missing version taken
// from dependencyManagement / BOMs, and dynamic versions ("1.+", "+", "latest.release", "[1.0,2.0)") picked from the
// artifact's maven-metadata.xml as Gradle and Maven would (the highest matching release).
func (s *Scanner) mvnFill(ga, v string) string {
	v, _, _ = strings.Cut(s.mvnInterpolate(v), "@")
	if v == "" || strings.Contains(v, "$") {
		if m := s.mvnManaged[ga]; m != "" {
			v = m
		}
	}
	if v == "" {
		// No version anywhere the scan can read (a plugin or a BOM it can't see sets it): the latest release, as
		// the resolver does for an open range. Approximate, like the rest of the tree.
		v = mvnDynamic(ga, "latest.release")
		resolveDebug("maven", "no version declared; latest release used", ga, v, "")
		return v
	}
	if mvnExact(v) && !strings.HasSuffix(v, "+") && !strings.HasPrefix(v, "latest.") {
		return v
	}
	if v == "" || strings.Contains(v, "$") {
		return ""
	}
	return mvnDynamic(ga, v)
}

type mvnMetadata struct {
	Versions []string `xml:"versioning>versions>version"`
	Release  string   `xml:"versioning>release"`
}

func mvnMetaPath(ga string) string {
	g, a, _ := strings.Cut(ga, ":")
	return strings.ReplaceAll(g, ".", "/") + "/" + a + "/maven-metadata.xml"
}

func mvnDynamic(ga, spec string) string {
	g, _, _ := strings.Cut(ga, ":")
	b, err := mvnGet(g, mvnMetaPath(ga), false)
	if err != nil {
		return ""
	}
	var md mvnMetadata
	if xmlUnmarshal(b, &md) != nil {
		return ""
	}
	match := func(v string) bool { return true }
	switch {
	case spec == "+" || spec == "latest.release" || spec == "latest.integration":
	case strings.HasSuffix(spec, "+"):
		p := strings.TrimSuffix(spec, "+")
		match = func(v string) bool { return strings.HasPrefix(v, p) }
	case strings.HasPrefix(spec, "[") || strings.HasPrefix(spec, "("):
		lo, hi, ok := strings.Cut(strings.Trim(spec, "[]()"), ",")
		if !ok { // [1.2.3]: exactly that version
			return strings.TrimSpace(lo)
		}
		lo, hi = strings.TrimSpace(lo), strings.TrimSpace(hi)
		loIn, hiIn := spec[0] == '[', spec[len(spec)-1] == ']'
		match = func(v string) bool {
			if lo != "" {
				if c := compareVersions(v, lo); c < 0 || c == 0 && !loIn {
					return false
				}
			}
			if hi != "" {
				if c := compareVersions(v, hi); c > 0 || c == 0 && !hiIn {
					return false
				}
			}
			return true
		}
	default:
		return ""
	}
	best := ""
	for _, v := range md.Versions {
		if mvnPrerelease(v) || !match(v) {
			continue
		}
		if best == "" || compareVersions(v, best) > 0 {
			best = v
		}
	}
	return best
}

var mvnPre = regexp.MustCompile(`(?i)(alpha|beta|rc|cr|milestone|snapshot|preview|ea|dev)[.\-]?\d*$|[.\-]m\d+$`)

func mvnPrerelease(v string) bool { return mvnPre.MatchString(v) }

// xmlUnmarshal is xml.Unmarshal that also reads POMs and nuspecs declared as ISO-8859-1 / windows-1252 (common in
// older Maven artifacts); other declared charsets are read as UTF-8.
func xmlUnmarshal(b []byte, v any) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(charset string, r io.Reader) (io.Reader, error) {
		switch strings.ToLower(charset) {
		case "iso-8859-1", "latin1", "latin-1", "windows-1252", "cp1252", "us-ascii", "ascii":
			raw, err := io.ReadAll(r)
			if err != nil {
				return nil, err
			}
			out := make([]rune, len(raw))
			for i, c := range raw {
				out[i] = rune(c)
			}
			return strings.NewReader(string(out)), nil
		}
		return r, nil
	}
	return d.Decode(v)
}

var gradleGroupDecl = regexp.MustCompile(`(?m)^\s*(?:allprojects\s*\{\s*)?group\s*=\s*["']([\w.\-]+)["']`)

// harvestGradleVars reads version variables kept outside build.gradle: shared scripts applied with `apply from`
// (gradle/dependencies.gradle, versions.gradle) and buildSrc constants (const val okhttp = "4.12.0"). It also
// records the projects' own groups: a versionless dependency in one of them is a module of this build.
func (s *Scanner) harvestGradleVars() {
	filepath.WalkDir(s.Root, func(p string, e os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.IsDir() {
			if p != s.Root && (skipDirs[e.Name()] || strings.HasPrefix(e.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		n := e.Name()
		inBuildSrc := strings.Contains(filepath.ToSlash(p), "/buildSrc/")
		if !(strings.HasSuffix(n, ".gradle") || strings.HasSuffix(n, ".gradle.kts") ||
			inBuildSrc && (strings.HasSuffix(n, ".kt") || strings.HasSuffix(n, ".kts") || strings.HasSuffix(n, ".groovy"))) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > 1<<20 {
			return nil
		}
		for _, m := range gradleVarDecl.FindAllStringSubmatch(string(b), -1) {
			if m[1] != "" {
				s.setMvnProp(m[1], m[2])
			} else {
				s.setMvnProp(m[3], m[4])
			}
		}
		for _, m := range gradleGroupDecl.FindAllStringSubmatch(string(b), -1) {
			if strings.Count(m[1], ".") >= 1 {
				if s.gradleGroups == nil {
					s.gradleGroups = map[string]bool{}
				}
				s.gradleGroups[m[1]] = true
			}
		}
		return nil
	})
}

// gradleOwnModule: a dependency with no version in one of this build's own groups is one of its modules.
func (s *Scanner) gradleOwnModule(ga, v string) bool {
	g, _, _ := strings.Cut(ga, ":")
	return v == "" && s.gradleGroups[g]
}
