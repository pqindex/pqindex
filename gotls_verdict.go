package main

import (
	"path/filepath"
	"sort"
	"strings"
)

// The go-stdlib row from the modules, main packages and settings goTLSFile and goTLSEnvFile found (gotls.go).

func goAtLeast124(v string) bool { return v != "" && !belowSince(strings.TrimPrefix(v, "go"), "1.24") }

// goBuild is one program's TLS key exchange under one build configuration, with the setting that decided it.
type goBuild struct {
	on  bool
	why TLSSetting
}

// goDefaults applies a module's (or workspace's) go line and godebug lines, in Go's order: default= first, then the
// tlsmlkem key itself.
func goDefaults(m goModuleInfo) goBuild {
	b := goBuild{why: TLSSetting{File: m.rel, Line: m.gm.GoLine}}
	if m.gm.Go == "" {
		b.why.Line, b.why.What = 1, "no go line (Go then assumes 1.16)"
	} else {
		b.on, b.why.What = goAtLeast124(m.gm.Go), "go "+m.gm.Go
	}
	for _, key := range []string{"default", "tlsmlkem"} {
		for _, d := range m.gm.Godebug {
			if d.Key != key {
				continue
			}
			on := d.Value == "1"
			if key == "default" {
				on = goAtLeast124(d.Value)
			}
			b = goBuild{on: on, why: TLSSetting{File: m.rel, Line: d.Line, What: "godebug " + d.Key + "=" + d.Value}}
		}
	}
	return b
}

// programBuilds resolves tlsmlkem for one program under module (or workspace) g as cmd/go merges GODEBUG: the godebug
// lines, then the program's //go:debug lines for the same key; a tlsmlkem= key from either beats a default= from
// either, and default= beats the go line. Conflicting //go:debug values for a key give one build each.
func programBuilds(g goModuleInfo, debugs []goDebugHit, dir string) []goBuild {
	values := func(key string) []*goDebugHit {
		var out []*goDebugHit
		seen := map[string]bool{}
		for i := range debugs {
			if d := &debugs[i]; d.dir == dir && d.key == key && !seen[d.value] {
				seen[d.value] = true
				out = append(out, d)
			}
		}
		if out == nil {
			out = []*goDebugHit{nil}
		}
		return out
	}
	module := func(key string) (goSetting, bool) {
		var found goSetting
		ok := false
		for _, d := range g.gm.Godebug {
			if d.Key == key {
				found, ok = d, true
			}
		}
		return found, ok
	}
	var out []goBuild
	for _, key := range values("tlsmlkem") {
		for _, def := range values("default") {
			b := goDefaults(goModuleInfo{dir: g.dir, rel: g.rel, gm: &goMod{Go: g.gm.Go, GoLine: g.gm.GoLine}}) // the go line
			if d, ok := module("default"); ok {
				b = goBuild{on: goAtLeast124(d.Value), why: TLSSetting{File: g.rel, Line: d.Line, What: "godebug default=" + d.Value}}
			}
			if def != nil {
				b = goBuild{on: goAtLeast124(def.value), why: def.at}
			}
			if d, ok := module("tlsmlkem"); ok {
				b = goBuild{on: d.Value == "1", why: TLSSetting{File: g.rel, Line: d.Line, What: "godebug tlsmlkem=" + d.Value}}
			}
			if key != nil {
				b = goBuild{on: key.value == "1", why: key.at}
			}
			out = append(out, b)
		}
	}
	return out
}

func within(dir, parent string) bool {
	return dir == parent || strings.HasPrefix(dir, parent+string(filepath.Separator))
}

// workspaceOf is the innermost go.work whose use directives list the module m. A go.work governs only the modules
// it lists: one in a folder beneath it that it does not list builds on its own go line.
func workspaceOf(works []goModuleInfo, m goModuleInfo) (goModuleInfo, bool) {
	best, found := goModuleInfo{}, false
	for _, w := range works {
		if !within(m.dir, w.dir) || (found && len(w.dir) <= len(best.dir)) {
			continue
		}
		for _, u := range w.gm.Uses {
			if filepath.Clean(filepath.Join(w.dir, filepath.FromSlash(u))) == m.dir {
				best, found = w, true
				break
			}
		}
	}
	return best, found
}

// effectiveGo is the go line a build of module m runs under: its workspace's when one lists it, else its own.
func effectiveGo(works []goModuleInfo, m goModuleInfo) string {
	if w, ok := workspaceOf(works, m); ok {
		return w.gm.Go
	}
	return m.gm.Go
}

// owner is the innermost module or workspace holding dir.
func owner(mods []goModuleInfo, dir string) (goModuleInfo, bool) {
	best, found := goModuleInfo{}, false
	for _, m := range mods {
		if within(dir, m.dir) && (!found || len(m.dir) > len(best.dir)) {
			best, found = m, true
		}
	}
	return best, found
}

// finishGoTLS decides the go-stdlib row once every go.mod and Go file has been read, and adds it.
func (s *Scanner) finishGoTLS() {
	t := &s.goTLS
	var mods, works []goModuleInfo
	for _, m := range s.goModules {
		if strings.HasSuffix(m.rel, "go.work") {
			works = append(works, m)
		} else {
			mods = append(mods, m)
		}
	}
	if len(mods) == 0 {
		return
	}
	var progDirs []string
	for dir := range t.mains {
		if _, ok := owner(mods, dir); ok {
			progDirs = append(progDirs, dir)
		}
	}
	sort.Strings(progDirs)
	v := &goTLSVerdict{}
	var off, rsa, check []TLSSetting
	seen := map[string]bool{}
	addOnce := func(list *[]TLSSetting, x TLSSetting) {
		k := x.File + ":" + itoa(x.Line) + ":" + x.What
		if !seen[k] {
			seen[k] = true
			*list = append(*list, x)
		}
	}
	versionOnly := true           // every off program is off by its go line alone
	progGo := map[string]string{} // program directory → the go line its build runs under
	// governing is the file whose go line decides module m's build: its workspace's go.work, or its own go.mod.
	governing := func(m goModuleInfo) goModuleInfo {
		if w, ok := workspaceOf(works, m); ok {
			return w
		}
		return m
	}
	for _, dir := range progDirs {
		m, _ := owner(mods, dir)
		progGo[dir] = effectiveGo(works, m)
		if m.gm.Go != "" {
			v.versions = append(v.versions, m.gm.Go)
		}
		if v.manifest == "" {
			v.manifest = m.rel
		}
		configs := []goModuleInfo{m}
		if w, ok := workspaceOf(works, m); ok {
			configs = append(configs, w) // a workspace build uses go.work's go line and godebug instead
		}
		// Each module or workspace build, under each set of the program's //go:debug values (two values for one key
		// only compile under different build constraints, so each is its own build).
		var builds []goBuild
		var base []goModuleInfo // each build's module or workspace, before the program's and the environment's overrides
		for _, g := range configs {
			for _, b := range programBuilds(g, t.debugs, dir) {
				base = append(base, g)
				builds = append(builds, b)
			}
		}
		for i := range builds {
			if len(t.envOff) > 0 {
				builds[i] = goBuild{on: false, why: t.envOff[0]}
			} else if len(t.envOn) > 0 && len(progDirs) == 1 {
				builds[i] = goBuild{on: true, why: t.envOn[0]}
			}
		}
		for i, b := range builds {
			if b.on {
				continue
			}
			// A setting that turns it off can hide an old go line under it: removing the setting alone would not
			// help, so the line is cited too.
			if under := goDefaults(base[i]); !under.on && under.why != b.why {
				under.why.Kind = "off"
				if under.why.Match == "" {
					under.why.Match = under.why.What
				}
				addOnce(&off, under.why)
			}
			b.why.Kind = "off"
			if !strings.HasPrefix(b.why.What, "go ") && !strings.HasPrefix(b.why.What, "no go line") {
				versionOnly = false
			}
			if b.why.Match == "" && b.why.What != "" {
				b.why.Match = b.why.What
			}
			addOnce(&off, b.why)
		}
	}
	for _, x := range t.envOff {
		versionOnly = false
		addOnce(&off, x) // every place it is set, not only the first
	}
	if len(t.envOn) > 0 && len(progDirs) > 1 && len(off) > 0 {
		for _, x := range t.envOn {
			x.Kind, x.What = "check", "GODEBUG tlsmlkem=1 that can't be tied to one of the repo's programs; check which it reaches"
			addOnce(&check, x)
		}
	}
	for _, x := range t.code {
		switch x.Kind {
		case "off":
			versionOnly = false
			addOnce(&off, x)
		case "rsa":
			addOnce(&rsa, x)
		default:
			addOnce(&check, x)
		}
	}
	// Go 1.27 removed tlsrsakex: under a go line of 1.27 or later, tlsrsakex=1 does nothing.
	rsaGone := func(goLine string) bool { return goAtLeast(goLine, goRSAKexRemoved) }
	envRSALive := len(progDirs) == 0
	for _, dir := range progDirs {
		if !rsaGone(progGo[dir]) {
			envRSALive = true
		}
	}
	if envRSALive {
		for _, x := range t.envRSA {
			addOnce(&rsa, x)
		}
	}
	for _, d := range t.debugs {
		if d.key == "tlsrsakex" && d.value == "1" && !rsaGone(progGo[d.dir]) {
			x := d.at
			x.Kind = "rsa"
			addOnce(&rsa, x)
		}
	}
	for _, m := range mods {
		for _, d := range m.gm.Godebug {
			if d.Key == "tlsrsakex" && d.Value == "1" && !rsaGone(effectiveGo(works, m)) {
				addOnce(&rsa, TLSSetting{File: m.rel, Line: d.Line, Kind: "rsa", What: "godebug tlsrsakex=1"})
			}
		}
	}

	// A go line above the release these checks were verified against may run under defaults a later Go changed.
	deciding := []goModuleInfo{}
	for _, dir := range progDirs {
		m, _ := owner(mods, dir)
		deciding = append(deciding, governing(m))
	}
	if len(progDirs) == 0 {
		deciding = mods
	}
	for _, g := range deciding {
		if goAtLeast(g.gm.Go, nextRelease(goTLSVerifiedThrough)) {
			addOnce(&check, TLSSetting{File: g.rel, Line: g.gm.GoLine, Kind: "check", Match: "go " + g.gm.Go,
				What: "go line above " + goTLSVerifiedThrough + ", the latest Go these checks were verified against; check that release's GODEBUG changes"})
		}
	}
	library := len(progDirs) == 0
	if library {
		for _, m := range mods {
			if m.gm.Go != "" {
				v.versions = append(v.versions, m.gm.Go)
			}
		}
		v.manifest = mods[0].rel
	}
	switch {
	case len(off) > 0:
		v.status = "vulnerable"
		v.cause = "setting"
		if versionOnly {
			v.cause = "version"
		}
	case library:
		v.cause = "library"
	}
	v.reason = goTLSReason(v, off, mods, library)
	if n := len(rsa); n > 0 {
		v.reason += "; TLS 1.2 RSA key exchange turned on in " + itoa(n) + " place" + plural(n) + " (TLS 1.3 peers still get ML-KEM)"
	}
	if n := len(check); n > 0 {
		v.reason += "; " + itoa(n) + " setting" + plural(n) + " to check by hand"
	}
	// Nothing off is only "not affected" on what the check read: an unread file or a setting to check by hand
	// leaves it unproven. An exposure found stands whatever else is unread.
	switch {
	case len(off) > 0:
	case len(t.unread) > 0:
		v.confirm = "unchecked"
		n := len(t.unread)
		v.reason += "; " + itoa(n) + " Go or GODEBUG file" + plural(n) + " could not be read (" + t.unread[0] + "), so nothing found is not proof"
	case len(check) > 0:
		v.confirm = "unconfirmed"
	}
	v.settings = append(append(append([]TLSSetting{}, off...), rsa...), check...)
	for i := range v.settings {
		v.settings[i] = withRule(v.settings[i])
	}
	if v.settings == nil {
		v.settings = []TLSSetting{}
	}
	t.verdict = v
	d := Dep{Ecosystem: "go", Name: "go-stdlib", Direct: true, exact: true, Manifest: v.manifest}
	if len(v.versions) == 0 {
		s.add(d)
		return
	}
	for _, ver := range v.versions {
		d.Version = ver
		s.add(d)
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func goTLSReason(v *goTLSVerdict, off []TLSSetting, mods []goModuleInfo, library bool) string {
	cite := func(x TLSSetting) string { return x.File + ":" + itoa(x.Line) }
	more := func(n int) string {
		if n > 1 {
			return " (+" + itoa(n-1) + " more)"
		}
		return ""
	}
	switch v.cause {
	case "setting":
		for _, x := range off {
			if !strings.HasPrefix(x.What, "go ") && !strings.HasPrefix(x.What, "no go line") {
				return x.What + " (" + cite(x) + ") keeps TLS key exchange classical whatever the Go version" + more(len(off))
			}
		}
	case "version":
		x := off[0]
		r := "Go " + strings.TrimPrefix(x.What, "go ") + " (go line in " + x.File + "): classical TLS key exchange; hybrid by default from 1.24"
		if strings.HasPrefix(x.What, "no go line") {
			r = x.File + " has no go line, so Go applies 1.16 defaults: classical TLS key exchange"
		}
		for _, m := range mods {
			if m.rel == x.File && goAtLeast124(m.gm.Toolchain) {
				r += ". The toolchain line (" + m.gm.Toolchain + ") doesn't change this: the go line sets the defaults"
			}
		}
		return r + more(len(off))
	case "library":
		low := ""
		for _, ver := range v.versions {
			if low == "" || compareVersions(ver, low) < 0 {
				low = ver
			}
		}
		if goAtLeast124(low) {
			return "library (no main package) requiring Go " + low + ": programs that import it must declare 1.24 or later, so they get hybrid TLS key exchange by default"
		}
		return "library (no main package): the program that imports it sets the TLS defaults; programs with a go line of 1.24 or later get hybrid key exchange"
	}
	low := ""
	for _, ver := range v.versions {
		if low == "" || compareVersions(ver, low) < 0 {
			low = ver
		}
	}
	return "Go " + low + " (" + v.manifest + "): hybrid TLS key exchange by default; certificates stay classical"
}

// applyGoTLS puts the verdict on the go-stdlib row the catalogue produced.
func (s *Scanner) applyGoTLS(rp *ReportPackage) {
	v := s.goTLS.verdict
	if v == nil {
		return
	}
	if v.status != "" {
		rp.Status = v.status
	} else if e := s.Catalog.Lookup("go", "go-stdlib"); e != nil {
		// Nothing keeps it off: a godebug re-enable under an old go line, or a library whose own go line doesn't decide.
		rp.Status, _ = catalogStatus(e, "")
	}
	rp.Cause, rp.Settings = v.cause, v.settings
	rp.Confirm = v.confirm
	rp.reason, rp.Reason = v.reason, v.reason
	if v.manifest != "" {
		rp.Manifest = v.manifest
	}
}
