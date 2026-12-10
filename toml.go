package main

import (
	"bufio"
	"os"
	"strings"
)

// A deliberately small TOML reader: enough for pyproject.toml, poetry.lock, Cargo.toml and Cargo.lock.
// Values are kept raw; tomlString / tomlArray / tomlInline interpret them.

type tomlTable struct {
	Name  string
	Array bool
	KV    map[string]string
	Keys  []string
}

func readTOML(file string) ([]*tomlTable, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	root := &tomlTable{KV: map[string]string{}}
	tables := []*tomlTable{root}
	cur := root
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	var pendKey, pendVal string
	pending := false
	for sc.Scan() {
		line := stripTOMLComment(sc.Text())
		if pending {
			pendVal += " " + strings.TrimSpace(line)
			if balanced(pendVal) {
				cur.set(pendKey, pendVal)
				pending = false
			}
			continue
		}
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "[[") && strings.HasSuffix(t, "]]") {
			cur = &tomlTable{Name: tomlKey(t[2 : len(t)-2]), Array: true, KV: map[string]string{}}
			tables = append(tables, cur)
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && !strings.Contains(t, "=") {
			cur = &tomlTable{Name: tomlKey(t[1 : len(t)-1]), KV: map[string]string{}}
			tables = append(tables, cur)
			continue
		}
		eq := indexOutsideQuotes(t, '=')
		if eq < 0 {
			continue
		}
		k := tomlKey(t[:eq])
		v := strings.TrimSpace(t[eq+1:])
		if !balanced(v) {
			pendKey, pendVal, pending = k, v, true
			continue
		}
		cur.set(k, v)
	}
	return tables, sc.Err()
}

func (t *tomlTable) set(k, v string) {
	if _, ok := t.KV[k]; !ok {
		t.Keys = append(t.Keys, k)
	}
	t.KV[k] = v
}

// tomlKey normalises a (possibly dotted, possibly quoted) key or table name.
func tomlKey(s string) string {
	parts := splitTop(strings.TrimSpace(s), '.')
	for i, p := range parts {
		parts[i] = tomlString(strings.TrimSpace(p))
	}
	return strings.Join(parts, ".")
}

func stripTOMLComment(s string) string {
	inS, inD := false, false
	for i, r := range s {
		switch {
		case r == '"' && !inS:
			inD = !inD
		case r == '\'' && !inD:
			inS = !inS
		case r == '#' && !inS && !inD:
			return s[:i]
		}
	}
	return s
}

func balanced(s string) bool {
	depth := 0
	inS, inD := false, false
	for _, r := range s {
		switch {
		case r == '"' && !inS:
			inD = !inD
		case r == '\'' && !inD:
			inS = !inS
		case inS || inD:
		case r == '[' || r == '{':
			depth++
		case r == ']' || r == '}':
			depth--
		}
	}
	return depth <= 0
}

func indexOutsideQuotes(s string, c rune) int {
	inS, inD := false, false
	for i, r := range s {
		switch {
		case r == '"' && !inS:
			inD = !inD
		case r == '\'' && !inD:
			inS = !inS
		case r == c && !inS && !inD:
			return i
		}
	}
	return -1
}

// splitTop splits on sep outside quotes, brackets and braces.
func splitTop(s string, sep rune) []string {
	var out []string
	depth, start := 0, 0
	inS, inD := false, false
	for i, r := range s {
		switch {
		case r == '"' && !inS:
			inD = !inD
		case r == '\'' && !inD:
			inS = !inS
		case inS || inD:
		case r == '[' || r == '{':
			depth++
		case r == ']' || r == '}':
			depth--
		case r == sep && depth == 0:
			out = append(out, s[start:i])
			start = i + len(string(sep))
		}
	}
	return append(out, s[start:])
}

func tomlString(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		return v[1 : len(v)-1]
	}
	return v
}

func tomlArray(v string) []string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil
	}
	var out []string
	for _, p := range splitTop(v[1:len(v)-1], ',') {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, tomlString(p))
		}
	}
	return out
}

func tomlInline(v string) map[string]string {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "{") || !strings.HasSuffix(v, "}") {
		return nil
	}
	out := map[string]string{}
	for _, p := range splitTop(v[1:len(v)-1], ',') {
		eq := indexOutsideQuotes(p, '=')
		if eq < 0 {
			continue
		}
		out[tomlKey(p[:eq])] = tomlString(p[eq+1:])
	}
	return out
}
