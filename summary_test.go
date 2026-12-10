package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// The report reads like the summary page: what ships is in the table, what only tests and tooling use is listed under it.
func TestReportSplitsShippedFromDevOnly(t *testing.T) {
	r := &Report{Version: "dev", Repo: ReportRepo{Name: "app"}, Coverage: Coverage{Ecosystems: map[string]*EcoCoverage{"npm": {Manifests: 1, Locked: 1}}},
		Summary: Summary{Total: 3, Public: 3},
		Packages: []ReportPackage{
			{Ecosystem: "npm", Name: "tls-lib", Version: "1.0.0", Direct: true, Visibility: "public", Status: "unknown"},
			{Ecosystem: "npm", Name: "test-helper", Version: "2.0.0", Direct: true, Dev: true, Visibility: "public", Status: "unknown"},
			{Ecosystem: "npm", Name: "jose", Version: "6.2.2", Visibility: "public", Status: "unknown"},
		}}
	var c compareResult
	json.Unmarshal([]byte(`{"total":3,"known":3,"attention":[
		{"ecosystem":"npm","name":"tls-lib","version":"1.0.0","status":"vulnerable","pq_since":"2.0.0","below_since":true,"halves":{"kex":"classical"}},
		{"ecosystem":"npm","name":"test-helper","version":"2.0.0","status":"vulnerable","halves":{"sig":"classical"}},
		{"ecosystem":"npm","name":"jose","version":"6.2.2","status":"pq-optional","pq_path":"Choose the ML-KEM algorithm.","halves":{"kex":"available"}}]}`), &c)
	var out bytes.Buffer
	printReport(&out, r, &c, "", nil, nil, "r.json", "p.json", false)
	s := out.String()
	for _, want := range []string{"## are we affected?", "This repo has 2 findings", "2 occur on paths involving classical key exchange",
		"Upgrade to 2.0.0 or later.", "Switch on: Choose the ML-KEM algorithm.", "✗ kex", "◐ kex",
		"Not shipped (tests or development tooling only): test-helper.", "confidence high", "## what should we do now?",
		"Switch on or upgrade where a post-quantum option already exists: tls-lib, jose.", "## when will it be complete?"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if strings.Contains(s, "\x1b[") {
		t.Errorf("no colour outside a terminal:\n%s", s)
	}
}

// Without a compare, the public packages are not known: the report must not say "No".
func TestReportWithoutCompareSaysNotKnown(t *testing.T) {
	r := &Report{Version: "dev", Repo: ReportRepo{Name: "app"}, Summary: Summary{Total: 1, Public: 1},
		Packages: []ReportPackage{{Ecosystem: "npm", Name: "a", Visibility: "public", Status: "unknown"}}}
	var out bytes.Buffer
	printReport(&out, r, nil, "you said no", nil, nil, "r.json", "p.json", false)
	if s := out.String(); !strings.Contains(s, "Not known yet.") || !strings.Contains(s, "(you said no)") || !strings.Contains(s, "pqindex scan --compare") {
		t.Errorf("want not known yet, why, and how to compare:\n%s", s)
	}
}
