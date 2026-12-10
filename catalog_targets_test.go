package main

import (
	"strings"
	"testing"
)

const awsLcCargo = "[package]\nname = \"svc\"\nversion = \"0.1.0\"\n\n[dependencies]\nrustls = \"%s\"\naws-lc-rs = \"1\"\n"

func rustlsRow(t *testing.T, files map[string]string) *ReportPackage {
	t.Helper()
	p := find(scanDir(t, writeFiles(t, files)), "cargo", "rustls")
	if p == nil {
		t.Fatal("no rustls row")
	}
	return p
}

func TestDeclaredRangeThatAdmitsTheThresholdIsUnconfirmed(t *testing.T) {
	p := rustlsRow(t, map[string]string{"Cargo.toml": strings.Replace(awsLcCargo, "%s", "0.23.12", 1)})
	if p.Status != "vulnerable" || p.Confirm != "unconfirmed" || !strings.Contains(p.ConfirmReason, "0.23.27") {
		t.Fatalf("a bare Cargo version is ^0.23.12, which allows 0.23.27: %+v", p)
	}
	locked := rustlsRow(t, map[string]string{"Cargo.toml": strings.Replace(awsLcCargo, "%s", "0.23.12", 1),
		"Cargo.lock": "[[package]]\nname = \"rustls\"\nversion = \"0.23.12\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"})
	if locked.Status != "vulnerable" || locked.Confirm != "" {
		t.Errorf("a lockfile pins 0.23.12, so below is proven: %+v", locked)
	}
	capped := rustlsRow(t, map[string]string{"Cargo.toml": strings.Replace(awsLcCargo, "%s", ">=0.23.0, <0.23.20", 1)})
	if capped.Confirm != "" {
		t.Errorf("a range capped below 0.23.27 admits nothing past it: %+v", capped)
	}
}

func TestRingStaysClassicalWhateverTheRange(t *testing.T) {
	p := rustlsRow(t, map[string]string{"Cargo.toml": "[package]\nname = \"svc\"\nversion = \"0.1.0\"\n\n[dependencies]\nrustls = \"0.23.12\"\n"})
	if p.Status != "vulnerable" || p.Confirm != "" || !strings.Contains(p.reason, "ring") {
		t.Fatalf("without aws-lc-rs rustls is classical on any version: %+v", p)
	}
}

func TestCVEFixTargetIsNamedInTheReason(t *testing.T) {
	cat, err := parseCatalog([]byte(`{"version":"t","packages":[{"ecosystem":"cargo","name":"rustls","status":"partial","algorithms":["ECDH"],"pq_since":"0.23.27",
		"targets":[{"version":"0.23.46","meaning":"cve_fix"},{"version":"0.23.27","meaning":"runtime_default","provider":"aws-lc-rs"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	dir := writeFiles(t, map[string]string{"Cargo.toml": strings.Replace(awsLcCargo, "%s", "0.23.40", 1),
		"Cargo.lock": "[[package]]\nname = \"rustls\"\nversion = \"0.23.40\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.12.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"})
	p := find(NewScanner(dir, cat).Run(), "cargo", "rustls")
	if p == nil || p.Status == "vulnerable" || !strings.Contains(p.Reason, "below 0.23.46, which fixes a CVE") {
		t.Fatalf("0.23.40 has post-quantum on but misses the CVE fix: %+v", p)
	}
}
