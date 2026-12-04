package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSourceRawURL(t *testing.T) {
	src := Source{Repo: "v2fly/domain-list-community", Path: "data/anthropic", Type: "v2fly"}
	want := "https://raw.githubusercontent.com/v2fly/domain-list-community/HEAD/data/anthropic"
	if got := src.RawURL(); got != want {
		t.Fatalf("RawURL = %q, want %q", got, want)
	}
	src.Ref = "master"
	want = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/anthropic"
	if got := src.RawURL(); got != want {
		t.Fatalf("RawURL = %q, want %q", got, want)
	}
}

func TestLoadDirAndNameMismatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Anthropic.yaml"), []byte(`name: Anthropic
sources:
  - repo: v2fly/domain-list-community
    path: data/anthropic
    type: v2fly
verified: 2026-12-03
`), 0o644); err != nil {
		t.Fatal(err)
	}
	defs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 1 || defs[0].Name != "Anthropic" {
		t.Fatalf("defs = %+v", defs)
	}
	if _, ok := defs[0].VerifiedDate(); !ok {
		t.Fatal("verified date not parsed")
	}

	if err := os.WriteFile(filepath.Join(dir, "Bad.yaml"), []byte("name: Other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("name mismatch accepted")
	}
}

func TestLoadMissingFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Broken.yaml")
	if err := os.WriteFile(path, []byte("name: Broken\nsources:\n  - repo: a/b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("missing source fields accepted")
	}
}

func TestRegistryDuplicates(t *testing.T) {
	a := []*Definition{{Name: "A"}}
	b := []*Definition{{Name: "A"}}
	if _, err := NewRegistry(a, b); err == nil {
		t.Fatal("duplicate definitions accepted")
	}
}

func TestVendorPathDecodesEscapes(t *testing.T) {
	src := Source{Repo: "dler-io/Rules", Path: "Clash/Provider/Domestic%20IPs.yaml"}
	want := filepath.Join("vendor", "dler-io", "Rules", "Clash", "Provider", "Domestic IPs.yaml")
	if got := src.VendorPath("vendor"); got != want {
		t.Fatalf("VendorPath = %q, want %q", got, want)
	}
}
