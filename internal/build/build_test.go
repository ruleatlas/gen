package build

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"rules", "sources", "sets"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(rel, content string) {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("rules/A.list", "DOMAIN-SUFFIX,a.com\nDOMAIN,api.a.com\nIP-CIDR,1.2.3.0/24,no-resolve\nUSER-AGENT,Foo*\n")
	write("rules/B.list", "DOMAIN-SUFFIX,b.com\n")
	write("sets/S.yaml", "name: S\ninclude: [A, B]\nexclude: [B]\n")
	return root
}

func testOptions(root string) Options {
	return Options{
		RulesDir:  root,
		OutDir:    filepath.Join(root, "out"),
		CacheDir:  filepath.Join(root, "cache"),
		Platforms: []string{"surge"},
		Now:       time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	}
}

func TestBuildAndIdempotentRebuild(t *testing.T) {
	root := setupRepo(t)
	builder, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	report, err := builder.Build(context.Background(), []string{"S"})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Sets) != 1 {
		t.Fatalf("sets = %+v", report.Sets)
	}
	set := report.Sets[0]
	if set.RawEntries != 4 || set.FinalEntries != 3 {
		t.Fatalf("counts = %+v", set)
	}
	if set.DomainDropped != 1 {
		t.Fatalf("subsume stats = %+v", set)
	}
	if len(set.Files) != 5 {
		t.Fatalf("files = %v", set.Files)
	}
	for _, path := range set.Files {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing output %s: %v", path, err)
		}
	}
	listPath := filepath.Join(root, "out", "surge", "S", "S.list")
	content, _ := os.ReadFile(listPath)
	if !strings.Contains(string(content), "USER-AGENT,Foo*") {
		t.Fatalf(".list content:\n%s", content)
	}
	readmePath := filepath.Join(root, "out", "surge", "S", "README.md")
	readmeContent, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("missing readme: %v", err)
	}
	if !strings.Contains(string(readmeContent), "RULE-SET,https://raw.githubusercontent.com/ruleatlas/rules-out/master/surge/S/S.list,Proxy") {
		t.Fatalf("readme does not recommend the paired list:\n%s", readmeContent)
	}
	if _, err := os.Stat(filepath.Join(root, "out", "surge", "README.md")); err != nil {
		t.Fatalf("missing platform readme: %v", err)
	}

	builder2, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	second, err := builder2.Build(context.Background(), []string{"S"})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Sets[0].Files) != 0 {
		t.Fatalf("rebuild rewrote files: %v", second.Sets[0].Files)
	}
	if len(second.Sets[0].KeptOld) != 0 {
		t.Fatalf("clean rebuild was guarded: %v", second.Sets[0].KeptOld)
	}
	rebuildReadme, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("readme disappeared on rebuild: %v", err)
	}
	if string(rebuildReadme) != string(readmeContent) {
		t.Fatal("rebuild changed the generated README")
	}
}

func TestEmptyVariantsNotEmitted(t *testing.T) {
	root := setupRepo(t)
	if err := os.WriteFile(filepath.Join(root, "rules", "Dom.list"), []byte("DOMAIN,api.d.com\nDOMAIN-SUFFIX,d.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sets", "D.yaml"), []byte("name: D\ninclude: [Dom]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A header-only artifact from an earlier build must be cleaned up.
	stale := filepath.Join(root, "out", "surge", "D", "D.list")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("# NAME: D\n# TOTAL: 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	builder, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	report, err := builder.Build(context.Background(), []string{"D"})
	if err != nil {
		t.Fatal(err)
	}
	set := report.Sets[0]
	if set.Skipped != 2 {
		t.Fatalf("skipped = %d, want 2", set.Skipped)
	}
	if len(set.Files) != 3 {
		t.Fatalf("files = %v", set.Files)
	}
	dir := filepath.Join(root, "out", "surge", "D")
	for _, name := range []string{"D.list", "D_Resolve.list"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s should not be emitted", name)
		}
	}
	for _, name := range []string{"D_All.list", "D_All_Resolve.list", "D_Domain.list"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
}

func TestEmptyVariantKeepsGuardedOldFile(t *testing.T) {
	root := setupRepo(t)
	builder, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Build(context.Background(), []string{"S"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "rules", "A.list"), []byte("DOMAIN-SUFFIX,a.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	builder2, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	report, err := builder2.Build(context.Background(), []string{"S"})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Sets[0].KeptOld) == 0 {
		t.Fatal("guard did not preserve the old non-empty artifact")
	}
	content, err := os.ReadFile(filepath.Join(root, "out", "surge", "S", "S.list"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "USER-AGENT,Foo*") {
		t.Fatalf("guarded content lost:\n%s", content)
	}
}

func TestBuildSingboxArtifacts(t *testing.T) {
	root := setupRepo(t)
	opts := testOptions(root)
	opts.Platforms = []string{"singbox"}
	builder, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	report, err := builder.Build(context.Background(), []string{"S"})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Sets[0].Files) != 2 {
		t.Fatalf("files = %v", report.Sets[0].Files)
	}
	dir := filepath.Join(root, "out", "singbox", "S")
	if _, err := os.Stat(filepath.Join(dir, "S.json")); err != nil {
		t.Fatalf("missing json: %v", err)
	}
	srsContent, err := os.ReadFile(filepath.Join(dir, "S.srs"))
	if err != nil {
		t.Fatalf("missing srs: %v", err)
	}
	if !strings.HasPrefix(string(srsContent), "SRS") {
		t.Fatalf("srs magic missing: % x", srsContent[:4])
	}

	builder2, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	second, err := builder2.Build(context.Background(), []string{"S"})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Sets[0].Files) != 0 || len(second.Sets[0].KeptOld) != 0 {
		t.Fatalf("rebuild wrote %v, kept old %v", second.Sets[0].Files, second.Sets[0].KeptOld)
	}
}

func TestVolumeGuardKeepsOldFile(t *testing.T) {
	root := setupRepo(t)
	if _, err := New(testOptions(root)); err != nil {
		t.Fatal(err)
	}
	builder, _ := New(testOptions(root))
	if _, err := builder.Build(context.Background(), []string{"S"}); err != nil {
		t.Fatal(err)
	}
	listPath := filepath.Join(root, "out", "surge", "S", "S.list")
	before, _ := os.ReadFile(listPath)

	if err := os.WriteFile(filepath.Join(root, "rules", "A.list"), []byte("DOMAIN-SUFFIX,a.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	builder2, _ := New(testOptions(root))
	report, err := builder2.Build(context.Background(), []string{"S"})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Sets[0].KeptOld) == 0 {
		t.Fatal("volume guard did not trigger")
	}
	after, _ := os.ReadFile(listPath)
	if string(before) != string(after) {
		t.Fatal("guarded file was overwritten")
	}
	if !strings.Contains(string(after), "USER-AGENT,Foo*") {
		t.Fatalf("old content lost:\n%s", after)
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	root := setupRepo(t)
	opts := testOptions(root)
	opts.DryRun = true
	builder, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	report, err := builder.Build(context.Background(), []string{"S"})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Sets[0].Files) != 5 {
		t.Fatalf("dry run files = %v", report.Sets[0].Files)
	}
	if _, err := os.Stat(filepath.Join(root, "out")); !os.IsNotExist(err) {
		t.Fatal("dry run created output directory")
	}
}

func TestUnknownPlatform(t *testing.T) {
	root := setupRepo(t)
	opts := testOptions(root)
	opts.Platforms = []string{"nope"}
	if _, err := New(opts); err == nil {
		t.Fatal("unknown platform accepted")
	}
}

func TestSourceFailureWritesNothing(t *testing.T) {
	root := setupRepo(t)
	builder, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder.Build(context.Background(), []string{"S"}); err != nil {
		t.Fatal(err)
	}
	listPath := filepath.Join(root, "out", "surge", "S", "S.list")
	domainPath := filepath.Join(root, "out", "surge", "S", "S_Domain.list")
	beforeList, _ := os.ReadFile(listPath)
	beforeDomain, _ := os.ReadFile(domainPath)

	// A source that fails before any network I/O (space in URL).
	if err := os.WriteFile(filepath.Join(root, "sets", "ZBroken.yaml"), []byte(`name: ZBroken
sources:
  - repo: "bad repo"
    path: x
    type: v2fly
`), 0o644); err != nil {
		t.Fatal(err)
	}
	// If phases were interleaved, this change would be visible in S.
	if err := os.WriteFile(filepath.Join(root, "rules", "A.list"),
		[]byte("DOMAIN-SUFFIX,a.com\nDOMAIN-SUFFIX,new.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	builder2, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := builder2.Build(context.Background(), []string{"S", "ZBroken"}); err == nil {
		t.Fatal("expected build failure")
	}
	afterList, _ := os.ReadFile(listPath)
	afterDomain, _ := os.ReadFile(domainPath)
	if string(beforeList) != string(afterList) || string(beforeDomain) != string(afterDomain) {
		t.Fatal("partial write occurred before the failing source was resolved")
	}
	if strings.Contains(string(afterDomain), "new.example") {
		t.Fatal("new rule leaked despite failure")
	}
}

func TestZeroCacheTTLIsPreserved(t *testing.T) {
	opts := Options{RulesDir: t.TempDir()}
	opts.setDefaults()
	if opts.CacheTTL != 0 {
		t.Fatalf("explicit zero TTL was overridden: %v", opts.CacheTTL)
	}
}

func TestBuildReadsVendorWithoutNetwork(t *testing.T) {
	root := setupRepo(t)
	if err := os.WriteFile(filepath.Join(root, "sources", "Vend.yaml"), []byte(`name: Vend
sources:
  - repo: test/repo
    path: x.list
    type: surge
pin: null
verified: 2026-12-04
exclude: []
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "vendor", "test", "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "vendor", "test", "repo", "x.list"),
		[]byte("DOMAIN-SUFFIX,vendor-only.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	builder, err := New(testOptions(root))
	if err != nil {
		t.Fatal(err)
	}
	report, err := builder.Build(context.Background(), []string{"Vend"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Sets[0].FinalEntries != 1 {
		t.Fatalf("report = %+v", report.Sets[0])
	}
	content, _ := os.ReadFile(filepath.Join(root, "out", "surge", "Vend", "Vend_All.list"))
	if !strings.Contains(string(content), "DOMAIN-SUFFIX,vendor-only.example") {
		t.Fatalf("content:\n%s", content)
	}
}
