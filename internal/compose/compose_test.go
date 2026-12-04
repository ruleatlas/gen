package compose

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ruleatlas/gen/internal/config"
	"github.com/ruleatlas/gen/internal/ir"
)

func writeOwn(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name+".list"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newBuilder(t *testing.T, dir string, defs ...*config.Definition) *Builder {
	t.Helper()
	reg, err := config.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, def := range defs {
		if err := reg.Add(def); err != nil {
			t.Fatal(err)
		}
	}
	return New(reg, nil, dir, "", nil)
}

func values(set *ir.RuleSet) map[string]bool {
	out := make(map[string]bool)
	for _, r := range set.Rules {
		out[r.Value] = true
	}
	return out
}

func TestResolveIncludeExclude(t *testing.T) {
	dir := t.TempDir()
	writeOwn(t, dir, "A", "# a\nexample.com\na.com\n")
	writeOwn(t, dir, "B", "b.com\n")
	b := newBuilder(t, dir,
		&config.Definition{Name: "A"},
		&config.Definition{Name: "B"},
		&config.Definition{Name: "C", Include: []string{"A", "B"}, Exclude: []string{"B"}},
		&config.Definition{Name: "D", Include: []string{"C"}},
	)

	c, err := b.Resolve(context.Background(), "C")
	if err != nil {
		t.Fatal(err)
	}
	got := values(c)
	if !got["example.com"] || !got["a.com"] || got["b.com"] {
		t.Fatalf("C = %v", got)
	}
	if c.Len() != 2 {
		t.Fatalf("C len = %d, rules = %+v", c.Len(), c.Rules)
	}

	d, err := b.Resolve(context.Background(), "D")
	if err != nil {
		t.Fatal(err)
	}
	if d.Len() != 2 {
		t.Fatalf("nested include D len = %d", d.Len())
	}

	origins := c.Origins(ir.Rule{Type: ir.TypeDomainSuffix, Value: "a.com"}.Key())
	if len(origins) != 1 || origins[0].Source != "rules/A.list" || origins[0].Line != 3 {
		t.Fatalf("origins = %+v", origins)
	}
}

func TestChildExcludeApplied(t *testing.T) {
	dir := t.TempDir()
	writeOwn(t, dir, "A", "a.com\nshared.com\n")
	writeOwn(t, dir, "B", "b.com\n")
	b := newBuilder(t, dir,
		&config.Definition{Name: "A"},
		&config.Definition{Name: "B"},
		&config.Definition{Name: "Filtered", Include: []string{"A", "B"}, Exclude: []string{"B"}},
		&config.Definition{Name: "Top", Include: []string{"Filtered"}},
	)
	top, err := b.Resolve(context.Background(), "Top")
	if err != nil {
		t.Fatal(err)
	}
	got := values(top)
	if got["b.com"] || !got["a.com"] || !got["shared.com"] {
		t.Fatalf("child exclude not applied: %v", got)
	}
}

func TestResolveCycle(t *testing.T) {
	dir := t.TempDir()
	b := newBuilder(t, dir,
		&config.Definition{Name: "X", Include: []string{"Y"}},
		&config.Definition{Name: "Y", Include: []string{"X"}},
	)
	_, err := b.Resolve(context.Background(), "X")
	if err == nil {
		t.Fatal("cycle not detected")
	}
	if !strings.Contains(err.Error(), "include cycle") || !strings.Contains(err.Error(), "X") {
		t.Fatalf("error = %v", err)
	}
}

func TestResolveMissingSet(t *testing.T) {
	b := newBuilder(t, t.TempDir(), &config.Definition{Name: "A"})
	if _, err := b.Resolve(context.Background(), "Missing"); err == nil {
		t.Fatal("missing set not rejected")
	}
}

func TestResolvePrefersVendor(t *testing.T) {
	dir := t.TempDir()
	vendor := filepath.Join(dir, "vendor")
	if err := os.MkdirAll(filepath.Join(vendor, "test", "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendor, "test", "repo", "x.list"), []byte("DOMAIN-SUFFIX,a.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg, err := config.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(&config.Definition{
		Name:    "A",
		Sources: []config.Source{{Repo: "test/repo", Path: "x.list", Type: "surge"}},
	}); err != nil {
		t.Fatal(err)
	}
	b := New(reg, nil, "", vendor, nil)
	if err := b.Prefetch(context.Background(), []string{"A"}); err != nil {
		t.Fatal(err)
	}
	set, err := b.Resolve(context.Background(), "A")
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 1 || set.Rules[0].Value != "a.com" {
		t.Fatalf("rules = %+v", set.Rules)
	}
	origins := set.Origins(set.Rules[0].Key())
	if len(origins) != 1 || !strings.HasPrefix(origins[0].Source, "vendor/test/repo") {
		t.Fatalf("origins = %+v", origins)
	}
}
