package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ruleatlas/gen/internal/ir"
	"github.com/ruleatlas/gen/internal/verify"
)

func testSet() *ir.RuleSet {
	set := ir.New("Test")
	for _, r := range []ir.Rule{
		{Type: ir.TypeDomain, Value: "api.example.com"},
		{Type: ir.TypeDomainSuffix, Value: "example.com"},
		{Type: ir.TypeDomainSuffix, Value: "cn"},
		{Type: ir.TypeDomainKeyword, Value: "google"},
		{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24", NoResolve: true},
		{Type: ir.TypeIPCIDR6, Value: "2001:db8::/32"},
		{Type: ir.TypeIPASN, Value: "AS123"},
		{Type: ir.TypeURLRegex, Value: `^https://foo\.example\.com`},
		{Type: ir.TypeUserAgent, Value: "Example*"},
		{Type: ir.TypeProcessName, Value: "Foo"},
		{Type: ir.TypeAnd, Value: "((DOMAIN,a.com),(USER-AGENT,b*))"},
	} {
		set.Add(r)
	}
	return set
}

func options() Options {
	return Options{
		Name:    "Test",
		Author:  "tester",
		RepoURL: "https://github.com/ruleatlas/rules",
		Now:     time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	}
}

func fileByPath(outputs []Output, path string) (Output, bool) {
	for _, out := range outputs {
		if out.Path == path {
			return out, true
		}
	}
	return Output{}, false
}

func TestSurgeVariants(t *testing.T) {
	set := testSet()
	res, err := (surgeRenderer{}).Render(set, options())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Outputs) != 5 {
		t.Fatalf("outputs = %d", len(res.Outputs))
	}
	paths := []string{"Test.list", "Test_Resolve.list", "Test_All.list", "Test_All_Resolve.list", "Test_Domain.list"}
	for _, path := range paths {
		if _, ok := fileByPath(res.Outputs, path); !ok {
			t.Errorf("missing %s", path)
		}
	}

	list, _ := fileByPath(res.Outputs, "Test.list")
	if !strings.Contains(string(list.Content), "DOMAIN-SUFFIX,cn\n") {
		t.Error("wide suffix cn missing from .list")
	}
	if strings.Contains(string(list.Content), "DOMAIN-SUFFIX,example.com") {
		t.Error("multi-label suffix leaked into .list")
	}
	if strings.Contains(string(list.Content), "DOMAIN,api.example.com") {
		t.Error("exact domain leaked into .list")
	}
	if !strings.Contains(string(list.Content), "IP-CIDR,1.2.3.0/24,no-resolve\n") {
		t.Error("no-resolve missing from .list")
	}
	if !strings.Contains(string(list.Content), "IP-CIDR6,2001:db8::/32,no-resolve\n") {
		t.Error("no-resolve must be forced on IP rules in .list")
	}
	if !strings.Contains(string(list.Content), "# TOTAL: 9\n") {
		t.Errorf("unexpected header:\n%s", firstLines(string(list.Content), 16))
	}

	resolve, _ := fileByPath(res.Outputs, "Test_Resolve.list")
	if !strings.Contains(string(resolve.Content), "IP-CIDR,1.2.3.0/24\n") {
		t.Error("_Resolve must drop no-resolve")
	}
	if strings.Contains(string(resolve.Content), "no-resolve") {
		t.Error("_Resolve still contains no-resolve")
	}

	all, _ := fileByPath(res.Outputs, "Test_All.list")
	if !strings.Contains(string(all.Content), "DOMAIN,api.example.com\n") ||
		!strings.Contains(string(all.Content), "DOMAIN-SUFFIX,example.com\n") {
		t.Error("_All missing domain rules")
	}
	if !strings.Contains(string(all.Content), "# TOTAL: 11\n") {
		t.Errorf("_All total wrong:\n%s", firstLines(string(all.Content), 20))
	}

	domain, _ := fileByPath(res.Outputs, "Test_Domain.list")
	for _, want := range []string{"\n.example.com\n", "\n.cn\n", "\napi.example.com\n"} {
		if !strings.Contains(string(domain.Content), want) {
			t.Errorf("domain file missing %q:\n%s", want, domain.Content)
		}
	}

	for _, out := range res.Outputs {
		kind := "surge"
		if strings.HasSuffix(out.Path, "_Domain.list") {
			kind = "surge-domain"
		}
		if err := verify.SelfCheck(kind, out.Content, out.Rules); err != nil {
			t.Errorf("%s self-check: %v", out.Path, err)
		}
	}
}

func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

func TestClashRenderer(t *testing.T) {
	res, err := (clashRenderer{}).Render(testSet(), options())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dropped) != 3 {
		t.Fatalf("dropped = %+v", res.Dropped)
	}
	content := string(res.Outputs[0].Content)
	if !strings.Contains(content, "payload:\n") {
		t.Fatalf("no payload:\n%s", content)
	}
	if !strings.Contains(content, "  - DOMAIN,api.example.com\n") {
		t.Errorf("missing domain:\n%s", content)
	}
	if !strings.Contains(content, "  - IP-CIDR,1.2.3.0/24,no-resolve\n") {
		t.Errorf("missing no-resolve ip:\n%s", content)
	}
	if !strings.Contains(content, "  - IP-CIDR6,2001:db8::/32,no-resolve\n") {
		t.Errorf("no-resolve not forced for IPv6:\n%s", content)
	}
	if err := verify.SelfCheck("clash", res.Outputs[0].Content, res.Outputs[0].Rules); err != nil {
		t.Fatal(err)
	}
}

func TestLoonRenderer(t *testing.T) {
	res, err := (loonRenderer{}).Render(testSet(), options())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dropped) != 1 || res.Dropped[0].Type != ir.TypeAnd {
		t.Fatalf("dropped = %+v", res.Dropped)
	}
	if err := verify.SelfCheck("loon", res.Outputs[0].Content, res.Outputs[0].Rules); err != nil {
		t.Fatal(err)
	}
}

func TestQuantumultXRenderer(t *testing.T) {
	res, err := (quantumultXRenderer{}).Render(testSet(), options())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dropped) != 3 {
		t.Fatalf("dropped = %+v", res.Dropped)
	}
	content := string(res.Outputs[0].Content)
	for _, want := range []string{
		"HOST,api.example.com,Proxy\n",
		"HOST-SUFFIX,example.com,Proxy\n",
		"HOST-KEYWORD,google,Proxy\n",
		"IP6-CIDR,2001:db8::/32,Proxy,no-resolve\n",
		"IP-CIDR,1.2.3.0/24,Proxy,no-resolve\n",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("QX missing %q:\n%s", want, content)
		}
	}
	if err := verify.SelfCheck("qx", res.Outputs[0].Content, res.Outputs[0].Rules); err != nil {
		t.Fatal(err)
	}
}

func TestAdGuardRenderer(t *testing.T) {
	res, err := (adGuardRenderer{}).Render(testSet(), options())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Dropped) != 8 {
		t.Fatalf("dropped = %d: %+v", len(res.Dropped), res.Dropped)
	}
	content := string(res.Outputs[0].Content)
	if !strings.Contains(content, "||example.com^\n") || !strings.Contains(content, "||api.example.com^\n") {
		t.Fatalf("content:\n%s", content)
	}
	if err := verify.SelfCheck("adguard", res.Outputs[0].Content, res.Outputs[0].Rules); err != nil {
		t.Fatal(err)
	}
}

func TestWriteIfChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.list")
	first := []byte("# NAME: A\n# UPDATED: 2026-12-03 12:00:00\n# TOTAL: 1\nDOMAIN,a.com\n")
	wrote, err := WriteIfChanged(path, first)
	if err != nil || !wrote {
		t.Fatalf("first write: %v %v", wrote, err)
	}
	wrote, err = WriteIfChanged(path, first)
	if err != nil || wrote {
		t.Fatalf("identical rewrite: %v %v", wrote, err)
	}

	timestampOnly := []byte("# NAME: A\n# UPDATED: 2027-01-01 00:00:00\n# TOTAL: 1\nDOMAIN,a.com\n")
	wrote, err = WriteIfChanged(path, timestampOnly)
	if err != nil || wrote {
		t.Fatalf("timestamp-only change wrote: %v %v", wrote, err)
	}
	onDisk, _ := os.ReadFile(path)
	if string(onDisk) != string(first) {
		t.Fatal("timestamp-only change modified the file")
	}

	reordered := []byte("# NAME: A\n# TOTAL: 2\nDOMAIN,b.com\nDOMAIN,a.com\n")
	wrote, err = WriteIfChanged(path, reordered)
	if err != nil || !wrote {
		t.Fatalf("entry change not written: %v %v", wrote, err)
	}

	reorderedAgain := []byte("# NAME: A\n# TOTAL: 2\nDOMAIN,a.com\nDOMAIN,b.com\n")
	wrote, err = WriteIfChanged(path, reorderedAgain)
	if err != nil || wrote {
		t.Fatalf("order-only change wrote: %v %v", wrote, err)
	}
}

func TestRenderDedupesIPVariants(t *testing.T) {
	set := ir.New("Dup")
	set.Add(ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24"})
	set.Add(ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24", NoResolve: true})
	set.Add(ir.Rule{Type: ir.TypeDomainSuffix, Value: "example.com"})
	res, err := (surgeRenderer{}).Render(set, options())
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range res.Outputs {
		if strings.HasSuffix(out.Path, "_Domain.list") {
			continue
		}
		content := string(out.Content)
		if n := strings.Count(content, "IP-CIDR,1.2.3.0/24"); n != 1 {
			t.Errorf("%s contains %d IP lines:\n%s", out.Path, n, content)
		}
	}
	clash, err := (clashRenderer{}).Render(set, options())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(clash.Outputs[0].Content), "IP-CIDR,1.2.3.0/24"); n != 1 {
		t.Errorf("clash contains %d IP lines", n)
	}
}
