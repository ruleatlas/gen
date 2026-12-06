package verify

import (
	"bytes"
	"testing"

	"github.com/ruleatlas/gen/internal/ir"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestSizeGuard(t *testing.T) {
	cases := []struct {
		old, new int
		ok       bool
	}{
		{100, 100, true},
		{100, 90, true},
		{100, 89, false},
		{100, 115, true},
		{100, 116, false},
		{0, 0, true},
		{10, 9, true},
	}
	for _, c := range cases {
		err := SizeGuard(c.old, c.new)
		if (err == nil) != c.ok {
			t.Errorf("SizeGuard(%d,%d) = %v", c.old, c.new, err)
		}
	}
}

func TestRecall(t *testing.T) {
	old := []ir.Rule{
		{Type: ir.TypeDomain, Value: "a.com"},
		{Type: ir.TypeDomain, Value: "b.com"},
	}
	new := []ir.Rule{{Type: ir.TypeDomain, Value: "a.com"}}
	if got := Recall(Keys(old), Keys(new)); got != 0.5 {
		t.Errorf("recall = %v", got)
	}
	if got := Recall(nil, Keys(new)); got != 1 {
		t.Errorf("empty old recall = %v", got)
	}
}

func TestSelfCheckSurge(t *testing.T) {
	content := []byte("# NAME: X\n# TOTAL: 2\nDOMAIN,a.com\nIP-CIDR,1.2.3.0/24,no-resolve\n")
	want := []ir.Rule{
		{Type: ir.TypeDomain, Value: "a.com"},
		{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24", NoResolve: true},
	}
	if err := SelfCheck("surge", content, want); err != nil {
		t.Fatal(err)
	}
	if err := SelfCheck("surge", content, append(want, ir.Rule{Type: ir.TypeDomain, Value: "b.com"})); err == nil {
		t.Fatal("missing rule not detected")
	}
	if err := SelfCheck("surge", content, want[:1]); err == nil {
		t.Fatal("unexpected rule not detected")
	}
}

func TestSelfCheckDomainAndAdguard(t *testing.T) {
	domainContent := []byte("# TOTAL: 2\n.example.com\napi.example.com\n")
	want := []ir.Rule{
		{Type: ir.TypeDomainSuffix, Value: "example.com"},
		{Type: ir.TypeDomain, Value: "api.example.com"},
	}
	if err := SelfCheck("surge-domain", domainContent, want); err != nil {
		t.Fatal(err)
	}
	adContent := []byte("! TOTAL: 2\n||example.com^\n||api.example.com^\n")
	if err := SelfCheck("adguard", adContent, want); err != nil {
		t.Fatal(err)
	}
}

func TestSelfCheckSingbox(t *testing.T) {
	want := []ir.Rule{
		{Type: ir.TypeDomain, Value: "a.com"},
		{Type: ir.TypeDomainSuffix, Value: "b.com"},
		{Type: ir.TypeDomainKeyword, Value: "kw"},
		{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24"},
		{Type: ir.TypeIPCIDR6, Value: "2001:db8::/32"},
		{Type: ir.TypeProcessName, Value: "Foo"},
	}
	jsonContent := []byte(`{
  "version": 2,
  "rules": [
    {"domain": ["a.com"]},
    {"domain_suffix": ["b.com"]},
    {"domain_keyword": ["kw"]},
    {"ip_cidr": ["1.2.3.0/24", "2001:db8::/32"]},
    {"process_name": ["Foo"]}
  ]
}
`)
	if err := SelfCheck("singbox", jsonContent, want); err != nil {
		t.Fatalf("json self-check: %v", err)
	}

	plain := option.PlainRuleSet{Rules: []option.HeadlessRule{
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{
			Domain:        badoption.Listable[string]{"a.com"},
			DomainSuffix:  badoption.Listable[string]{"b.com"},
			DomainKeyword: badoption.Listable[string]{"kw"},
			IPCIDR:        badoption.Listable[string]{"1.2.3.0/24", "2001:db8::/32"},
			ProcessName:   badoption.Listable[string]{"Foo"},
		}},
	}}
	var buf bytes.Buffer
	if err := srs.Write(&buf, plain, C.RuleSetVersion2); err != nil {
		t.Fatal(err)
	}
	if err := SelfCheck("singbox-srs", buf.Bytes(), want); err != nil {
		t.Fatalf("srs self-check: %v", err)
	}
	if err := SelfCheck("singbox-srs", buf.Bytes(), append(want, ir.Rule{Type: ir.TypeDomain, Value: "missing.com"})); err == nil {
		t.Fatal("missing rule not detected")
	}
}
