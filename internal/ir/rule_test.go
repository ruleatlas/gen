package ir

import "testing"

func TestRuleTypeStringAndParse(t *testing.T) {
	cases := []struct {
		typ  RuleType
		name string
	}{
		{TypeDomain, "DOMAIN"},
		{TypeDomainSuffix, "DOMAIN-SUFFIX"},
		{TypeDomainKeyword, "DOMAIN-KEYWORD"},
		{TypeIPCIDR, "IP-CIDR"},
		{TypeIPCIDR6, "IP-CIDR6"},
		{TypeIPASN, "IP-ASN"},
		{TypeURLRegex, "URL-REGEX"},
		{TypeUserAgent, "USER-AGENT"},
		{TypeProcessName, "PROCESS-NAME"},
		{TypeAnd, "AND"},
	}
	for _, c := range cases {
		if got := c.typ.String(); got != c.name {
			t.Errorf("%d.String() = %q, want %q", c.typ, got, c.name)
		}
		if got, ok := ParseRuleType(c.name); !ok || got != c.typ {
			t.Errorf("ParseRuleType(%q) = %v, %v", c.name, got, ok)
		}
	}
	for input, want := range map[string]RuleType{
		"host":            TypeDomain,
		"HOST-SUFFIX":     TypeDomainSuffix,
		"IP6-CIDR":        TypeIPCIDR6,
		"domain-tld":      TypeDomainSuffix,
		"domain-wildcard": TypeDomain,
	} {
		got, ok := ParseRuleType(input)
		if !ok || got != want {
			t.Errorf("ParseRuleType(%q) = %v, %v; want %v", input, got, ok, want)
		}
	}
	if _, ok := ParseRuleType("NOPE"); ok {
		t.Error("ParseRuleType accepted unknown type")
	}
}

func TestRuleString(t *testing.T) {
	r := Rule{Type: TypeIPCIDR, Value: "1.2.3.0/24", NoResolve: true}
	if got := r.String(); got != "IP-CIDR,1.2.3.0/24,no-resolve" {
		t.Errorf("String() = %q", got)
	}
	r.Type = TypeDomain
	if got := r.String(); got != "DOMAIN,1.2.3.0/24" {
		t.Errorf("no-resolve must not leak into non-IP types: %q", got)
	}
}

func TestRuleSetAddDedupeAndOrigins(t *testing.T) {
	set := New("Test")
	r := Rule{Type: TypeDomain, Value: "example.com"}
	if !set.Add(r, Origin{Source: "a", Line: 1}) {
		t.Fatal("first Add should insert")
	}
	if set.Add(r, Origin{Source: "a", Line: 1}) {
		t.Fatal("duplicate Add must not insert")
	}
	set.Add(r, Origin{Source: "b", Line: 2})
	if set.Len() != 1 {
		t.Fatalf("Len = %d", set.Len())
	}
	origins := set.Origins(r.Key())
	if len(origins) != 2 {
		t.Fatalf("origins = %v", origins)
	}
	withResolve := Rule{Type: TypeIPCIDR, Value: "1.2.3.0/24", NoResolve: true}
	without := Rule{Type: TypeIPCIDR, Value: "1.2.3.0/24"}
	set.Add(withResolve)
	set.Add(without)
	if set.Len() != 3 {
		t.Fatalf("no-resolve must be part of the key, Len = %d", set.Len())
	}
}

func TestRuleSetSort(t *testing.T) {
	set := New("Test")
	for _, r := range []Rule{
		{Type: TypeUserAgent, Value: "b"},
		{Type: TypeDomainSuffix, Value: "z.com"},
		{Type: TypeDomain, Value: "b.com"},
		{Type: TypeDomain, Value: "a.com"},
		{Type: TypeIPCIDR, Value: "2.0.0.0/8"},
		{Type: TypeIPCIDR, Value: "1.0.0.0/8"},
	} {
		set.Add(r)
	}
	set.Sort()
	want := []string{
		"DOMAIN,a.com",
		"DOMAIN,b.com",
		"DOMAIN-SUFFIX,z.com",
		"IP-CIDR,1.0.0.0/8",
		"IP-CIDR,2.0.0.0/8",
		"USER-AGENT,b",
	}
	for i, r := range set.Rules {
		if got := r.String(); got != want[i] {
			t.Errorf("rule %d = %q, want %q", i, got, want[i])
		}
	}
}

func TestDifferencePreservesProvenance(t *testing.T) {
	a := New("A")
	a.Add(Rule{Type: TypeDomainSuffix, Value: "a.com"}, Origin{Source: "a", Line: 1})
	a.Add(Rule{Type: TypeDomainSuffix, Value: "b.com"}, Origin{Source: "a", Line: 2})
	b := New("B")
	b.Add(Rule{Type: TypeDomainSuffix, Value: "b.com"})
	a.Difference(b)
	if a.Len() != 1 || a.Rules[0].Value != "a.com" {
		t.Fatalf("unexpected rules: %v", a.Rules)
	}
	if got := a.Origins(a.Rules[0].Key()); len(got) != 1 {
		t.Fatalf("provenance lost: %v", got)
	}
}
