package normalize

import (
	"testing"

	"github.com/ruleatlas/gen/internal/ir"
)

func TestRule(t *testing.T) {
	cases := []struct {
		name   string
		in     ir.Rule
		want   ir.Rule
		wantOK bool
	}{
		{
			name:   "domain lowercase and trailing dot",
			in:     ir.Rule{Type: ir.TypeDomain, Value: " Example.COM. "},
			want:   ir.Rule{Type: ir.TypeDomain, Value: "example.com"},
			wantOK: true,
		},
		{
			name:   "literal ip domain preserved",
			in:     ir.Rule{Type: ir.TypeDomain, Value: "10.10.34.34"},
			want:   ir.Rule{Type: ir.TypeDomain, Value: "10.10.34.34"},
			wantOK: true,
		},
		{
			name:   "suffix single label",
			in:     ir.Rule{Type: ir.TypeDomainSuffix, Value: "CN"},
			want:   ir.Rule{Type: ir.TypeDomainSuffix, Value: "cn"},
			wantOK: true,
		},
		{
			name:   "invalid domain dropped",
			in:     ir.Rule{Type: ir.TypeDomain, Value: "foo bar"},
			wantOK: false,
		},
		{
			name:   "numeric non-ipv4 domain dropped",
			in:     ir.Rule{Type: ir.TypeDomain, Value: "12345"},
			wantOK: false,
		},
		{
			name:   "cidr host bits masked",
			in:     ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.4/24"},
			want:   ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24"},
			wantOK: true,
		},
		{
			name:   "bare ip becomes host prefix",
			in:     ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.4"},
			want:   ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.4/32"},
			wantOK: true,
		},
		{
			name:   "family correction v6",
			in:     ir.Rule{Type: ir.TypeIPCIDR, Value: "2001:db8::1/32"},
			want:   ir.Rule{Type: ir.TypeIPCIDR6, Value: "2001:db8::/32"},
			wantOK: true,
		},
		{
			name:   "family correction v4",
			in:     ir.Rule{Type: ir.TypeIPCIDR6, Value: "1.2.3.0/24"},
			want:   ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24"},
			wantOK: true,
		},
		{
			name:   "invalid cidr dropped",
			in:     ir.Rule{Type: ir.TypeIPCIDR, Value: "not-a-cidr"},
			wantOK: false,
		},
		{
			name:   "asn preserved",
			in:     ir.Rule{Type: ir.TypeIPASN, Value: "AS132203", NoResolve: true},
			want:   ir.Rule{Type: ir.TypeIPASN, Value: "AS132203"},
			wantOK: true,
		},
		{
			name:   "keyword lowercase",
			in:     ir.Rule{Type: ir.TypeDomainKeyword, Value: "GoOgLe"},
			want:   ir.Rule{Type: ir.TypeDomainKeyword, Value: "google"},
			wantOK: true,
		},
		{
			name:   "policy modifier stripped from non-ip",
			in:     ir.Rule{Type: ir.TypeDomainSuffix, Value: "example.com", NoResolve: true},
			want:   ir.Rule{Type: ir.TypeDomainSuffix, Value: "example.com"},
			wantOK: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Rule(c.in)
			if ok != c.wantOK {
				t.Fatalf("ok = %v, want %v (rule %+v)", ok, c.wantOK, got)
			}
			if ok && got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestMergeIPVariants(t *testing.T) {
	set := ir.New("X")
	set.Add(ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24"}, ir.Origin{Source: "a", Line: 1})
	set.Add(ir.Rule{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24", NoResolve: true}, ir.Origin{Source: "b", Line: 2})
	set.Add(ir.Rule{Type: ir.TypeDomainSuffix, Value: "example.com"})
	out := MergeIPVariants(set)
	if out.Len() != 2 {
		t.Fatalf("len = %d: %+v", out.Len(), out.Rules)
	}
	ip := out.Rules[0]
	if ip.Type != ir.TypeIPCIDR || !ip.NoResolve {
		t.Fatalf("merged IP = %+v", ip)
	}
	if origins := out.Origins(ip.Key()); len(origins) != 2 {
		t.Fatalf("origins lost: %+v", origins)
	}
}

func TestASNInlineComment(t *testing.T) {
	got, ok := Rule(ir.Rule{Type: ir.TypeIPASN, Value: "24429 // Zhejiang Taobao"})
	if !ok {
		t.Fatal("ASN dropped")
	}
	if got.Value != "24429" {
		t.Fatalf("value = %q", got.Value)
	}
}
