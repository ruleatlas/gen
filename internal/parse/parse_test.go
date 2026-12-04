package parse

import (
	"testing"

	"github.com/ruleatlas/gen/internal/ir"
)

func TestParseSurge(t *testing.T) {
	content := `# comment
DOMAIN,Example.COM,Proxy
DOMAIN-SUFFIX,appsto.re,Proxy
IP-CIDR,1.2.3.0/24,no-resolve
IP-CIDR,8.8.8.0/24,Proxy
steamcommunity-a.akamaihd.net
GEOIP,CN
FINAL,Proxy
URL-REGEX,^https://.*\.example\.com
USER-AGENT,Example*
! another comment
DOMAIN,10.10.34.34
`
	res := ParseSurge(content)
	if len(res.Items) != 8 {
		t.Fatalf("items = %d, want 8: %+v", len(res.Items), res.Items)
	}
	if res.Skipped != 2 {
		t.Fatalf("skipped = %d, want 2", res.Skipped)
	}
	if len(res.Warnings) < 3 {
		t.Fatalf("expected warnings for bare domain and structural lines, got %v", res.Warnings)
	}
	want := []struct {
		typ   ir.RuleType
		value string
		nr    bool
	}{
		{ir.TypeDomain, "Example.COM", false},
		{ir.TypeDomainSuffix, "appsto.re", false},
		{ir.TypeIPCIDR, "1.2.3.0/24", true},
		{ir.TypeIPCIDR, "8.8.8.0/24", false},
		{ir.TypeDomainSuffix, "steamcommunity-a.akamaihd.net", false},
		{ir.TypeURLRegex, "^https://.*\\.example\\.com", false},
		{ir.TypeUserAgent, "Example*", false},
		{ir.TypeDomain, "10.10.34.34", false},
	}
	for i, w := range want {
		got := res.Items[i].Rule
		if got.Type != w.typ || got.Value != w.value || got.NoResolve != w.nr {
			t.Errorf("item %d = %+v, want %+v", i, got, w)
		}
	}
}

func TestParseSurgeMalformed(t *testing.T) {
	res := ParseSurge("DOMAIN\nDOMAIN,\n,example.com\nNOT A DOMAIN\n")
	if len(res.Items) != 0 {
		t.Fatalf("unexpected items: %+v", res.Items)
	}
	if res.Skipped != 4 {
		t.Fatalf("skipped = %d, want 4", res.Skipped)
	}
}

func TestParseClashYAML(t *testing.T) {
	content := `# provider
payload:
  - DOMAIN,api.example.com
  - 'DOMAIN-SUFFIX,example.com'
  - "IP-CIDR,1.2.3.0/24,no-resolve"
  - USER-AGENT,foo*
name: whatever
`
	res := ParseClashYAML(content)
	if len(res.Items) != 4 {
		t.Fatalf("items = %d: %+v", len(res.Items), res.Items)
	}
	if got := res.Items[1].Rule; got.Type != ir.TypeDomainSuffix || got.Value != "example.com" {
		t.Errorf("quoted rule = %+v", got)
	}
	if got := res.Items[2].Rule; !got.NoResolve {
		t.Errorf("no-resolve lost: %+v", got)
	}
}

func TestParseClashDomain(t *testing.T) {
	content := `payload:
  - '+.example.com'
  - .example.org
  - example.net
  - "*.example.io"
not a domain
`
	res := ParseClashDomain(content)
	if len(res.Items) != 4 {
		t.Fatalf("items = %d: %+v", len(res.Items), res.Items)
	}
	for _, item := range res.Items {
		if item.Rule.Type != ir.TypeDomainSuffix {
			t.Errorf("type = %v", item.Rule.Type)
		}
	}
	if res.Items[3].Rule.Value != "example.io" {
		t.Errorf("wildcard prefix not stripped: %q", res.Items[3].Rule.Value)
	}
}

func TestParseV2Fly(t *testing.T) {
	content := `# data
example.com
full:api.example.com
domain:example.org
keyword:google
regexp:^foo
include:other
invalid domain
`
	res := ParseV2Fly(content)
	if len(res.Items) != 4 {
		t.Fatalf("items = %d: %+v", len(res.Items), res.Items)
	}
	want := []ir.Rule{
		{Type: ir.TypeDomainSuffix, Value: "example.com"},
		{Type: ir.TypeDomain, Value: "api.example.com"},
		{Type: ir.TypeDomainSuffix, Value: "example.org"},
		{Type: ir.TypeDomainKeyword, Value: "google"},
	}
	for i, w := range want {
		if got := res.Items[i].Rule; got != w {
			t.Errorf("item %d = %+v, want %+v", i, got, w)
		}
	}
	if res.Skipped != 3 {
		t.Fatalf("skipped = %d, want 3", res.Skipped)
	}
}

func TestParseV2FlyAttributes(t *testing.T) {
	content := "tiktokw.us @!cn\ndomain:ttcdn-us.com @cn\nfull:api.example.com @ads\nkeyword:goog @cn\n"
	res := ParseV2Fly(content)
	if len(res.Items) != 4 || res.Skipped != 0 {
		t.Fatalf("items = %+v skipped = %d", res.Items, res.Skipped)
	}
	want := []ir.Rule{
		{Type: ir.TypeDomainSuffix, Value: "tiktokw.us"},
		{Type: ir.TypeDomainSuffix, Value: "ttcdn-us.com"},
		{Type: ir.TypeDomain, Value: "api.example.com"},
		{Type: ir.TypeDomainKeyword, Value: "goog"},
	}
	for i, w := range want {
		if got := res.Items[i].Rule; got != w {
			t.Errorf("item %d = %+v, want %+v", i, got, w)
		}
	}
}

func TestParseAdblock(t *testing.T) {
	content := `! comment
[Adblock Plus 2.0]
||example.com^
||ads.example.org^$third-party
@@||good.example.com^
/exact/path
notadomain
`
	res := ParseAdblock(content)
	if len(res.Items) != 2 {
		t.Fatalf("items = %d: %+v", len(res.Items), res.Items)
	}
	if res.Items[0].Rule.Value != "example.com" || res.Items[1].Rule.Value != "ads.example.org" {
		t.Errorf("values = %+v", res.Items)
	}
	if res.Skipped != 3 {
		t.Fatalf("skipped = %d, want 3", res.Skipped)
	}
}

func TestParseHosts(t *testing.T) {
	content := `127.0.0.1 localhost
0.0.0.0 ads.example.com
::1 ip6-localhost
0.0.0.0 tracker.example.org # inline
`
	res := ParseHosts(content)
	if len(res.Items) != 2 {
		t.Fatalf("items = %d: %+v", len(res.Items), res.Items)
	}
	if res.Items[0].Rule.Value != "ads.example.com" || res.Items[1].Rule.Value != "tracker.example.org" {
		t.Errorf("values = %+v", res.Items)
	}
}

func TestParseCIDR(t *testing.T) {
	content := "1.2.3.0/24\n2001:db8::/32\n# comment\n1.2.3.4\n"
	res := ParseCIDR(content)
	if len(res.Items) != 3 {
		t.Fatalf("items = %d: %+v", len(res.Items), res.Items)
	}
	if res.Items[0].Rule.Type != ir.TypeIPCIDR {
		t.Errorf("v4 type = %v", res.Items[0].Rule.Type)
	}
	if res.Items[1].Rule.Type != ir.TypeIPCIDR6 {
		t.Errorf("v6 type = %v", res.Items[1].Rule.Type)
	}
}

func TestParseEmptyAndUnknown(t *testing.T) {
	res := ParseSurge("")
	if len(res.Items) != 0 || res.Skipped != 0 {
		t.Fatalf("empty content produced %+v", res)
	}
	if _, err := Parse("nope", "x"); err == nil {
		t.Fatal("unknown parser accepted")
	}
}

func TestParseCIDRClashPayload(t *testing.T) {
	content := "payload:\n  - '1.0.1.0/24'\n  - \"2001:db8::/32\"\n  - 10.0.0.0/8\n"
	res := ParseCIDR(content)
	if len(res.Items) != 3 || res.Skipped != 0 {
		t.Fatalf("items=%+v skipped=%d", res.Items, res.Skipped)
	}
	if res.Items[0].Rule.Type != ir.TypeIPCIDR || res.Items[0].Rule.Value != "1.0.1.0/24" {
		t.Errorf("first = %+v", res.Items[0].Rule)
	}
	if res.Items[1].Rule.Type != ir.TypeIPCIDR6 {
		t.Errorf("second = %+v", res.Items[1].Rule)
	}
}

func TestParseURLs(t *testing.T) {
	content := `#EXTM3U
#EXTINF:-1,CCTV
http://Example.COM:8080/live/index.m3u8
http://1.2.3.4:6610/stream
udp://tracker.example.net:1337/announce
https://[2001:db8::1]:8443/live
not a url
`
	res := ParseURLs(content)
	if len(res.Items) != 4 {
		t.Fatalf("items=%d: %+v", len(res.Items), res.Items)
	}
	want := []ir.Rule{
		{Type: ir.TypeDomain, Value: "example.com"},
		{Type: ir.TypeIPCIDR, Value: "1.2.3.4/32"},
		{Type: ir.TypeDomain, Value: "tracker.example.net"},
		{Type: ir.TypeIPCIDR6, Value: "2001:db8::1/128"},
	}
	for i, w := range want {
		if got := res.Items[i].Rule; got != w {
			t.Errorf("item %d = %+v, want %+v", i, got, w)
		}
	}
}
