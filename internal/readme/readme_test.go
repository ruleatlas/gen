package readme

import (
	"strings"
	"testing"
)

const base = "https://raw.githubusercontent.com/ruleatlas/rules-out/master"

func render(t *testing.T, platform string, files ...string) string {
	t.Helper()
	out, err := Render(Input{
		Platform: platform,
		Set:      "Anthropic",
		BaseURL:  base,
		Policy:   "Proxy",
		Files:    files,
	})
	if err != nil {
		t.Fatalf("Render(%s): %v", platform, err)
	}
	return string(out)
}

func wantContains(t *testing.T, doc string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(doc, want) {
			t.Errorf("document missing %q\n%s", want, doc)
		}
	}
}

func TestSurgePairsListWithDomain(t *testing.T) {
	doc := render(t, "surge",
		"Anthropic.list", "Anthropic_Resolve.list",
		"Anthropic_All.list", "Anthropic_All_Resolve.list",
		"Anthropic_Domain.list")
	wantContains(t, doc,
		"RULE-SET,"+base+"/surge/Anthropic/Anthropic.list,Proxy",
		"DOMAIN-SET,"+base+"/surge/Anthropic/Anthropic_Domain.list,Proxy",
		"RULE-SET,"+base+"/surge/Anthropic/Anthropic_All.list,Proxy",
		"不要只加载")
}

func TestSurgeDomainOnlyFallsBackToAll(t *testing.T) {
	doc := render(t, "surge",
		"Anthropic_All.list", "Anthropic_All_Resolve.list", "Anthropic_Domain.list")
	wantContains(t, doc,
		"| `Anthropic.list` | 未生成 |",
		"RULE-SET,"+base+"/surge/Anthropic/Anthropic_All.list,Proxy",
		"DOMAIN-SET,"+base+"/surge/Anthropic/Anthropic_Domain.list,Proxy")
	if strings.Contains(doc, "RULE-SET,"+base+"/surge/Anthropic/Anthropic.list,Proxy") {
		t.Fatalf("pure-domain set should not recommend the missing .list\n%s", doc)
	}
}

func TestSurgeNonDomainOnlyUsesList(t *testing.T) {
	doc := render(t, "surge",
		"Anthropic.list", "Anthropic_Resolve.list",
		"Anthropic_All.list", "Anthropic_All_Resolve.list")
	wantContains(t, doc, "RULE-SET,"+base+"/surge/Anthropic/Anthropic.list,Proxy")
	if strings.Contains(doc, "DOMAIN-SET,") {
		t.Fatalf("non-domain set should not recommend DOMAIN-SET\n%s", doc)
	}
}

func TestClashConfig(t *testing.T) {
	doc := render(t, "clash", "Anthropic.yaml")
	wantContains(t, doc,
		"behavior: classical",
		"url: "+base+"/clash/Anthropic/Anthropic.yaml",
		"- RULE-SET,anthropic,Proxy")
}

func TestLoonConfig(t *testing.T) {
	doc := render(t, "loon", "Anthropic.list")
	wantContains(t, doc,
		"[Rule]",
		"RULE-SET,"+base+"/loon/Anthropic/Anthropic.list,Proxy")
}

func TestQuantumultXConfig(t *testing.T) {
	doc := render(t, "quantumultx", "Anthropic.list")
	wantContains(t, doc,
		"[filter_remote]",
		base+"/qx/Anthropic/Anthropic.list, tag=Anthropic, force-policy=Proxy, enabled=true")
}

func TestAdGuardUsage(t *testing.T) {
	doc := render(t, "adguard", "Anthropic.txt")
	wantContains(t, doc,
		"AdGuard Home",
		base+"/adguard/Anthropic/Anthropic.txt")
}

func TestSingboxPrefersSRS(t *testing.T) {
	doc := render(t, "singbox", "Anthropic.json", "Anthropic.srs")
	wantContains(t, doc,
		`"format": "binary"`,
		`"url": "`+base+`/singbox/Anthropic/Anthropic.srs"`,
		`"tag": "anthropic"`,
		"Anthropic.json")
}

func TestPlatformDocs(t *testing.T) {
	cases := []struct {
		platform string
		heading  string
		want     string
	}{
		{"surge", "# Surge", "surge/<Name>/<Name>_All.list,Proxy"},
		{"clash", "# Clash", "behavior: classical"},
		{"loon", "# Loon", "loon/<Name>/<Name>.list,Proxy"},
		{"quantumultx", "# Quantumult X", "qx/<Name>/<Name>.list, tag=<Name>"},
		{"adguard", "# AdGuard", "adguard/<Name>/<Name>.txt"},
		{"singbox", "# sing-box", `"format": "binary"`},
	}
	for _, tc := range cases {
		doc, err := PlatformDoc(tc.platform, base, "Proxy")
		if err != nil {
			t.Fatalf("PlatformDoc(%s): %v", tc.platform, err)
		}
		wantContains(t, string(doc), tc.heading, base+"/"+Directory(tc.platform)+"/", tc.want)
	}
	if _, err := PlatformDoc("nope", base, "Proxy"); err == nil {
		t.Fatal("expected error for unsupported platform")
	}
}

func TestUnsupportedPlatform(t *testing.T) {
	if _, err := Render(Input{Platform: "nope", Set: "X"}); err == nil {
		t.Fatal("expected error for unsupported platform")
	}
}

func TestDirectoryMapping(t *testing.T) {
	if got := Directory("quantumultx"); got != "qx" {
		t.Fatalf("Directory(quantumultx) = %q", got)
	}
	if got := Directory("surge"); got != "surge" {
		t.Fatalf("Directory(surge) = %q", got)
	}
}
