package match

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testIndex(t *testing.T) *Index {
	t.Helper()
	dir := t.TempDir()
	write := func(rel string) {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"Apple.list", "Apple_Resolve.list", "Apple_All.list", "Apple_All_Resolve.list", "Apple_Domain.list"} {
		write("surge/Apple/" + name)
	}
	write("surge/Apple/README.md")
	write("surge/China/China_All.list")
	write("surge/China/China_Domain.list")
	idx, err := LoadIndex(dir, "surge")
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func TestLoadIndexSkipsReadme(t *testing.T) {
	idx := testIndex(t)
	for _, name := range idx.sets["Apple"] {
		if strings.EqualFold(name, "README.md") {
			t.Fatalf("README.md leaked into the artifact index: %v", idx.sets["Apple"])
		}
	}
}

func TestParseConfig(t *testing.T) {
	text := "# comment\r\n" +
		"[General]\r\n" +
		"loglevel = notify\r\n" +
		"\r\n" +
		"[Rule]\r\n" +
		"RULE-SET,https://example.com/surge/Apple/Apple.list,Proxy\r\n" +
		"DOMAIN-SET,https://example.com/surge/Apple/Apple_Domain.list,DIRECT\r\n" +
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\r\n" +
		"RULE-SET,https://example.com/other.list,Proxy,no-resolve\r\n"
	refs, err := ParseConfig(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	want := []Ref{
		{Line: 6, Kind: "RULE-SET", Raw: "https://example.com/surge/Apple/Apple.list", Policy: "Proxy"},
		{Line: 7, Kind: "DOMAIN-SET", Raw: "https://example.com/surge/Apple/Apple_Domain.list", Policy: "DIRECT"},
		{Line: 9, Kind: "RULE-SET", Raw: "https://example.com/other.list", Policy: "Proxy"},
	}
	if len(refs) != len(want) {
		t.Fatalf("got %d refs, want %d: %+v", len(refs), len(want), refs)
	}
	for i := range want {
		if refs[i] != want[i] {
			t.Errorf("ref %d = %+v, want %+v", i, refs[i], want[i])
		}
	}
}

func TestLooksLikeConfig(t *testing.T) {
	cases := []struct {
		text string
		want bool
	}{
		{"[Rule]\nRULE-SET,x,Proxy\n", true},
		{"RULE-SET,x,Proxy\n", true},
		{"Apple\nChinaMax\n", false},
		{"https://example.com/surge/Apple/Apple.list\n", false},
	}
	for _, tc := range cases {
		if got := LooksLikeConfig([]byte(tc.text)); got != tc.want {
			t.Errorf("LooksLikeConfig(%q) = %v, want %v", tc.text, got, tc.want)
		}
	}
}

func TestResolve(t *testing.T) {
	idx := testIndex(t)
	const prefix = "https://raw.githubusercontent.com/ruleatlas/rules-out/master"
	cases := []struct {
		name       string
		ref        Ref
		status     Status
		set, file  string
		suggestion string
	}{
		{"url ok", Ref{Kind: "RULE-SET", Raw: prefix + "/surge/Apple/Apple.list"}, StatusOK, "Apple", "Apple.list", ""},
		{"cdn and query", Ref{Kind: "RULE-SET", Raw: "https://cdn.jsdelivr.net/gh/ruleatlas/rules-out@master/surge/Apple/Apple_All.list?x=1"}, StatusOK, "Apple", "Apple_All.list", ""},
		{"bare set", Ref{Raw: "Apple"}, StatusOK, "Apple", "", ""},
		{"bare variant", Ref{Raw: "Apple_All.list"}, StatusOK, "Apple", "Apple_All.list", ""},
		{"domain via rule-set", Ref{Kind: "RULE-SET", Raw: prefix + "/surge/Apple/Apple_Domain.list"}, StatusInvalidUsage, "Apple", "Apple_Domain.list", "DOMAIN-SET"},
		{"all via domain-set", Ref{Kind: "DOMAIN-SET", Raw: prefix + "/surge/Apple/Apple_All.list"}, StatusInvalidUsage, "Apple", "Apple_All.list", "_Domain.list"},
		{"missing variant", Ref{Kind: "RULE-SET", Raw: prefix + "/surge/China/China.list"}, StatusMissingFile, "China", "China.list", "available"},
		{"missing set", Ref{Kind: "RULE-SET", Raw: prefix + "/surge/Appel/Appel.list"}, StatusMissingSet, "Appel", "Appel.list", `did you mean "Apple"`},
		{"case mismatch", Ref{Raw: "apple"}, StatusMissingSet, "apple", "", "case mismatch"},
		{"external", Ref{Kind: "RULE-SET", Raw: "https://example.com/other.list"}, StatusExternal, "", "", "not a surge"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := idx.resolve(tc.ref)
			if got.Status != tc.status || got.Set != tc.set || got.File != tc.file {
				t.Fatalf("got status=%s set=%q file=%q, want status=%s set=%q file=%q",
					got.Status, got.Set, got.File, tc.status, tc.set, tc.file)
			}
			if tc.suggestion != "" && !strings.Contains(got.Suggestion, tc.suggestion) {
				t.Errorf("suggestion %q does not contain %q", got.Suggestion, tc.suggestion)
			}
		})
	}
}

func TestResolveAllUnpaired(t *testing.T) {
	idx := testIndex(t)
	base := Ref{Kind: "RULE-SET", Raw: "https://x/surge/Apple/Apple.list"}
	domain := Ref{Kind: "DOMAIN-SET", Raw: "https://x/surge/Apple/Apple_Domain.list"}

	results := idx.ResolveAll([]Ref{base})
	if results[0].Status != StatusUnpaired {
		t.Fatalf("status = %s, want unpaired", results[0].Status)
	}
	if !strings.Contains(results[0].Suggestion, "Apple_All.list") {
		t.Errorf("suggestion = %q, want mention of Apple_All.list", results[0].Suggestion)
	}

	results = idx.ResolveAll([]Ref{base, domain})
	if results[0].Status != StatusOK || results[1].Status != StatusOK {
		t.Fatalf("statuses = %s, %s; want ok, ok", results[0].Status, results[1].Status)
	}

	all := Ref{Kind: "RULE-SET", Raw: "https://x/surge/Apple/Apple_All.list"}
	results = idx.ResolveAll([]Ref{base, all})
	if results[0].Status != StatusOK {
		t.Fatalf("status = %s, want ok when _All.list is also loaded", results[0].Status)
	}
}

func TestSnippet(t *testing.T) {
	idx := testIndex(t)
	results := idx.ResolveAll([]Ref{
		{Kind: "RULE-SET", Raw: "https://x/surge/Apple/Apple.list", Policy: "DIRECT"},
		{Raw: "China"},
	})
	got := idx.Snippet(results, "https://example.com/base/", "Proxy")
	want := "# generated by ruleg match\n" +
		"RULE-SET,https://example.com/base/surge/Apple/Apple.list,DIRECT\n" +
		"DOMAIN-SET,https://example.com/base/surge/Apple/Apple_Domain.list,DIRECT\n" +
		"RULE-SET,https://example.com/base/surge/China/China_All.list,Proxy\n"
	if got != want {
		t.Errorf("snippet =\n%s\nwant\n%s", got, want)
	}
}

func TestSnippetSkipsUnmatched(t *testing.T) {
	idx := testIndex(t)
	results := idx.ResolveAll([]Ref{{Kind: "RULE-SET", Raw: "https://x/surge/Appel/Appel.list"}})
	if got := idx.Snippet(results, DefaultBaseURL, "Proxy"); got != "" {
		t.Errorf("snippet = %q, want empty", got)
	}
}
