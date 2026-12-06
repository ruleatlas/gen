// Package match audits Surge configuration references against the artifacts
// generated in an output repository such as rules-out.
package match

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultBaseURL is the raw URL prefix of the published artifacts.
const DefaultBaseURL = "https://raw.githubusercontent.com/ruleatlas/rules-out/master"

// Status classifies how a configuration reference resolves.
type Status string

const (
	StatusOK           Status = "ok"
	StatusMissingSet   Status = "missing-set"
	StatusMissingFile  Status = "missing-file"
	StatusInvalidUsage Status = "invalid-usage"
	StatusUnpaired     Status = "unpaired"
	StatusExternal     Status = "external"
)

// Ref is one rule-set reference extracted from a configuration or list.
type Ref struct {
	Line   int
	Kind   string // RULE-SET, DOMAIN-SET, or empty for a bare list entry
	Raw    string // reference as written (URL, path or name)
	Policy string
}

// Result is the resolution outcome for one Ref.
type Result struct {
	Ref        Ref
	Set        string
	File       string
	Status     Status
	Suggestion string
}

// ParseConfig reads Surge configuration text and returns its RULE-SET and
// DOMAIN-SET references. Lines in any section are considered so that a pasted
// rule block works without a [Rule] header; comments are skipped.
func ParseConfig(r io.Reader) ([]Ref, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var refs []Ref
	for i, raw := range strings.Split(string(data), "\n") {
		line := trimLine(raw)
		if line == "" || isComment(line) {
			continue
		}
		parts := strings.SplitN(line, ",", 3)
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		if kind != "RULE-SET" && kind != "DOMAIN-SET" {
			continue
		}
		if len(parts) < 2 {
			continue
		}
		ref := Ref{Line: i + 1, Kind: kind, Raw: strings.TrimSpace(parts[1])}
		if ref.Raw == "" {
			continue
		}
		if len(parts) == 3 {
			ref.Policy = strings.TrimSpace(strings.SplitN(parts[2], ",", 2)[0])
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

// ParseList reads one reference per line. Comments (#, //, ;, !) are skipped.
func ParseList(r io.Reader) ([]Ref, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var refs []Ref
	for i, raw := range strings.Split(string(data), "\n") {
		line := trimLine(raw)
		if line == "" || isComment(line) {
			continue
		}
		refs = append(refs, Ref{Line: i + 1, Raw: line})
	}
	return refs, nil
}

// LooksLikeConfig reports whether text is a Surge configuration rather than a
// bare reference list.
func LooksLikeConfig(text []byte) bool {
	for _, raw := range strings.Split(string(text), "\n") {
		line := trimLine(raw)
		if line == "" || isComment(line) {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			return true
		}
		parts := strings.SplitN(line, ",", 2)
		kind := strings.ToUpper(strings.TrimSpace(parts[0]))
		if kind == "RULE-SET" || kind == "DOMAIN-SET" {
			return true
		}
	}
	return false
}

// Index is a snapshot of one platform directory: set name -> artifact files.
type Index struct {
	platform string
	sets     map[string][]string
	lower    map[string]string
}

// LoadIndex scans <outDir>/<platform> for rule-set directories.
func LoadIndex(outDir, platform string) (*Index, error) {
	root := filepath.Join(outDir, platform)
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("read artifact directory %s: %w", root, err)
	}
	idx := &Index{
		platform: platform,
		sets:     make(map[string][]string, len(entries)),
		lower:    make(map[string]string, len(entries)),
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, entry.Name()))
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(files))
		for _, file := range files {
			if !file.IsDir() && !strings.EqualFold(file.Name(), "README.md") {
				names = append(names, file.Name())
			}
		}
		sort.Strings(names)
		idx.sets[entry.Name()] = names
		idx.lower[strings.ToLower(entry.Name())] = entry.Name()
	}
	return idx, nil
}

// SetNames returns all set names sorted.
func (idx *Index) SetNames() []string {
	names := make([]string, 0, len(idx.sets))
	for name := range idx.sets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ResolveAll resolves every reference, then flags base lists that omit the
// companion _Domain.list that Surge needs for domain rules to take effect.
func (idx *Index) ResolveAll(refs []Ref) []Result {
	results := make([]Result, 0, len(refs))
	paired := make(map[string]bool)
	selfContained := make(map[string]bool)
	for _, ref := range refs {
		res := idx.resolve(ref)
		results = append(results, res)
		if res.Status != StatusOK {
			continue
		}
		switch {
		case ref.Kind == "DOMAIN-SET" && res.File == res.Set+"_Domain.list":
			paired[res.Set] = true
		case ref.Kind == "RULE-SET" && (res.File == res.Set+"_All.list" || res.File == res.Set+"_All_Resolve.list"):
			selfContained[res.Set] = true
		}
	}
	for i := range results {
		res := &results[i]
		if res.Status != StatusOK || res.Ref.Kind != "RULE-SET" {
			continue
		}
		if res.File != res.Set+".list" && res.File != res.Set+"_Resolve.list" {
			continue
		}
		if paired[res.Set] || selfContained[res.Set] || !has(idx.sets[res.Set], res.Set+"_Domain.list") {
			continue
		}
		res.Status = StatusUnpaired
		if has(idx.sets[res.Set], res.Set+"_All.list") {
			res.Suggestion = fmt.Sprintf("pair with DOMAIN-SET %s_Domain.list or use %s_All.list", res.Set, res.Set)
		} else {
			res.Suggestion = fmt.Sprintf("pair with DOMAIN-SET %s_Domain.list", res.Set)
		}
	}
	return results
}

// Snippet renders a Surge [Rule] block for the resolved sets, keeping the
// order in which sets first appear. Every set is paired with its _Domain.list
// when both files exist, otherwise the self-contained _All.list is preferred.
// Sets that exist on disk are emitted even when the original reference used a
// missing variant or an invalid directive, so the snippet doubles as a fix.
func (idx *Index) Snippet(results []Result, baseURL, policy string) string {
	baseURL = strings.TrimSuffix(baseURL, "/")
	seen := make(map[string]bool)
	var b strings.Builder
	for _, res := range results {
		if res.Set == "" || seen[res.Set] {
			continue
		}
		files, ok := idx.sets[res.Set]
		if !ok {
			continue
		}
		seen[res.Set] = true
		p := res.Ref.Policy
		if p == "" {
			p = policy
		}
		base := baseURL + "/" + idx.platform + "/" + res.Set + "/"
		switch {
		case has(files, res.Set+".list") && has(files, res.Set+"_Domain.list"):
			fmt.Fprintf(&b, "RULE-SET,%s%s.list,%s\n", base, res.Set, p)
			fmt.Fprintf(&b, "DOMAIN-SET,%s%s_Domain.list,%s\n", base, res.Set, p)
		case has(files, res.Set+"_All.list"):
			fmt.Fprintf(&b, "RULE-SET,%s%s_All.list,%s\n", base, res.Set, p)
		case has(files, res.Set+"_Domain.list"):
			fmt.Fprintf(&b, "DOMAIN-SET,%s%s_Domain.list,%s\n", base, res.Set, p)
		case has(files, res.Set+".list"):
			fmt.Fprintf(&b, "RULE-SET,%s%s.list,%s\n", base, res.Set, p)
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "# generated by ruleg match\n" + b.String()
}

func (idx *Index) resolve(ref Ref) Result {
	res := Result{Ref: ref}
	set, file, external := idx.locate(ref.Raw)
	if external {
		res.Status = StatusExternal
		res.Suggestion = "not a " + idx.platform + " artifact reference"
		return res
	}
	res.Set, res.File = set, file
	files, ok := idx.sets[set]
	if !ok {
		res.Status = StatusMissingSet
		if actual, ok := idx.lower[strings.ToLower(set)]; ok {
			res.Suggestion = fmt.Sprintf("case mismatch: use %q", actual)
		} else if guess := nearestSet(set, idx.SetNames()); guess != "" {
			res.Suggestion = fmt.Sprintf("did you mean %q?", guess)
		}
		return res
	}
	if file == "" {
		res.Status = StatusOK
		return res
	}
	exists, caseMatch := lookupFile(files, file)
	if !exists {
		res.Status = StatusMissingFile
		if caseMatch != "" {
			res.Suggestion = fmt.Sprintf("case mismatch: use %q", caseMatch)
		} else {
			res.Suggestion = missingFileHint(set, file, files)
		}
		return res
	}
	if issue := usageIssue(ref.Kind, file); issue != "" {
		res.Status = StatusInvalidUsage
		res.Suggestion = issue
		return res
	}
	res.Status = StatusOK
	return res
}

// locate extracts a set and file from a reference. References with a path are
// matched by their <platform>/<Set>/<File> segment so CDNs and mirrors work;
// bare names are matched against set directories directly.
func (idx *Index) locate(raw string) (set, file string, external bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", true
	}
	if strings.ContainsAny(raw, "/\\") {
		set, file, ok := idx.extract(raw)
		if !ok {
			return "", "", true
		}
		return set, file, false
	}
	if base, ok := stripVariant(raw); ok {
		return base, raw, false
	}
	return raw, "", false
}

func (idx *Index) extract(raw string) (set, file string, ok bool) {
	path := raw
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" {
		path = u.Path
	} else if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	segments := strings.Split(strings.Trim(path, "/"), "/")
	for i := range segments {
		if !strings.EqualFold(segments[i], idx.platform) {
			continue
		}
		if len(segments)-i != 3 {
			return "", "", false
		}
		return segments[i+1], segments[i+2], true
	}
	return "", "", false
}

// stripVariant splits <Set>_Variant.list style names into the set name.
func stripVariant(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, suffix := range []string{"_all_resolve.list", "_all.list", "_resolve.list", "_domain.list", ".list", ".yaml", ".txt", ".json", ".srs"} {
		if strings.HasSuffix(lower, suffix) && len(name) > len(suffix) {
			return name[:len(name)-len(suffix)], true
		}
	}
	return "", false
}

func usageIssue(kind, file string) string {
	domainFile := strings.HasSuffix(file, "_Domain.list")
	switch kind {
	case "RULE-SET":
		if domainFile {
			return "_Domain.list requires DOMAIN-SET"
		}
	case "DOMAIN-SET":
		if !domainFile {
			return "DOMAIN-SET requires a _Domain.list file"
		}
	}
	return ""
}

func lookupFile(files []string, name string) (exists bool, caseMatch string) {
	for _, f := range files {
		if f == name {
			return true, ""
		}
	}
	for _, f := range files {
		if strings.EqualFold(f, name) {
			return false, f
		}
	}
	return false, ""
}

func missingFileHint(set, file string, files []string) string {
	if len(files) == 0 {
		return "set has no artifacts"
	}
	if strings.HasSuffix(file, "_Domain.list") && has(files, set+"_All.list") {
		return "no domain-only artifact; use " + set + "_All.list"
	}
	return "available: " + strings.Join(files, ", ")
}

func nearestSet(name string, names []string) string {
	lower := strings.ToLower(name)
	best, bestDist := "", 3
	for _, cand := range names {
		if d := levenshtein(lower, strings.ToLower(cand)); d < bestDist {
			best, bestDist = cand, d
		}
	}
	return best
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			curr[j] = min(prev[j]+1, curr[j-1]+1, prev[j-1]+cost)
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

func has(list []string, name string) bool {
	for _, item := range list {
		if item == name {
			return true
		}
	}
	return false
}

func trimLine(raw string) string {
	return strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
}

func isComment(line string) bool {
	for _, prefix := range []string{"#", "//", ";", "!"} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}
