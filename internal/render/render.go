// Package render turns rule sets into client-specific files.
package render

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ruleatlas/gen/internal/ir"
)

// Options carries identity and clock information for rendering.
type Options struct {
	Author  string
	RepoURL string
	Name    string
	Policy  string // Quantumult X policy column
	Now     time.Time
}

func (o Options) withDefaults(set *ir.RuleSet) Options {
	if o.Author == "" {
		o.Author = "ruleatlas"
	}
	if o.RepoURL == "" {
		o.RepoURL = "https://github.com/ruleatlas/rules"
	}
	if o.Name == "" && set != nil {
		o.Name = set.Name
	}
	if o.Policy == "" {
		o.Policy = "Proxy"
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	return o
}

// Output is one rendered file. Rules records the exact rules represented by
// the file, enabling byte-level self-checks after rendering.
type Output struct {
	Path    string
	Content []byte
	Rules   []ir.Rule
}

// Result is the renderer outcome. Dropped rules are reported, never silent.
type Result struct {
	Outputs []Output
	Dropped []ir.Rule
}

// Renderer is implemented by each client platform.
type Renderer interface {
	Name() string
	Supports(ir.RuleType) bool
	Render(set *ir.RuleSet, opts Options) (Result, error)
}

var platforms = []Renderer{
	surgeRenderer{},
	clashRenderer{},
	loonRenderer{},
	quantumultXRenderer{},
	adGuardRenderer{},
	singboxRenderer{},
}

// Platforms returns all built-in renderers in stable order.
func Platforms() []Renderer {
	out := make([]Renderer, len(platforms))
	copy(out, platforms)
	return out
}

// Get looks up a renderer by name.
func Get(name string) (Renderer, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, p := range platforms {
		if strings.ToLower(p.Name()) == name {
			return p, true
		}
	}
	return nil, false
}

// filterSupported removes rules the platform cannot express.
func filterSupported(set *ir.RuleSet, p Renderer) ([]ir.Rule, []ir.Rule) {
	kept := make([]ir.Rule, 0, len(set.Rules))
	var dropped []ir.Rule
	for _, r := range set.Rules {
		if p.Supports(r.Type) {
			kept = append(kept, r)
		} else {
			dropped = append(dropped, r)
		}
	}
	return kept, dropped
}

func sortedRules(rules []ir.Rule) []ir.Rule {
	out := make([]ir.Rule, len(rules))
	copy(out, rules)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := a.Type.Rank(), b.Type.Rank(); ra != rb {
			return ra < rb
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return !a.NoResolve && b.NoResolve
	})
	return out
}

func utc8(t time.Time) string {
	zone := time.FixedZone("UTC+8", 8*60*60)
	return t.In(zone).Format("2006-01-02 15:04:05")
}

// header builds the metadata block with alphabetically ordered counts and
// TOTAL last.
func header(comment string, set *ir.RuleSet, rules []ir.Rule, opts Options) string {
	opts = opts.withDefaults(set)
	counts := make(map[string]int)
	total := 0
	for _, r := range rules {
		counts[r.Type.String()]++
		total++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	writeHeaderLine(&b, comment, "NAME", opts.Name)
	writeHeaderLine(&b, comment, "AUTHOR", opts.Author)
	writeHeaderLine(&b, comment, "REPO", opts.RepoURL)
	writeHeaderLine(&b, comment, "UPDATED", utc8(opts.Now))
	for _, key := range keys {
		writeHeaderLine(&b, comment, key, strconv.Itoa(counts[key]))
	}
	writeHeaderLine(&b, comment, "TOTAL", strconv.Itoa(total))
	return b.String()
}

func writeHeaderLine(b *strings.Builder, comment, key, value string) {
	b.WriteString(comment)
	b.WriteByte(' ')
	b.WriteString(key)
	b.WriteString(": ")
	b.WriteString(value)
	b.WriteByte('\n')
}

// bodySurge renders rules grouped by type, each group sorted by value.
func bodySurge(rules []ir.Rule) string {
	sorted := sortedRules(rules)
	var b strings.Builder
	for _, typ := range ir.TypeOrder {
		for _, r := range sorted {
			if r.Type != typ {
				continue
			}
			b.WriteString(r.String())
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// withNoResolve returns a copy where every IP rule carries the requested
// no-resolve flag. Main variants force it on; _Resolve variants force it off.
func withNoResolve(rules []ir.Rule, noResolve bool) []ir.Rule {
	out := make([]ir.Rule, len(rules))
	copy(out, rules)
	for i := range out {
		if out[i].Type.IsIP() {
			out[i].NoResolve = noResolve
		}
	}
	return out
}

// dedupeRules removes duplicates by (type, value, no-resolve). Forcing the
// modifier can make two source variants collide; the output must contain one.
func dedupeRules(rules []ir.Rule) []ir.Rule {
	seen := make(map[ir.Key]struct{}, len(rules))
	out := make([]ir.Rule, 0, len(rules))
	for _, r := range rules {
		key := r.Key()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, r)
	}
	return out
}
