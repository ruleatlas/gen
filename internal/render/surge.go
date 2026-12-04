package render

import (
	"strings"

	"github.com/ruleatlas/gen/internal/ir"
)

type surgeRenderer struct{}

func (surgeRenderer) Name() string { return "surge" }

func (surgeRenderer) Supports(t ir.RuleType) bool { return t.Valid() }

// Render produces the five Surge artifacts. Naming follows SPEC §10.1:
// _Resolve means IP rules WITHOUT no-resolve; _All means all domain types.
func (surgeRenderer) Render(set *ir.RuleSet, opts Options) (Result, error) {
	opts = opts.withDefaults(set)
	all := sortedRules(set.Rules)
	wide := make([]ir.Rule, 0, len(all))
	for _, r := range all {
		if r.Type.IsDomain() {
			if r.Type == ir.TypeDomainSuffix && !strings.Contains(r.Value, ".") {
				wide = append(wide, r)
			}
			continue
		}
		wide = append(wide, r)
	}
	wideMain := dedupeRules(withNoResolve(wide, true))
	wideResolve := dedupeRules(withNoResolve(wide, false))
	allMain := dedupeRules(withNoResolve(all, true))
	allResolve := dedupeRules(withNoResolve(all, false))
	name := opts.Name
	return Result{Outputs: []Output{
		{Path: name + ".list", Content: surgeFile(set, wideMain, opts), Rules: wideMain},
		{Path: name + "_Resolve.list", Content: surgeFile(set, wideResolve, opts), Rules: wideResolve},
		{Path: name + "_All.list", Content: surgeFile(set, allMain, opts), Rules: allMain},
		{Path: name + "_All_Resolve.list", Content: surgeFile(set, allResolve, opts), Rules: allResolve},
		{Path: name + "_Domain.list", Content: surgeDomainFile(set, all, opts), Rules: dedupeRules(domainRules(all))},
	}}, nil
}

func domainRules(rules []ir.Rule) []ir.Rule {
	out := make([]ir.Rule, 0, len(rules))
	for _, r := range rules {
		if r.Type.IsDomain() {
			out = append(out, r)
		}
	}
	return out
}

func surgeFile(set *ir.RuleSet, rules []ir.Rule, opts Options) []byte {
	var b strings.Builder
	b.WriteString(header("#", set, rules, opts))
	b.WriteString(bodySurge(rules))
	return []byte(b.String())
}

func surgeDomainFile(set *ir.RuleSet, rules []ir.Rule, opts Options) []byte {
	domains := sortedRules(domainRules(rules))
	var b strings.Builder
	b.WriteString(header("#", set, domains, opts))
	for _, r := range domains {
		if r.Type == ir.TypeDomainSuffix {
			b.WriteByte('.')
		}
		b.WriteString(r.Value)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
