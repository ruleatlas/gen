package render

import (
	"strings"

	"github.com/ruleatlas/gen/internal/ir"
)

type clashRenderer struct{}

func (clashRenderer) Name() string { return "clash" }

func (clashRenderer) Supports(t ir.RuleType) bool {
	switch t {
	case ir.TypeURLRegex, ir.TypeUserAgent, ir.TypeAnd:
		return false
	}
	return t.Valid()
}

func (clashRenderer) Render(set *ir.RuleSet, opts Options) (Result, error) {
	opts = opts.withDefaults(set)
	kept, dropped := filterSupported(set, clashRenderer{})
	kept = sortedRules(dedupeRules(withNoResolve(kept, true)))
	var b strings.Builder
	b.WriteString(header("#", set, kept, opts))
	b.WriteString("payload:\n")
	for _, r := range kept {
		b.WriteString("  - ")
		b.WriteString(r.String())
		b.WriteByte('\n')
	}
	return Result{Outputs: []Output{{Path: opts.Name + ".yaml", Content: []byte(b.String()), Rules: kept}}, Dropped: dropped}, nil
}

type loonRenderer struct{}

func (loonRenderer) Name() string { return "loon" }

func (loonRenderer) Supports(t ir.RuleType) bool { return t.Valid() && t != ir.TypeAnd }

func (loonRenderer) Render(set *ir.RuleSet, opts Options) (Result, error) {
	opts = opts.withDefaults(set)
	kept, dropped := filterSupported(set, loonRenderer{})
	kept = dedupeRules(withNoResolve(kept, true))
	var b strings.Builder
	b.WriteString(header("#", set, kept, opts))
	b.WriteString(bodySurge(kept))
	return Result{Outputs: []Output{{Path: opts.Name + ".list", Content: []byte(b.String()), Rules: kept}}, Dropped: dropped}, nil
}

type quantumultXRenderer struct{}

func (quantumultXRenderer) Name() string { return "quantumultx" }

func (quantumultXRenderer) Supports(t ir.RuleType) bool {
	switch t {
	case ir.TypeDomain, ir.TypeDomainSuffix, ir.TypeDomainKeyword,
		ir.TypeIPCIDR, ir.TypeIPCIDR6, ir.TypeURLRegex, ir.TypeUserAgent:
		return true
	}
	return false
}

func (quantumultXRenderer) Render(set *ir.RuleSet, opts Options) (Result, error) {
	opts = opts.withDefaults(set)
	kept, dropped := filterSupported(set, quantumultXRenderer{})
	kept = sortedRules(dedupeRules(withNoResolve(kept, true)))
	var b strings.Builder
	b.WriteString(header("#", set, kept, opts))
	for _, r := range kept {
		b.WriteString(qxType(r.Type))
		b.WriteByte(',')
		b.WriteString(r.Value)
		b.WriteByte(',')
		b.WriteString(opts.Policy)
		if r.NoResolve && r.Type.IsIP() {
			b.WriteString(",no-resolve")
		}
		b.WriteByte('\n')
	}
	return Result{Outputs: []Output{{Path: opts.Name + ".list", Content: []byte(b.String()), Rules: kept}}, Dropped: dropped}, nil
}

func qxType(t ir.RuleType) string {
	switch t {
	case ir.TypeDomain:
		return "HOST"
	case ir.TypeDomainSuffix:
		return "HOST-SUFFIX"
	case ir.TypeDomainKeyword:
		return "HOST-KEYWORD"
	case ir.TypeIPCIDR6:
		return "IP6-CIDR"
	}
	return t.String()
}

type adGuardRenderer struct{}

func (adGuardRenderer) Name() string { return "adguard" }

func (adGuardRenderer) Supports(t ir.RuleType) bool {
	return t == ir.TypeDomain || t == ir.TypeDomainSuffix
}

func (adGuardRenderer) Render(set *ir.RuleSet, opts Options) (Result, error) {
	opts = opts.withDefaults(set)
	kept, dropped := filterSupported(set, adGuardRenderer{})
	kept = sortedRules(kept)
	var b strings.Builder
	b.WriteString(header("!", set, kept, opts))
	for _, r := range kept {
		b.WriteString("||")
		b.WriteString(r.Value)
		b.WriteString("^\n")
	}
	return Result{Outputs: []Output{{Path: opts.Name + ".txt", Content: []byte(b.String()), Rules: kept}}, Dropped: dropped}, nil
}
