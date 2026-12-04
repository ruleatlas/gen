package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/ruleatlas/gen/internal/build"
	"github.com/ruleatlas/gen/internal/ir"
	"github.com/ruleatlas/gen/internal/normalize"
	"github.com/ruleatlas/gen/internal/parse"
)

func runExplain(args []string) error {
	fs := newFlagSet("explain")
	var (
		rulesDir  = fs.String("rules-dir", ".", "data repository root")
		setName   = fs.String("set", "", "rule set name")
		ruleArg   = fs.String("rule", "", "rule value, or TYPE,value")
		typeArg   = fs.String("type", "", "restrict to a rule type")
		cacheDir  = fs.String("cache", "", "source cache directory")
		vendorDir = fs.String("vendor", "", "submodule vendor directory")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *setName == "" || *ruleArg == "" {
		return fmt.Errorf("explain requires --set and --rule")
	}
	if *cacheDir == "" {
		*cacheDir = filepath.Join(*rulesDir, ".cache")
	}

	builder, err := build.New(build.Options{
		RulesDir:  *rulesDir,
		CacheDir:  *cacheDir,
		VendorDir: *vendorDir,
		CacheTTL:  6 * time.Hour,
	})
	if err != nil {
		return err
	}
	ctx := context.Background()
	if err := builder.Prepare(ctx, []string{*setName}); err != nil {
		return err
	}
	raw, final, _, err := builder.Resolve(ctx, *setName)
	if err != nil {
		return err
	}

	target, hasType, err := parseTarget(*ruleArg, *typeArg)
	if err != nil {
		return err
	}
	matches := findRules(final, target, hasType)
	if len(matches) == 0 {
		if rawMatches := findRules(raw, target, hasType); len(rawMatches) > 0 {
			for _, r := range rawMatches {
				fmt.Printf("%s\n  %s\n", r.Value, r.Type)
				printOrigins(raw, r)
				fmt.Printf("  <- 已被收敛移除: %s\n", removalReason(raw, r))
			}
			return nil
		}
		return fmt.Errorf("%s not found in set %s", target.Value, *setName)
	}

	for _, r := range matches {
		fmt.Printf("%s\n  %s\n", r.Value, r.Type)
		if def, ok := builder.Definition(*setName); ok && def.File != "" {
			fmt.Printf("  <- %s\n", displayPath(def.File, *rulesDir))
		}
		printOrigins(final, r)
		fmt.Printf("  <- %s\n", retentionReason(final, r))
	}
	return nil
}

func parseTarget(arg, typeName string) (ir.Rule, bool, error) {
	if typeName != "" {
		typ, ok := ir.ParseRuleType(typeName)
		if !ok {
			return ir.Rule{}, false, fmt.Errorf("unknown rule type %q", typeName)
		}
		value := strings.TrimSpace(arg)
		if strings.Contains(value, ",") {
			parts := strings.SplitN(value, ",", 2)
			if _, ok := ir.ParseRuleType(parts[0]); ok {
				value = strings.TrimSpace(parts[1])
			}
		}
		if normalized, ok := normalize.Rule(ir.Rule{Type: typ, Value: value}); ok {
			return normalized, true, nil
		}
		return ir.Rule{Type: typ, Value: value}, true, nil
	}
	if strings.Contains(arg, ",") {
		parsed := parse.ParseSurge(arg)
		if len(parsed.Items) == 0 {
			return ir.Rule{}, false, fmt.Errorf("cannot parse rule %q", arg)
		}
		rule := parsed.Items[0].Rule
		if normalized, ok := normalize.Rule(rule); ok {
			rule = normalized
		}
		return rule, true, nil
	}
	value := strings.TrimSpace(arg)
	rule := ir.Rule{Type: ir.TypeDomainSuffix, Value: value}
	if normalized, ok := normalize.Rule(rule); ok {
		value = normalized.Value
	}
	return ir.Rule{Value: value}, false, nil
}

func findRules(set *ir.RuleSet, target ir.Rule, hasType bool) []ir.Rule {
	var out []ir.Rule
	for _, r := range set.Rules {
		if hasType && r.Type != target.Type {
			continue
		}
		if equalValue(r, target.Value) {
			out = append(out, r)
		}
	}
	return out
}

func equalValue(r ir.Rule, value string) bool {
	switch r.Type {
	case ir.TypeDomain, ir.TypeDomainSuffix, ir.TypeDomainKeyword:
		return strings.EqualFold(r.Value, value)
	default:
		return r.Value == value
	}
}

func printOrigins(set *ir.RuleSet, r ir.Rule) {
	for _, origin := range set.Origins(r.Key()) {
		if origin.Line > 0 {
			fmt.Printf("  <- %s  line %d\n", origin.Source, origin.Line)
		} else {
			fmt.Printf("  <- %s\n", origin.Source)
		}
	}
}

func retentionReason(set *ir.RuleSet, r ir.Rule) string {
	switch r.Type {
	case ir.TypeDomain:
		return "保留原因: 没有覆盖该精确域名的 DOMAIN-SUFFIX"
	case ir.TypeDomainSuffix:
		parent := parentDomain(r.Value)
		if parent == "" {
			return "保留原因: 单标签宽后缀，无可收敛父域"
		}
		return fmt.Sprintf("保留原因: 父域 %s 不在集合中，未被收敛", parent)
	case ir.TypeIPCIDR, ir.TypeIPCIDR6:
		return "保留原因: IP 规则不参与域名后缀收敛"
	default:
		return "保留原因: 该类型不参与后缀收敛"
	}
}

func removalReason(set *ir.RuleSet, r ir.Rule) string {
	switch r.Type {
	case ir.TypeDomain, ir.TypeDomainSuffix:
		if parent := coveringSuffix(set, r.Value, r.Type == ir.TypeDomainSuffix); parent != "" {
			if r.Type == ir.TypeDomain {
				return fmt.Sprintf("被 DOMAIN-SUFFIX,%s 覆盖", parent)
			}
			return fmt.Sprintf("被父域后缀 %s 收敛", parent)
		}
	}
	return "被 exclude 排除或未被上游包含"
}

func coveringSuffix(set *ir.RuleSet, value string, skipExact bool) string {
	suffixes := make(map[string]struct{})
	for _, r := range set.Rules {
		if r.Type == ir.TypeDomainSuffix {
			suffixes[r.Value] = struct{}{}
		}
	}
	labels := strings.Split(value, ".")
	start := 0
	if skipExact {
		start = 1
	}
	for i := start; i < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		if _, ok := suffixes[candidate]; ok {
			return candidate
		}
	}
	return ""
}

func parentDomain(value string) string {
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return ""
	}
	return strings.Join(labels[1:], ".")
}

func displayPath(path, base string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}
