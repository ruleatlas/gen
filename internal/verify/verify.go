// Package verify implements the pre-write guards from SPEC §5.7.
package verify

import (
	"fmt"
	"strings"

	"github.com/ruleatlas/gen/internal/ir"
	"github.com/ruleatlas/gen/internal/parse"
)

// SizeGuard rejects abnormal size swings.
func SizeGuard(oldCount, newCount int) error {
	if oldCount <= 0 {
		return nil
	}
	ratio := float64(newCount) / float64(oldCount)
	if ratio < 0.90 {
		return fmt.Errorf("entry count dropped %.1f%% (%d -> %d)", (1-ratio)*100, oldCount, newCount)
	}
	if ratio > 1.15 {
		return fmt.Errorf("entry count grew %.1f%% (%d -> %d)", (ratio-1)*100, oldCount, newCount)
	}
	return nil
}

// Recall returns the fraction of old keys still present in the new set.
func Recall(oldKeys, newKeys map[ir.Key]struct{}) float64 {
	if len(oldKeys) == 0 {
		return 1
	}
	kept := 0
	for key := range oldKeys {
		if _, ok := newKeys[key]; ok {
			kept++
		}
	}
	return float64(kept) / float64(len(oldKeys))
}

// RecallThreshold is the minimum acceptable coverage of the previous build.
const RecallThreshold = 0.90

// ParseEntries parses a rendered artifact back into rules.
// kind is one of: surge, surge-domain, clash, loon, qx, adguard, singbox,
// singbox-srs.
func ParseEntries(kind string, content []byte) ([]ir.Rule, error) {
	switch kind {
	case "surge", "loon":
		return itemsToRules(parse.ParseSurge(string(content))), nil
	case "qx":
		return itemsToRules(parse.ParseSurge(string(content))), nil
	case "clash":
		return itemsToRules(parse.ParseClashYAML(string(content))), nil
	case "adguard":
		return itemsToRules(parse.ParseAdblock(string(content))), nil
	case "singbox":
		return parseSingboxJSON(content)
	case "singbox-srs":
		return parseSingboxSRS(content)
	case "surge-domain":
		return parseDomainList(content), nil
	default:
		return nil, fmt.Errorf("unknown artifact kind %q", kind)
	}
}

func itemsToRules(res parse.Result) []ir.Rule {
	out := make([]ir.Rule, 0, len(res.Items))
	for _, item := range res.Items {
		out = append(out, item.Rule)
	}
	return out
}

func parseDomainList(content []byte) []ir.Rule {
	var rules []ir.Rule
	for _, raw := range strings.Split(string(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, ".") {
			rules = append(rules, ir.Rule{Type: ir.TypeDomainSuffix, Value: strings.TrimPrefix(line, ".")})
			continue
		}
		rules = append(rules, ir.Rule{Type: ir.TypeDomain, Value: line})
	}
	return rules
}

// Keys builds a comparable key set.
func Keys(rules []ir.Rule) map[ir.Key]struct{} {
	out := make(map[ir.Key]struct{}, len(rules))
	for _, r := range rules {
		out[r.Key()] = struct{}{}
	}
	return out
}

// SelfCheck verifies that rendered content parses back to the wanted rules.
func SelfCheck(kind string, content []byte, want []ir.Rule) error {
	got, err := ParseEntries(kind, content)
	if err != nil {
		return err
	}
	if kind == "adguard" {
		// AdGuard cannot express exact-match domains; check values only.
		wantValues := make(map[string]struct{}, len(want))
		for _, r := range want {
			wantValues[r.Value] = struct{}{}
		}
		gotValues := make(map[string]struct{}, len(got))
		for _, r := range got {
			gotValues[r.Value] = struct{}{}
		}
		for value := range wantValues {
			if _, ok := gotValues[value]; !ok {
				return fmt.Errorf("self-check: missing %q", value)
			}
		}
		return nil
	}
	gotKeys := Keys(got)
	wantKeys := Keys(want)
	for key := range wantKeys {
		if _, ok := gotKeys[key]; !ok {
			return fmt.Errorf("self-check: missing %s (type %s)", key.Value, key.Type)
		}
	}
	for key := range gotKeys {
		if _, ok := wantKeys[key]; !ok {
			return fmt.Errorf("self-check: unexpected %s (type %s)", key.Value, key.Type)
		}
	}
	return nil
}
