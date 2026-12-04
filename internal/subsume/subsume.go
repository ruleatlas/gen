// Package subsume removes rules made redundant by broader suffix rules.
package subsume

import (
	"strings"

	"github.com/ruleatlas/gen/internal/ir"
)

// Stats reports how many rules each convergence step removed.
type Stats struct {
	DomainDropped int
	SuffixDropped int
}

// Apply returns rules with redundant exact domains and dominated suffixes
// removed. The algorithm is O(n × labels) and never compares rules pairwise.
func Apply(rules []ir.Rule) ([]ir.Rule, Stats) {
	var stats Stats
	if len(rules) == 0 {
		return rules, stats
	}
	suffixes := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if r.Type == ir.TypeDomainSuffix {
			suffixes[r.Value] = struct{}{}
		}
	}
	if len(suffixes) == 0 {
		return rules, stats
	}
	out := make([]ir.Rule, 0, len(rules))
	for _, r := range rules {
		switch r.Type {
		case ir.TypeDomainSuffix:
			if hasParentSuffix(r.Value, suffixes) {
				stats.SuffixDropped++
				continue
			}
		case ir.TypeDomain:
			if isCovered(r.Value, suffixes) {
				stats.DomainDropped++
				continue
			}
		}
		out = append(out, r)
	}
	return out, stats
}

// Set is Apply plus provenance preservation.
func Set(set *ir.RuleSet) (*ir.RuleSet, Stats) {
	rules, stats := Apply(set.Rules)
	out := ir.New(set.Name)
	for _, r := range rules {
		out.Add(r, set.Origins(r.Key())...)
	}
	return out, stats
}

func hasParentSuffix(value string, suffixes map[string]struct{}) bool {
	labels := strings.Split(value, ".")
	for i := 1; i < len(labels); i++ {
		if _, ok := suffixes[strings.Join(labels[i:], ".")]; ok {
			return true
		}
	}
	return false
}

func isCovered(value string, suffixes map[string]struct{}) bool {
	if _, ok := suffixes[value]; ok {
		return true
	}
	return hasParentSuffix(value, suffixes)
}
