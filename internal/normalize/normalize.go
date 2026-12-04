// Package normalize canonicalizes parsed rules. It never changes rule meaning
// except for masking CIDR host bits and correcting a mismatched address family.
package normalize

import (
	"net/netip"
	"strings"

	"github.com/ruleatlas/gen/internal/domain"
	"github.com/ruleatlas/gen/internal/ir"
)

// Rule validates and canonicalizes r. It returns false when the value cannot
// be represented safely.
func Rule(r ir.Rule) (ir.Rule, bool) {
	r.Value = strings.TrimSpace(r.Value)
	if r.Value == "" {
		return ir.Rule{}, false
	}
	switch r.Type {
	case ir.TypeDomain, ir.TypeDomainSuffix:
		value, ok := domain.Normalize(r.Value)
		if !ok {
			return ir.Rule{}, false
		}
		r.Value = value
		r.NoResolve = false
	case ir.TypeDomainKeyword:
		value := strings.ToLower(strings.TrimSpace(r.Value))
		if value == "" {
			return ir.Rule{}, false
		}
		r.Value = value
		r.NoResolve = false
	case ir.TypeIPCIDR, ir.TypeIPCIDR6:
		prefix, err := parsePrefixTolerant(r.Value)
		if err != nil {
			return ir.Rule{}, false
		}
		if prefix.Addr().Is6() && r.Type == ir.TypeIPCIDR {
			r.Type = ir.TypeIPCIDR6
		} else if prefix.Addr().Is4() && r.Type == ir.TypeIPCIDR6 {
			r.Type = ir.TypeIPCIDR
		}
		r.Value = prefix.Masked().String()
	case ir.TypeIPASN:
		// Some ASN lists append "// organization" after the number.
		if i := strings.Index(r.Value, "//"); i >= 0 {
			r.Value = strings.TrimSpace(r.Value[:i])
		}
		if r.Value == "" {
			return ir.Rule{}, false
		}
		r.NoResolve = false
	case ir.TypeURLRegex, ir.TypeUserAgent, ir.TypeProcessName, ir.TypeAnd:
		r.NoResolve = false
	default:
		return ir.Rule{}, false
	}
	return r, true
}

// MergeIPVariants collapses IP rules that differ only by the no-resolve
// modifier. One CIDR must appear once in the set regardless of how many
// upstreams spell it with or without no-resolve (SPEC §3.3).
func MergeIPVariants(set *ir.RuleSet) *ir.RuleSet {
	out := ir.New(set.Name)
	for _, r := range set.Rules {
		origins := set.Origins(r.Key())
		if r.Type.IsIP() {
			r.NoResolve = true
		}
		out.Add(r, origins...)
	}
	return out
}

func parsePrefixTolerant(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix, nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(addr, bits), nil
}
