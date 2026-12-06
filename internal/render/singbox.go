package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/ruleatlas/gen/internal/ir"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"go4.org/netipx"
)

// singboxRule mirrors one entry of a sing-box source rule-set. Every item
// shares the same decision, so the compiler emits one object per category.
type singboxRule struct {
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	ProcessName   []string `json:"process_name,omitempty"`
}

type singboxRuleSet struct {
	Version int           `json:"version"`
	Rules   []singboxRule `json:"rules"`
}

type singboxRenderer struct{}

func (singboxRenderer) Name() string { return "singbox" }

func (singboxRenderer) Supports(t ir.RuleType) bool {
	switch t {
	case ir.TypeDomain, ir.TypeDomainSuffix, ir.TypeDomainKeyword,
		ir.TypeIPCIDR, ir.TypeIPCIDR6, ir.TypeProcessName:
		return true
	}
	return false
}

func (singboxRenderer) Render(set *ir.RuleSet, opts Options) (Result, error) {
	opts = opts.withDefaults(set)
	kept, dropped := filterSupported(set, singboxRenderer{})
	// sing-box has no no-resolve modifier; it matches resolved destinations.
	kept = sortedRules(dedupeRules(withNoResolve(kept, false)))

	var (
		domain, suffix, keyword, ipcidr, process []string
		srsCIDR                                  []string
		jsonRules                                = make([]singboxRule, 0, 5)
		optionRules                              []option.HeadlessRule
	)
	for _, r := range kept {
		switch r.Type {
		case ir.TypeDomain:
			domain = append(domain, r.Value)
		case ir.TypeDomainSuffix:
			suffix = append(suffix, r.Value)
		case ir.TypeDomainKeyword:
			keyword = append(keyword, r.Value)
		case ir.TypeIPCIDR, ir.TypeIPCIDR6:
			ipcidr = append(ipcidr, r.Value)
		case ir.TypeProcessName:
			process = append(process, r.Value)
		}
	}
	add := func(jr singboxRule, dr option.DefaultHeadlessRule) {
		jsonRules = append(jsonRules, jr)
		optionRules = append(optionRules, option.HeadlessRule{
			Type:           C.RuleTypeDefault,
			DefaultOptions: dr,
		})
	}
	if len(domain) > 0 {
		add(singboxRule{Domain: domain}, option.DefaultHeadlessRule{
			Domain: badoption.Listable[string](domain),
		})
	}
	if len(suffix) > 0 {
		add(singboxRule{DomainSuffix: suffix}, option.DefaultHeadlessRule{
			DomainSuffix: badoption.Listable[string](suffix),
		})
	}
	if len(keyword) > 0 {
		add(singboxRule{DomainKeyword: keyword}, option.DefaultHeadlessRule{
			DomainKeyword: badoption.Listable[string](keyword),
		})
	}
	if len(ipcidr) > 0 {
		merged, err := mergeCIDRs(ipcidr)
		if err != nil {
			return Result{}, err
		}
		srsCIDR = merged
		add(singboxRule{IPCIDR: ipcidr}, option.DefaultHeadlessRule{
			IPCIDR: badoption.Listable[string](srsCIDR),
		})
	}
	if len(process) > 0 {
		add(singboxRule{ProcessName: process}, option.DefaultHeadlessRule{
			ProcessName: badoption.Listable[string](process),
		})
	}

	// Version 2 is the minimum the CLI compiler would choose for these items,
	// keeping the artifact loadable by older sing-box releases.
	document := singboxRuleSet{Version: int(C.RuleSetVersion2), Rules: jsonRules}
	jsonContent, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return Result{}, err
	}
	jsonContent = append(jsonContent, '\n')

	var srsContent bytes.Buffer
	if err := srs.Write(&srsContent, option.PlainRuleSet{Rules: optionRules}, C.RuleSetVersion2); err != nil {
		return Result{}, err
	}

	// The binary rule-set stores merged IP ranges, so its represented rules are
	// the canonical prefixes, not the exact strings written to the JSON output.
	srsRules := make([]ir.Rule, 0, len(kept))
	for _, r := range kept {
		if !r.Type.IsIP() {
			srsRules = append(srsRules, r)
		}
	}
	for _, value := range srsCIDR {
		typ := ir.TypeIPCIDR
		if strings.Contains(value, ":") {
			typ = ir.TypeIPCIDR6
		}
		srsRules = append(srsRules, ir.Rule{Type: typ, Value: value})
	}
	srsRules = sortedRules(srsRules)

	return Result{
		Outputs: []Output{
			{Path: opts.Name + ".json", Content: jsonContent, Rules: kept},
			{Path: opts.Name + ".srs", Content: srsContent.Bytes(), Rules: srsRules},
		},
		Dropped: dropped,
	}, nil
}

// mergeCIDRs returns the prefix list an .srs file stores for values. The SRS
// writer folds subsumed and adjacent prefixes into ranges, so a narrower prefix
// covered by a wider one cannot round-trip verbatim.
func mergeCIDRs(values []string) ([]string, error) {
	var builder netipx.IPSetBuilder
	for _, value := range values {
		if prefix, err := netip.ParsePrefix(value); err == nil {
			builder.AddPrefix(prefix)
			continue
		}
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("ip_cidr %q: %w", value, err)
		}
		builder.Add(addr)
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	prefixes := set.Prefixes()
	out := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		out[i] = prefix.String()
	}
	return out, nil
}
