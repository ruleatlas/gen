package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ruleatlas/gen/internal/ir"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
)

// parseSingboxJSON reads a sing-box source rule-set back into IR rules.
func parseSingboxJSON(content []byte) ([]ir.Rule, error) {
	var document struct {
		Version int `json:"version"`
		Rules   []struct {
			Domain        []string `json:"domain"`
			DomainSuffix  []string `json:"domain_suffix"`
			DomainKeyword []string `json:"domain_keyword"`
			IPCIDR        []string `json:"ip_cidr"`
			ProcessName   []string `json:"process_name"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(content, &document); err != nil {
		return nil, err
	}
	var rules []ir.Rule
	for _, r := range document.Rules {
		for _, value := range r.Domain {
			rules = append(rules, ir.Rule{Type: ir.TypeDomain, Value: value})
		}
		for _, value := range r.DomainSuffix {
			rules = append(rules, ir.Rule{Type: ir.TypeDomainSuffix, Value: value})
		}
		for _, value := range r.DomainKeyword {
			rules = append(rules, ir.Rule{Type: ir.TypeDomainKeyword, Value: value})
		}
		for _, value := range r.IPCIDR {
			rules = append(rules, ir.Rule{Type: cidrType(value), Value: value})
		}
		for _, value := range r.ProcessName {
			rules = append(rules, ir.Rule{Type: ir.TypeProcessName, Value: value})
		}
	}
	return rules, nil
}

// parseSingboxSRS reads a compiled binary rule-set back into IR rules.
func parseSingboxSRS(content []byte) ([]ir.Rule, error) {
	// recover=true materializes matcher/set backed fields (domain, ip_cidr)
	// back into plain lists for comparison.
	compat, err := srs.Read(bytes.NewReader(content), true)
	if err != nil {
		return nil, err
	}
	var rules []ir.Rule
	for i, r := range compat.Options.Rules {
		if r.Type != C.RuleTypeDefault {
			return nil, fmt.Errorf("rule[%d]: unsupported rule type %q", i, r.Type)
		}
		options := r.DefaultOptions
		if options.Invert || len(options.DomainRegex) > 0 || len(options.SourceIPCIDR) > 0 ||
			len(options.Port) > 0 || len(options.SourcePort) > 0 ||
			len(options.Network) > 0 || len(options.QueryType) > 0 ||
			len(options.PackageName) > 0 || len(options.ProcessPath) > 0 {
			return nil, fmt.Errorf("rule[%d]: contains items the generator does not emit", i)
		}
		for _, value := range options.Domain {
			rules = append(rules, ir.Rule{Type: ir.TypeDomain, Value: value})
		}
		for _, value := range options.DomainSuffix {
			rules = append(rules, ir.Rule{Type: ir.TypeDomainSuffix, Value: value})
		}
		for _, value := range options.DomainKeyword {
			rules = append(rules, ir.Rule{Type: ir.TypeDomainKeyword, Value: value})
		}
		for _, value := range options.IPCIDR {
			rules = append(rules, ir.Rule{Type: cidrType(value), Value: value})
		}
		for _, value := range options.ProcessName {
			rules = append(rules, ir.Rule{Type: ir.TypeProcessName, Value: value})
		}
	}
	return rules, nil
}

func cidrType(value string) ir.RuleType {
	if strings.Contains(value, ":") {
		return ir.TypeIPCIDR6
	}
	return ir.TypeIPCIDR
}
