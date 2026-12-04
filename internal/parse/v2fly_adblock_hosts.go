package parse

import (
	"net/netip"
	"strings"

	"github.com/ruleatlas/gen/internal/domain"
	"github.com/ruleatlas/gen/internal/ir"
)

func normalizeDomainValue(s string) (string, bool) {
	return domain.Normalize(s)
}

// ParseV2Fly parses v2fly/domain-list-community data files.
// Bare domains and domain: are suffix rules, full: is exact. regexp: and
// include: cannot be represented in the IR and are skipped.
func ParseV2Fly(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := clean(line.text)
		if text == "" {
			continue
		}
		prefix, value, hasPrefix := cutPrefix(text)
		var ruleType ir.RuleType
		if !hasPrefix {
			ruleType = ir.TypeDomainSuffix
			value = text
		} else {
			switch prefix {
			case "full":
				ruleType = ir.TypeDomain
			case "domain":
				ruleType = ir.TypeDomainSuffix
			case "keyword":
				ruleType = ir.TypeDomainKeyword
			case "regexp", "include", "attribute":
				res.skip(line.number, "%s: directive ignored", prefix)
				continue
			default:
				res.skip(line.number, "unknown directive %q", prefix)
				continue
			}
		}
		value = stripAttributes(value)
		if ruleType == ir.TypeDomainKeyword {
			v := strings.ToLower(strings.TrimSpace(value))
			if v == "" {
				res.skip(line.number, "empty keyword")
				continue
			}
			res.add(ir.Rule{Type: ruleType, Value: v}, line.number)
			continue
		}
		v, ok := normalizeDomainValue(value)
		if !ok {
			res.skip(line.number, "invalid domain %q", value)
			continue
		}
		res.add(ir.Rule{Type: ruleType, Value: v}, line.number)
	}
	return res
}

// stripAttributes removes v2fly attribute suffixes such as "@cn" or "@!ads".
// Attributes gate inclusion in the upstream build; we keep the domain itself.
// A non-attribute trailing word is left intact so malformed lines are skipped.
func stripAttributes(s string) string {
	s = strings.TrimSpace(s)
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s
	}
	if strings.HasPrefix(strings.TrimSpace(s[i+1:]), "@") {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func cutPrefix(s string) (prefix, value string, ok bool) {
	i := strings.IndexByte(s, ':')
	if i <= 0 {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(s[:i])), strings.TrimSpace(s[i+1:]), true
}

// ParseAdblock parses ||domain^ style network filters. Only blocking rules are
// kept; exceptions, regex filters and path-scoped rules are skipped.
func ParseAdblock(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := strings.TrimSpace(line.text)
		if text == "" || strings.HasPrefix(text, "!") || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "[") {
			continue
		}
		if strings.HasPrefix(text, "@@") {
			res.Skipped++
			continue
		}
		if !strings.HasPrefix(text, "||") {
			// Adblock lists contain path/cosmetic rules in huge numbers; count
			// them without emitting one warning per line.
			res.Skipped++
			continue
		}
		body := text[2:]
		if i := strings.IndexAny(body, "^$/|"); i >= 0 {
			body = body[:i]
		}
		body = strings.TrimSpace(body)
		value, ok := normalizeDomainValue(body)
		if !ok {
			res.skip(line.number, "invalid domain filter %q", text)
			continue
		}
		res.add(ir.Rule{Type: ir.TypeDomainSuffix, Value: value}, line.number)
	}
	return res
}

// ParseHosts parses "0.0.0.0 domain" style hosts files, taking the second column.
func ParseHosts(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := clean(line.text)
		if text == "" {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) < 2 {
			res.skip(line.number, "not a hosts entry: %q", text)
			continue
		}
		if _, err := netip.ParseAddr(fields[0]); err != nil {
			res.skip(line.number, "first column is not an address: %q", text)
			continue
		}
		name := fields[1]
		if isLocalHostName(name) {
			continue
		}
		value, ok := normalizeDomainValue(name)
		if !ok {
			res.skip(line.number, "invalid host %q", name)
			continue
		}
		res.add(ir.Rule{Type: ir.TypeDomainSuffix, Value: value}, line.number)
	}
	return res
}

func isLocalHostName(s string) bool {
	switch strings.ToLower(s) {
	case "localhost", "localhost.localdomain", "local", "broadcasthost",
		"ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters":
		return true
	}
	return false
}

// ParseCIDR parses bare network prefixes, choosing v4/v6 by the presence of ':'.
// Clash YAML-style payload lists ("payload:" + "- '1.2.3.0/24'") are accepted.
func ParseCIDR(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := clean(line.text)
		if text == "" || strings.HasPrefix(text, "payload:") {
			continue
		}
		text = strings.TrimSpace(strings.TrimPrefix(text, "-"))
		text = unquote(text)
		if text == "" {
			continue
		}
		if strings.ContainsRune(text, ',') {
			res.skip(line.number, "expected bare CIDR, got %q", text)
			continue
		}
		typ := ir.TypeIPCIDR
		if strings.ContainsRune(text, ':') {
			typ = ir.TypeIPCIDR6
		}
		res.add(ir.Rule{Type: typ, Value: text}, line.number)
	}
	return res
}
