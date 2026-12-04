package parse

import (
	"strconv"
	"strings"

	"github.com/ruleatlas/gen/internal/ir"
)

// ParseSurge parses Surge RULE-SET syntax. An optional third column is either
// the no-resolve modifier or a policy name (ignored). Untyped bare domains are
// tolerated as historical data and mapped to DOMAIN-SUFFIX with a warning.
func ParseSurge(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := clean(line.text)
		if text == "" {
			continue
		}
		rule, status, reason := parseTyped(text, true)
		switch status {
		case statusOK:
			res.add(rule, line.number)
			if reason != "" {
				res.Warnings = append(res.Warnings, reasonAt(line.number, reason))
			}
		case statusStructural:
			res.skip(line.number, "structural rule ignored")
		default:
			res.skip(line.number, "%s: %q", reason, text)
		}
	}
	return res
}

func reasonAt(line int, reason string) string {
	return "line " + strconv.Itoa(line) + ": " + reason
}

// ParseClashYAML parses a Clash rule-provider payload list.
func ParseClashYAML(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := clean(line.text)
		if text == "" {
			continue
		}
		if strings.HasPrefix(text, "payload:") || strings.HasPrefix(text, "rules:") {
			continue
		}
		if text[0] == '-' {
			text = unquote(text[1:])
		} else if isYAMLKey(text) {
			continue
		}
		if text == "" {
			continue
		}
		rule, status, reason := parseTyped(text, false)
		switch status {
		case statusOK:
			res.add(rule, line.number)
		case statusStructural:
			res.skip(line.number, "structural rule ignored")
		default:
			res.skip(line.number, "%s: %q", reason, text)
		}
	}
	return res
}

func isYAMLKey(s string) bool {
	return len(s) > 0 && s[len(s)-1] == ':' && !containsByte(s, ',')
}

func containsByte(s string, b byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return true
		}
	}
	return false
}

// ParseClashDomain parses Clash "behavior: domain" payloads.
// "+.example.com", ".example.com" and "example.com" all mean DOMAIN-SUFFIX.
func ParseClashDomain(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := clean(line.text)
		if text == "" || strings.HasPrefix(text, "payload:") {
			continue
		}
		if text[0] == '-' {
			text = unquote(text[1:])
		} else if isYAMLKey(text) {
			continue
		}
		text = trimWildcardPrefix(text)
		value, ok := normalizeDomainValue(text)
		if !ok {
			res.skip(line.number, "not a domain: %q", text)
			continue
		}
		res.add(ir.Rule{Type: ir.TypeDomainSuffix, Value: value}, line.number)
	}
	return res
}

func trimWildcardPrefix(s string) string {
	for {
		switch {
		case len(s) >= 2 && s[:2] == "+.":
			s = s[2:]
			continue
		case len(s) >= 2 && s[:2] == "*.":
			s = s[2:]
			continue
		case len(s) >= 1 && s[0] == '.':
			s = s[1:]
			continue
		}
		return s
	}
}
