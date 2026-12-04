// Package parse converts upstream formats into normalized-agnostic IR items.
// Parsers never abort on a bad line: they skip, count, and keep going.
package parse

import (
	"fmt"
	"strings"

	"github.com/ruleatlas/gen/internal/domain"
	"github.com/ruleatlas/gen/internal/ir"
)

// Item is one parsed rule together with its 1-based source line.
type Item struct {
	Rule ir.Rule
	Line int
}

// Result is the outcome of parsing one source document.
type Result struct {
	Items    []Item
	Skipped  int
	Warnings []string
}

func (r *Result) add(rule ir.Rule, line int) {
	r.Items = append(r.Items, Item{Rule: rule, Line: line})
}

func (r *Result) skip(line int, format string, args ...any) {
	r.Skipped++
	r.Warnings = append(r.Warnings, fmt.Sprintf("line %d: "+format, append([]any{line}, args...)...))
}

// Parse dispatches to the parser named by kind.
func Parse(kind, content string) (Result, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "surge":
		return ParseSurge(content), nil
	case "clash-yaml", "clash":
		return ParseClashYAML(content), nil
	case "clash-domain", "domain":
		return ParseClashDomain(content), nil
	case "v2fly":
		return ParseV2Fly(content), nil
	case "adblock", "adguard":
		return ParseAdblock(content), nil
	case "hosts":
		return ParseHosts(content), nil
	case "cidr":
		return ParseCIDR(content), nil
	case "m3u", "urls", "url-list":
		return ParseURLs(content), nil
	default:
		return Result{}, fmt.Errorf("unknown source type %q", kind)
	}
}

type textLine struct {
	number int
	text   string
}

func scanLines(content string) []textLine {
	content = strings.TrimPrefix(content, "\ufeff")
	raw := strings.Split(content, "\n")
	out := make([]textLine, 0, len(raw))
	for i, line := range raw {
		line = strings.TrimSuffix(line, "\r")
		out = append(out, textLine{number: i + 1, text: line})
	}
	return out
}

func isComment(s string) bool {
	switch {
	case strings.HasPrefix(s, "#"),
		strings.HasPrefix(s, "!"),
		strings.HasPrefix(s, ";"),
		strings.HasPrefix(s, "//"):
		return true
	}
	return false
}

// clean strips surrounding space, leading comments and trailing "#" comments.
func clean(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || isComment(s) {
		return ""
	}
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

func splitFields(s string) []string {
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

var structuralTypes = map[string]bool{
	"GEOIP":      true,
	"FINAL":      true,
	"MATCH":      true,
	"RULE-SET":   true,
	"DOMAIN-SET": true,
	"SRC-IP":     true,
	"DEST-PORT":  true,
	"SRC-PORT":   true,
	"IN-PORT":    true,
	"PROTOCOL":   true,
	"SCRIPT":     true,
	"MITM":       true,
}

type typedStatus int

const (
	statusOK typedStatus = iota
	statusStructural
	statusUnknown
	statusMalformed
)

// parseTyped parses one "TYPE,value[,no-resolve|policy]" line.
func parseTyped(s string, allowBare bool) (ir.Rule, typedStatus, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return ir.Rule{}, statusMalformed, ""
	}
	idx := strings.IndexByte(s, ',')
	if idx < 0 {
		// Bare domains are a Surge historical accident; require a dot so a
		// stray keyword is not silently turned into a suffix rule.
		if allowBare && strings.Contains(s, ".") && domain.Valid(s) {
			value, _ := domain.Normalize(s)
			return ir.Rule{Type: ir.TypeDomainSuffix, Value: value}, statusOK, "bare domain treated as DOMAIN-SUFFIX"
		}
		if structuralTypes[strings.ToUpper(s)] {
			return ir.Rule{}, statusStructural, ""
		}
		return ir.Rule{}, statusUnknown, "unrecognized line"
	}
	typeName := strings.TrimSpace(s[:idx])
	rest := strings.TrimSpace(s[idx+1:])
	if structuralTypes[strings.ToUpper(typeName)] {
		return ir.Rule{}, statusStructural, ""
	}
	typ, ok := ir.ParseRuleType(typeName)
	if !ok {
		return ir.Rule{}, statusUnknown, "unknown rule type " + typeName
	}
	if rest == "" {
		return ir.Rule{}, statusMalformed, "empty value"
	}
	if typ == ir.TypeAnd {
		return ir.Rule{Type: typ, Value: rest}, statusOK, ""
	}
	fields := splitFields(rest)
	rule := ir.Rule{Type: typ, Value: fields[0]}
	if rule.Value == "" {
		return ir.Rule{}, statusMalformed, "empty value"
	}
	if typ.IsIP() {
		for _, field := range fields[1:] {
			if strings.EqualFold(field, "no-resolve") {
				rule.NoResolve = true
				break
			}
		}
	}
	return rule, statusOK, ""
}
