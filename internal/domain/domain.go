// Package domain implements domain-name validation shared by parsers and the
// normalization stage.
package domain

import "strings"

const (
	maxDomainLen = 253
	maxLabelLen  = 63
)

// Normalize lowercases s, trims surrounding dots, and validates it.
// Literal IPv4 values (e.g. 10.10.34.34) are intentionally accepted: real rule
// sets contain DOMAIN,10.10.34.34 and silently dropping them loses rules.
func Normalize(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, ".")
	if s == "" || len(s) > maxDomainLen {
		return "", false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if label == "" || len(label) > maxLabelLen {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return "", false
		}
	}
	if isAllDigits(labels[len(labels)-1]) && !isLiteralIPv4(labels) {
		return "", false
	}
	return s, true
}

// Valid reports whether s normalizes successfully.
func Valid(s string) bool {
	_, ok := Normalize(s)
	return ok
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isLiteralIPv4(labels []string) bool {
	if len(labels) != 4 {
		return false
	}
	for _, label := range labels {
		if len(label) > 3 || !isAllDigits(label) {
			return false
		}
	}
	return true
}
