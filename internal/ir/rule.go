// Package ir defines the client-independent rule model used by every stage of
// the compiler. Rules are kept in insertion order; rendering sorts explicitly.
package ir

import (
	"fmt"
	"sort"
	"strings"
)

// RuleType enumerates every rule kind understood by the compiler.
type RuleType uint8

const (
	TypeDomain RuleType = iota
	TypeDomainSuffix
	TypeDomainKeyword
	TypeIPCIDR
	TypeIPCIDR6
	TypeIPASN
	TypeURLRegex
	TypeUserAgent
	TypeProcessName
	TypeAnd
)

var typeNames = [...]string{
	"DOMAIN",
	"DOMAIN-SUFFIX",
	"DOMAIN-KEYWORD",
	"IP-CIDR",
	"IP-CIDR6",
	"IP-ASN",
	"URL-REGEX",
	"USER-AGENT",
	"PROCESS-NAME",
	"AND",
}

// TypeOrder is the fixed body grouping order (SPEC appendix B.3).
var TypeOrder = []RuleType{
	TypeDomain,
	TypeDomainSuffix,
	TypeDomainKeyword,
	TypeIPCIDR,
	TypeIPCIDR6,
	TypeIPASN,
	TypeUserAgent,
	TypeURLRegex,
	TypeProcessName,
	TypeAnd,
}

var typeRank = func() [len(typeNames)]int {
	var ranks [len(typeNames)]int
	for i, t := range TypeOrder {
		ranks[t] = i
	}
	return ranks
}()

// aliases maps foreign client spellings onto the canonical types.
var aliases = map[string]RuleType{
	"HOST":            TypeDomain,
	"HOST-SUFFIX":     TypeDomainSuffix,
	"HOST-KEYWORD":    TypeDomainKeyword,
	"IP6-CIDR":        TypeIPCIDR6,
	"DOMAIN-TLD":      TypeDomainSuffix,
	"DOMAIN-WILDCARD": TypeDomain,
	"HOST-WILDCARD":   TypeDomain,
	"IP-ASN":          TypeIPASN,
	"ASN":             TypeIPASN,
}

// String returns the canonical Surge syntax name.
func (t RuleType) String() string {
	if int(t) < len(typeNames) {
		return typeNames[t]
	}
	return fmt.Sprintf("RULE-TYPE-%d", uint8(t))
}

// Valid reports whether t is a known type.
func (t RuleType) Valid() bool { return int(t) < len(typeNames) }

// Rank returns the fixed grouping position used for sorting.
func (t RuleType) Rank() int {
	if !t.Valid() {
		return len(typeNames)
	}
	return typeRank[t]
}

// IsDomain reports whether t is an exact or suffix domain rule.
func (t RuleType) IsDomain() bool {
	return t == TypeDomain || t == TypeDomainSuffix
}

// IsIP reports whether t is an IP network rule.
func (t RuleType) IsIP() bool {
	return t == TypeIPCIDR || t == TypeIPCIDR6
}

// ParseRuleType accepts canonical names and known aliases, case-insensitively.
func ParseRuleType(s string) (RuleType, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if t, ok := aliases[s]; ok {
		return t, true
	}
	for i, name := range typeNames {
		if name == s {
			return RuleType(i), true
		}
	}
	return 0, false
}

// Key is the comparable identity of a rule, including the no-resolve modifier.
// It is what dedupe and set comparisons operate on.
type Key struct {
	Type      RuleType
	Value     string
	NoResolve bool
}

// Rule is a single normalized rule.
type Rule struct {
	Type      RuleType
	Value     string
	NoResolve bool
}

// Key returns the dedupe identity of r.
func (r Rule) Key() Key { return Key{Type: r.Type, Value: r.Value, NoResolve: r.NoResolve} }

// String renders the rule in Surge syntax (without a policy column).
func (r Rule) String() string {
	if r.NoResolve && r.Type.IsIP() {
		return r.Type.String() + "," + r.Value + ",no-resolve"
	}
	return r.Type.String() + "," + r.Value
}

// Origin records where a rule came from. Source is the raw URL (or a local
// file reference for self-owned data) and Line is 1-based.
type Origin struct {
	Source string
	Line   int
}

func (o Origin) String() string {
	if o.Line <= 0 {
		return o.Source
	}
	return fmt.Sprintf("%s:%d", o.Source, o.Line)
}

// RuleSet is an ordered, deduplicated collection with provenance.
type RuleSet struct {
	Name    string
	Rules   []Rule
	index   map[Key]int
	origins map[Key][]Origin
}

// New creates an empty rule set.
func New(name string) *RuleSet {
	return &RuleSet{
		Name:    name,
		index:   make(map[Key]int),
		origins: make(map[Key][]Origin),
	}
}

// Add inserts r when new and records origins. It reports whether r was added.
func (s *RuleSet) Add(r Rule, origins ...Origin) bool {
	if s.index == nil {
		s.index = make(map[Key]int)
	}
	if s.origins == nil {
		s.origins = make(map[Key][]Origin)
	}
	k := r.Key()
	if _, ok := s.index[k]; ok {
		s.addOrigins(k, origins)
		return false
	}
	s.index[k] = len(s.Rules)
	s.Rules = append(s.Rules, r)
	s.addOrigins(k, origins)
	return true
}

func (s *RuleSet) addOrigins(k Key, origins []Origin) {
	if len(origins) == 0 {
		return
	}
	existing := s.origins[k]
	seen := make(map[Origin]struct{}, len(existing)+len(origins))
	for _, o := range existing {
		seen[o] = struct{}{}
	}
	for _, o := range origins {
		if _, ok := seen[o]; ok {
			continue
		}
		seen[o] = struct{}{}
		existing = append(existing, o)
	}
	s.origins[k] = existing
}

// Has reports whether the set contains k.
func (s *RuleSet) Has(k Key) bool {
	_, ok := s.index[k]
	return ok
}

// Len returns the number of rules.
func (s *RuleSet) Len() int { return len(s.Rules) }

// Origins returns the provenance entries for k.
func (s *RuleSet) Origins(k Key) []Origin {
	out := make([]Origin, len(s.origins[k]))
	copy(out, s.origins[k])
	return out
}

// Sort orders rules by (type rank, value, no-resolve) in place.
func (s *RuleSet) Sort() {
	sort.SliceStable(s.Rules, func(i, j int) bool {
		a, b := s.Rules[i], s.Rules[j]
		if ra, rb := a.Type.Rank(), b.Type.Rank(); ra != rb {
			return ra < rb
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return !a.NoResolve && b.NoResolve
	})
}

// Keys returns the set of rule keys, useful for diffs and verification.
func (s *RuleSet) Keys() map[Key]struct{} {
	out := make(map[Key]struct{}, len(s.Rules))
	for _, r := range s.Rules {
		out[r.Key()] = struct{}{}
	}
	return out
}

// Counts returns the number of rules per type.
func (s *RuleSet) Counts() map[RuleType]int {
	out := make(map[RuleType]int)
	for _, r := range s.Rules {
		out[r.Type]++
	}
	return out
}

// Clone deep-copies the set (rules and provenance).
func (s *RuleSet) Clone() *RuleSet {
	c := New(s.Name)
	c.Rules = make([]Rule, len(s.Rules))
	copy(c.Rules, s.Rules)
	for k, i := range s.index {
		c.index[k] = i
	}
	for k, os := range s.origins {
		cp := make([]Origin, len(os))
		copy(cp, os)
		c.origins[k] = cp
	}
	return c
}

// Filter returns a new set with only the rules accepted by keep, preserving
// order and provenance.
func (s *RuleSet) Filter(keep func(Rule) bool) *RuleSet {
	out := New(s.Name)
	for _, r := range s.Rules {
		if keep(r) {
			out.Add(r, s.origins[r.Key()]...)
		}
	}
	return out
}

// Merge appends every rule from others, deduplicating and keeping origins.
func (s *RuleSet) Merge(others ...*RuleSet) {
	for _, o := range others {
		if o == nil {
			continue
		}
		for _, r := range o.Rules {
			s.Add(r, o.origins[r.Key()]...)
		}
	}
}

// Difference removes every key present in other from s, in place.
func (s *RuleSet) Difference(other *RuleSet) {
	if other == nil || other.Len() == 0 {
		return
	}
	drop := other.Keys()
	out := s.Filter(func(r Rule) bool {
		_, found := drop[r.Key()]
		return !found
	})
	s.Rules = out.Rules
	s.index = out.index
	s.origins = out.origins
}
