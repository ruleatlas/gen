package parse

import (
	"net/netip"
	"strings"

	"github.com/ruleatlas/gen/internal/domain"
	"github.com/ruleatlas/gen/internal/ir"
)

// ParseURLs extracts hostnames from playlists and URL lists (m3u/m3u8,
// trackers.txt). IP hosts become host prefixes; domain hosts become exact
// DOMAIN rules. Non-URL metadata lines are ignored.
func ParseURLs(content string) Result {
	var res Result
	for _, line := range scanLines(content) {
		text := strings.TrimSpace(line.text)
		if text == "" || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "//") {
			continue
		}
		host, ok := hostFromURL(text)
		if !ok {
			if strings.Contains(text, "://") {
				res.skip(line.number, "cannot extract host from %q", text)
			}
			continue
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.IsLoopback() {
				continue
			}
			bits := 128
			typ := ir.TypeIPCIDR6
			if addr.Is4() {
				bits = 32
				typ = ir.TypeIPCIDR
			}
			res.add(ir.Rule{Type: typ, Value: netip.PrefixFrom(addr, bits).String()}, line.number)
			continue
		}
		if strings.EqualFold(host, "localhost") {
			continue
		}
		value, ok := domain.Normalize(host)
		if !ok {
			res.skip(line.number, "invalid host %q", host)
			continue
		}
		res.add(ir.Rule{Type: ir.TypeDomain, Value: value}, line.number)
	}
	return res
}

func hostFromURL(s string) (string, bool) {
	i := strings.Index(s, "://")
	if i < 0 {
		return "", false
	}
	rest := s[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	if rest == "" {
		return "", false
	}
	if rest[0] == '[' {
		if j := strings.IndexByte(rest, ']'); j > 1 {
			return rest[1:j], true
		}
		return "", false
	}
	if strings.Count(rest, ":") == 1 {
		if j := strings.LastIndexByte(rest, ':'); j > 0 {
			rest = rest[:j]
		}
	}
	// Unbracketed IPv6 addresses are kept whole; a port cannot be separated
	// unambiguously, so such a URL is simply skipped.
	if strings.Count(rest, ":") > 1 {
		if _, err := netip.ParseAddr(rest); err != nil {
			return "", false
		}
	}
	return strings.TrimSuffix(rest, "."), true
}
