package dns64

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

// Skip reasons: the keys of the skipped counts.
const (
	skipIP       = "ip"
	skipCIDR     = "cidr"
	skipInclude  = "include"
	skipKeyword  = "keyword"
	skipRegexp   = "regexp"
	skipWildcard = "wildcard"
	skipMikrotik = "mikrotik"
	skipTLD      = "tld"
	skipInvalid  = "invalid"
)

// ErrTooManyDomains is returned when a list holds more unique entries than the cap.
var ErrTooManyDomains = errors.New("too many domains")

// RejectedError is a list that is refused whole: no domain, or mostly lines that are not domains.
type RejectedError struct {
	Msg     string
	Skipped map[string]int
}

func (e *RejectedError) Error() string { return e.Msg }

// ParseList reads the list text body: one entry per line (bare names, v2fly domain:/full:, dnsmasq
// nftset/ipset/server, clash DOMAIN-SUFFIX; # comments). It returns the set and the skipped counts per
// reason (never nil). More than maxDomains unique entries is ErrTooManyDomains; no domain at all, or
// more than half of the non-blank non-comment lines skipped, is a *RejectedError. The set has no
// load time; Lists.Load stamps it.
func ParseList(body []byte, maxDomains int) (*ListSet, map[string]int, error) {
	set, skipped, lines, skippedLines, err := parseLines(body, maxDomains)
	if err != nil {
		return nil, skipped, err
	}
	switch {
	case len(set.suffix)+len(set.exact) == 0:
		return nil, skipped, &RejectedError{Msg: "no domains in the list", Skipped: skipped}
	case skippedLines*2 > lines:
		return nil, skipped, &RejectedError{Msg: fmt.Sprintf("%d of %d lines are not domains: wrong file", skippedLines, lines), Skipped: skipped}
	}
	return set, skipped, nil
}

// ParseAdd reads a body in the list format like ParseList for an addition to a loaded list: only a body
// without any domain is refused (*RejectedError); the "more than half skipped" rule does not apply.
func ParseAdd(body []byte, maxDomains int) (*ListSet, map[string]int, error) {
	set, skipped, _, _, err := parseLines(body, maxDomains)
	if err != nil {
		return nil, skipped, err
	}
	if len(set.suffix)+len(set.exact) == 0 {
		return nil, skipped, &RejectedError{Msg: "no domains in the body", Skipped: skipped}
	}
	return set, skipped, nil
}

// ParseEntry normalizes one list entry ("example.org" or "full:example.org", any list-format spelling)
// like ParseList. ok is false unless the text is exactly one domain line.
func ParseEntry(s string) (name string, exact, ok bool) {
	set, skipped, err := ParseList([]byte(s), 1)
	if err != nil || len(skipped) != 0 {
		return "", false, false
	}
	for n := range set.suffix {
		return n, false, true
	}
	for n := range set.exact {
		return n, true, true
	}
	return "", false, false
}

// parseLines is the line loop shared by ParseList and ParseAdd: the set (maybe empty), the skipped counts,
// the number of entry lines and of skipped lines. More than maxDomains unique entries is ErrTooManyDomains.
func parseLines(body []byte, maxDomains int) (set *ListSet, skipped map[string]int, lines, skippedLines int, err error) {
	set = &ListSet{suffix: map[string]struct{}{}, exact: map[string]struct{}{}}
	skipped = map[string]int{}
	first := true
	for rest := body; len(rest) > 0; {
		var raw []byte
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			raw, rest = rest[:i], rest[i+1:]
		} else {
			raw, rest = rest, nil
		}
		line := string(raw)
		if first {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
			first = false
		}
		line = stripListComment(strings.TrimSpace(line))
		if line == "" || line[0] == '#' {
			continue
		}
		lines++
		name, exact, reason := parseListLine(line)
		if reason != "" {
			skipped[reason]++
			skippedLines++
			continue
		}
		dst := set.suffix
		if exact {
			dst = set.exact
		}
		dst[name] = struct{}{}
		if len(set.suffix)+len(set.exact) > maxDomains {
			return nil, skipped, lines, skippedLines, fmt.Errorf("%w: more than %d", ErrTooManyDomains, maxDomains)
		}
	}
	return set, skipped, lines, skippedLines, nil
}

// stripListComment cuts a trailing comment: a # after a space or tab. A # inside a token (the dnsmasq
// "4#inet#fw4#set" form) stays.
func stripListComment(s string) string {
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && (s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

// cutFold is strings.CutPrefix with an ASCII case-insensitive prefix.
func cutFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}

// parseListLine classifies one trimmed, non-comment line: a lower-case FQDN with the trailing dot and
// whether it matches only that name, or the reason the line is skipped.
func parseListLine(line string) (name string, exact bool, reason string) {
	if line == "/ip" || strings.HasPrefix(line, "/ip ") {
		return "", false, skipMikrotik
	}
	cand := line
	attrs := true // a trailing " @attr" may follow the value
	switch {
	case hasAnyFold(line, "nftset=/", "ipset=/", "server=/"):
		_, rest, _ := strings.Cut(line, "=/")
		cand, _, _ = strings.Cut(rest, "/")
		attrs = false
	case hasFold(line, "DOMAIN-SUFFIX,"):
		rest, _ := cutFold(line, "DOMAIN-SUFFIX,")
		cand, _, _ = strings.Cut(rest, ",")
		attrs = false
	case hasFold(line, "DOMAIN-KEYWORD,"):
		return "", false, skipKeyword
	default:
		for _, f := range []struct {
			prefix, reason string
			exact          bool
		}{
			{"domain:", "", false}, {"full:", "", true},
			{"include:", skipInclude, false}, {"regexp:", skipRegexp, false}, {"keyword:", skipKeyword, false},
		} {
			rest, ok := cutFold(line, f.prefix)
			if !ok {
				continue
			}
			if f.reason != "" {
				return "", false, f.reason
			}
			exact = f.exact
			cand = rest
			if fields := strings.Fields(rest); len(fields) > 0 {
				cand, _, _ = strings.Cut(fields[0], ":") // v2fly "domain:x:@attr"
				if len(fields) > 1 && !strings.HasPrefix(fields[1], "@") {
					return "", false, skipInvalid
				}
			}
			attrs = false
			break
		}
	}
	if attrs {
		fields := strings.Fields(cand)
		if len(fields) > 1 && !strings.HasPrefix(fields[1], "@") {
			return "", false, skipInvalid
		}
		cand = fields[0]
	}
	if _, err := netip.ParseAddr(cand); err == nil {
		return "", false, skipIP
	}
	if _, err := netip.ParsePrefix(cand); err == nil {
		return "", false, skipCIDR
	}
	if strings.Contains(cand, "*") {
		return "", false, skipWildcard
	}
	name, reason = normalizeListName(cand)
	return name, exact, reason
}

func hasFold(s, prefix string) bool { _, ok := cutFold(s, prefix); return ok }

func hasAnyFold(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if hasFold(s, p) {
			return true
		}
	}
	return false
}

// normalizeListName lower-cases c, strips one leading and one trailing dot, converts an IDN to
// punycode and checks the name. A dotless name is "tld": it would match a whole top-level domain.
func normalizeListName(c string) (string, string) {
	c = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(c, "."), "."))
	if c == "" {
		return "", skipInvalid
	}
	if !isASCII(c) {
		a, err := idna.Lookup.ToASCII(c)
		if err != nil || a == "" {
			return "", skipInvalid
		}
		c = a
	}
	if len(c) > 253 {
		return "", skipInvalid
	}
	labels := strings.Split(c, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.ContainsFunc(l, badLabelChar) {
			return "", skipInvalid
		}
	}
	if len(labels) == 1 {
		return "", skipTLD
	}
	if strings.IndexFunc(labels[len(labels)-1], func(r rune) bool { return r < '0' || r > '9' }) < 0 {
		return "", skipInvalid // an all-digit last label is a malformed address, not a name
	}
	return c + ".", ""
}

func badLabelChar(r rune) bool {
	letter, digit := r >= 'a' && r <= 'z', r >= '0' && r <= '9'
	return !letter && !digit && r != '-' && r != '_'
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
