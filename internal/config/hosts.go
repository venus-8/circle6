package config

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// validateHosts checks the hosts section: names are domain names (case-insensitive, trailing dot
// optional, exact), addresses are IP literals (IPv6 -> AAAA, IPv4 -> A as data). The result is
// keyed by lower-case FQDN. Every violation names its key.
func validateHosts(hosts map[string][]string, fail func(string, ...any)) map[string][]netip.Addr {
	if len(hosts) == 0 {
		return nil
	}
	keys := make([]string, 0, len(hosts))
	for k := range hosts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string][]netip.Addr, len(hosts))
	origin := map[string]string{}
	for _, k := range keys {
		labels, valid := dns.IsDomainName(k)
		if !valid || labels == 0 || k == "." || strings.ContainsFunc(k, notNameChar) {
			fail("hosts[%q]: not a domain name", k)
			continue
		}
		name := strings.ToLower(dns.Fqdn(k))
		if prev, dup := origin[name]; dup {
			fail("hosts[%q]: duplicates hosts[%q]", k, prev)
			continue
		}
		origin[name] = k
		if len(hosts[k]) == 0 {
			fail("hosts[%q]: at least one address is required", k)
			continue
		}
		var addrs []netip.Addr
		ok := true
		for i, s := range hosts[k] {
			a, err := netip.ParseAddr(s)
			switch {
			case err != nil:
				fail("hosts[%q][%d]: %q is not an IP address", k, i, s)
				ok = false
			case a.Zone() != "":
				fail("hosts[%q][%d]: %q must not carry a zone", k, i, s)
				ok = false
			case a.Is4In6():
				fail("hosts[%q][%d]: %q is IPv4-mapped: write the IPv4 address", k, i, s)
				ok = false
			default:
				addrs = append(addrs, a)
			}
		}
		if ok {
			out[name] = addrs
		}
	}
	return out
}

// checkUOctet rejects a /96 prefix whose u octet (bits 64-71) is not zero (RFC 6052 section 2.2).
func checkUOctet(p netip.Prefix) bool { return p.Addr().As16()[8] == 0 }
