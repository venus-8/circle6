package nat64

import "net/netip"

// nonGlobalV4 is circle6-nat64's own list of addresses refuseReason will not dial:
// RFC 1918 plus RFC 5735 section 3 (RFC 6052 section 3.1), plus 100.64/10 (RFC 6598)
// and 192.0.0.0/24 (RFC 6890). It is not the dns64 list.
var nonGlobalV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// IsGlobalIPv4 reports whether a may be a NAT64 egress destination.
func IsGlobalIPv4(a netip.Addr) bool {
	for _, p := range nonGlobalV4 {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
