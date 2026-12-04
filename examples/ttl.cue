// Per-rule answer TTL cap and a negative-answer cap (#281). max_ttl caps every
// answer and authority RR for a name the rule matches. negative_max_ttl caps the
// SOA TTL and SOA MINIMUM of NODATA and NXDOMAIN. A listener's negative_max_ttl
// replaces the global one. Both default to 60 when absent; 0 turns a cap off.
// Seconds, 0..604800. The listener field has no default of its own: absent
// inherits the effective global value.
dns64: {
	prefix: "2001:db8:64::/96"
	negative_max_ttl: 300
	rules: [
		{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: 60},
		{domains: ["example.net"], prefix: "2001:db8:b::/96", max_ttl: 120, ignore_native: true},
	]
}

listen: [
	"[::1]:5300",
	{address: "2001:db8::53", port: 5300, dns64: {negative_max_ttl: 30}},
]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
]
