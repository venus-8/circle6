// Per-rule /128 routes (#272, Linux only, run as root or with CAP_NET_ADMIN). A rule with `route` makes
// dns64 install, for every native AAAA it answers for a name the rule matches, a /128 route into routing
// table `table` over `dev` (through `via`, an IPv6 gateway, when given), BEFORE the answer is written.
// The ip rules that send the table's traffic out are the operator's; dns64 only fills the table.
//
// With ignore_native a dual-stack name still gets the synthesized address in the rule's prefix (no
// route). An IPv6-only name (AAAA, no A) gets its native AAAA answered and routed instead of an empty
// answer. Without ignore_native the native AAAA is answered and routed as is. A rule without `route`
// behaves as before. Synthesized addresses are never routed.
//
// A route lives at least the record TTL (clamped to 300 s .. 86400 s) after the last answer that carried
// it, is removed when a list that matched its name is cleared or replaced, is re-added within 5 s if
// the table is flushed, and is deleted at shutdown. Routes carry rtm_protocol 212: startup deletes the
// leftovers of that protocol in the named tables. State: GET /v1/routes.
dns64: {
	prefix: "2001:db8:64::/96"
	rules: [
		{
			domains:       ["example.ru"]
			lists:         ["ru-direct"]
			prefix:        "2001:db8:a::/96"
			ignore_native: true
			route: {table: 100, dev: "tun0"}
		},
		{
			domains: ["example.net"]
			prefix:  "2001:db8:b::/96"
			route: {table: 101, dev: "tun1", via: "2001:db8:ffff::1"}
		},
	]
}

listen: [
	"[::1]:5300",
]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
]

api: {
	tls_cert: "api.pem"
	tls_key:  "api-key.pem"
	jwt_key:  "jwt.key"
}
