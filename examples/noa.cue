// no_a (#295). A name equal to a rule domain or under it gets NODATA for A. HTTPS and SVCB
// keep their records and lose only ipv4hint and ipv6hint, so the client cannot use the real
// A and leave the rule's prefix. AAAA is unchanged. Absent or false leaves those types as
// they are. 2001:db8::/32 only.
dns64: {
	prefix: "2001:db8:64::/96"
	rules: [
		{domains: ["example.ru"], prefix: "2001:db8:a::/96", no_a: true},
		{domains: ["open.example.net"], prefix: "2001:db8:b::/96"},
	]
}

listen: ["[::1]:5300"]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
]
