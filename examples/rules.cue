// Per-domain synthesis prefix. A name equal to a rule domain or under it (on a label boundary) is
// synthesized with that rule's prefix; the longest matching domain wins; every other name uses the
// listener's prefix. A rule's ignore_native, when set, replaces the listener's for those names only.
// A listener's rules replace the global list whole. Rules apply only where DNS64 is on.
dns64: {
	prefix: "2001:db8:64::/96"
	rules: [
		{domains: ["example.ru", "example.su"], prefix: "2001:db8:a::/96"},
		// Longer domain wins over example.ru above; native AAAA is dropped for these names only.
		{domains: ["static.example.ru"], prefix: "2001:db8:b::/96", ignore_native: true},
	]
}

listen: [
	"[::1]:5300", // global rules
	{address: "2001:db8::53", port: 5300, dns64: {rules: [{domains: ["example.net"], prefix: "2001:db8:c::/96"}]}}, // own rules, the global list is not used
	{address: "2001:db8::54", port: 5300, dns64: {rules: []}}, // no rules
]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
	{address: "2001:4860:4860::8888", protocol: "tls", tls_name: "dns.google"},
	{address: "2620:fe::fe", protocol: "tls", tls_name: "dns.quad9.net"},
]
