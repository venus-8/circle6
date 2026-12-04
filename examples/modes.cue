// Different DNS64 modes on different addresses of one process. Object form: port defaults to 53;
// a listener dns64 field overrides the global dns64 field, an absent field inherits it.
listen: [
	"[::1]:5300",                                       // string form: global dns64
	{address: "2001:db8::53"},                          // port 53, global dns64
	{address: "2001:db8::54", dns64: {enabled: false}}, // forwarder only
	{address: "2001:db8::55", port: 53, dns64: {prefix: "2001:db8:64::/96", ignore_native: true}},
]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
	{address: "2001:4860:4860::8888", protocol: "tls", tls_name: "dns.google"},
	{address: "2620:fe::fe", protocol: "tls", tls_name: "dns.quad9.net"},
]
