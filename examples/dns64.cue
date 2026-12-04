// Full example: DNS64 with the well-known prefix, three public resolvers over IPv6 DoT.
listen: ["[::1]:5300"]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
	{address: "2001:4860:4860::8888", protocol: "tls", tls_name: "dns.google"},
	{address: "2620:fe::fe", protocol: "tls", tls_name: "dns.quad9.net"},
]

dns64: prefix: "64:ff9b::/96"

timeout:     "2s"
log_queries: false
log_level:   "info"
