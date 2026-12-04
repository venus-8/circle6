// Debug run with DNS64 turned off (it is on by default): three DoT upstreams in priority order (chain falls back on failure), 5s per attempt, every query logged.
listen: ["[::1]:5300"]

dns64: enabled: false

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
	{address: "2001:4860:4860::8888", protocol: "tls", tls_name: "dns.google"},
	{address: "2620:fe::fe", protocol: "tls", tls_name: "dns.quad9.net"},
]

timeout:     "5s"
log_queries: true
log_level:   "debug"
