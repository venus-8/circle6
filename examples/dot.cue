// A plain listener and a DoT listener (RFC 7858). tls: cert and key are PEM files, name is the
// certificate's DNS name (the DDR target); ddr: false hides the listener from _dns.resolver.arpa.
listen: [
	"[::1]:5300",
	{address: "::1", port: 8853, tls: {cert: "dot.crt", key: "dot.key", name: "dns.example"}},
]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
]
