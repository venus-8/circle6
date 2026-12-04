// Static local records: a LAN name answered from the config, never from the upstream. IPv6 literals
// answer AAAA, IPv4 literals answer A. A name that is listed gets every query answered here; an
// absent family is an empty answer, so DNS64 does not synthesize from a public A record of the
// same name. Names are exact and case-insensitive. PTR of a listed address answers the name.
listen: ["[::1]:5300"]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
	{address: "2001:4860:4860::8888", protocol: "tls", tls_name: "dns.google"},
]

hosts: {
	"router.home.arpa": ["2001:db8::1"]
	"nas.example":      ["2001:db8::10", "192.0.2.10"]
}
