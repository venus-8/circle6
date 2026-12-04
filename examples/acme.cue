// DoT listener whose certificate comes from ACME (HTTP-01). tls.acme forbids cert and key.
// File certificates stay examples/dot.cue. Off when the acme section is absent.
listen: [
	"[::1]:5300",
	{address: "::1", tls: {name: "dns.example", acme: true}},
]

upstreams: [
	{address: "2001:db8::53"},
]

acme: {
	email: "admin@example.com"
	cache: "/var/lib/circle6/acme"
}
