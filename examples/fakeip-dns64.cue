// Fake IPv6 answers (#233, #300). With ignore_native, a name that has native AAAA
// and no A is answered with addresses inside dns64.fakeip.prefix instead of NODATA.
// dual_stack does the same when the name also has an A; a failed push falls back to
// synthesis. Each address is PUT to nat64.api before the answer is written.
// nat64.ca verifies that API's certificate. api.jwt_key signs the bearer token; the
// nat64 process uses the same key. Absent fakeip leaves the NODATA behaviour.
// The PEM paths are placeholders.
dns64: {
	prefix: "2001:db8:64::/96"
	ignore_native: true
	fakeip: {
		prefix: "2001:db8:f::/64"
		ttl:    "10m"
		dual_stack: true // also fake a name that has an A (#300). false keeps A synthesis.
		nat64: {
			api: "https://[2001:db8::64]:8443"
			ca:  "nat64-ca.pem"
		}
	}
	rules: [{
		domains: ["example.test"]
		prefix:  "2001:db8:a::/96"
		dual_stack: false // this name keeps A synthesis; other names follow the global key (#302).
	}]
}

listen: [
	"[::1]:5300",
]

upstreams: [
	{address: "2001:db8::53", protocol: "udp"},
]

api: {
	tls_cert: "api.pem"
	tls_key:  "api-key.pem"
	jwt_key:  "jwt.key"
}
