// v6->v6 fakeip (#233), translate mode only. dns64 (the other process, same file)
// answers an IPv6-only name with an address inside nat64.fakeip.prefix and PUT
// /v1/fakeip tells this process which real address it stands for. A packet to
// that fake address is rewritten to source -> real.
//
// The operator routes nat64.fakeip.prefix and nat64.fakeip.source to the TUN.
// The program installs no route for them, only the NAT64 prefix route it
// installs today. Values are documentation addresses (2001:db8::/32).
dns64: prefix: "2001:db8:64::/96"

nat64: {
	mode: "translate"
	pool: "192.0.2.1"
	fakeip: {
		prefix:      "2001:db8:f::/64"
		source:      "2001:db8:1::10-2001:db8:1::1f"
		ttl:         "10m"
		max_entries: 65536
	}
}
