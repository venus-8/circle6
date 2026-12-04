#Upstream: {
	address:   string
	port?:     int & >=1 & <=65535
	protocol:  *"udp" | "tls" | "tcp"
	tls_name?: string
}

// #Route installs a /128 route into routing table `table` over `dev` (optionally `via` an IPv6
// gateway) for every native AAAA answered for a name the rule matches. Linux only.
#Route: {
	table: int & >=1 & <=4294967295
	dev:   string & !=""
	via?:  string
}

// #Rule gives the domains (and their subdomains) their own synthesis prefix.
#Rule: {
	domains:        [...string]
	lists?:         [...string]
	prefix:         string
	ignore_native?: bool
	// no_a answers A for a matched name with NODATA and strips ipv4hint and ipv6hint
	// from HTTPS (65) and SVCB (64). Absent or false leaves those types unchanged.
	// AAAA is not affected (#295).
	no_a?:          bool
	// dual_stack, when set, replaces dns64.fakeip.dual_stack for a name this rule
	// matches (#302). Absent inherits the global value. false synthesizes a name
	// that has an A into this prefix instead of faking it. true fakes that name
	// even when the global key is false. An AAAA-only name is still faked.
	// A rule with route is unchanged.
	dual_stack?:    bool
	route?:         #Route
	// max_ttl caps answer and authority RR TTLs, and an SOA MINIMUM, for a matched name.
	// Seconds, 0..604800. 0 turns the cap off. Absent is 60 (#281).
	max_ttl: *60 | (int & >=0 & <=604800)
}

#Listener: {
	address: string
	port?:   int & >=1 & <=65535
	dns64?: {
		enabled?: bool
		prefix?:  string
		ignore_native?: bool
		// negative_max_ttl replaces the global one. Seconds, 0..604800. 0 turns the cap off.
		// Absent inherits the effective global value; this field has no default of its own (#281).
		negative_max_ttl?: int & >=0 & <=604800
		rules?: [...#Rule]
	}
	tls?: {
		cert?: string
		key?:  string
		name:  string
		ddr:   *true | bool
		acme?: bool
	}
}

#Config: {
	listen:    [...(string | #Listener)] | *["[::1]:5300"]
	upstreams: [...#Upstream] | *[]
	dns64: {
		enabled: *true | bool
		prefix:  *"64:ff9b::/96" | string
		ignore_native: *false | bool
		// negative_max_ttl caps the authority SOA TTL and SOA MINIMUM of NODATA and NXDOMAIN.
		// Seconds, 0..604800. 0 turns the cap off. Absent is 60, also when the config has no
		// dns64 block. A listener value replaces this one; an unset listener field inherits it (#281).
		negative_max_ttl: *60 | (int & >=0 & <=604800)
		rules?: [...#Rule]
		// lists seeds a runtime domain list from a file at startup (#296).
		// The key is the list name. A relative file is resolved against the
		// config file's directory when the process starts. Absent: no seeds.
		lists?: [string]: {
			file: string
		}
		// fakeip answers an ignore_native name with addresses in prefix and pushes each
		// one to the nat64 API before the answer is written. Without dual_stack that
		// is only a name with no A. Absent: off.
		fakeip?: {
			prefix: string
			ttl:    *"10m" | string
			// dual_stack also fakes a name that has an A, before synthesis (#300).
			// A failed push keeps the synthesized AAAA. Absent is false.
			dual_stack: *false | bool
			nat64: {
				api: string
				ca:  string
			}
		}
	}
	timeout:         *"2s" | string
	health_interval: *"5m" | string
	cache: {
		max_mb: *8 | (int & >=0)
	}
	stats: {
		enabled: *false | bool
		clients: *true | bool
	}
	log_queries: *false | bool
	log_level:   *"info" | "debug" | "warn" | "error"
	api: {
		tls_cert?: string
		tls_key?:  string
		jwt_key?:  string
	}
	hosts?: [string]: [...string]
	acme?: {
		email:     string
		cache:     string
		directory: *"https://acme-v02.api.letsencrypt.org/directory" | string
		listen:    *"[::]:80" | string
	}
	// nat64 is circle6-nat64's section. This binary does not read it. The block
	// is open so mode, pool and a later field do not fail dns64 startup.
	nat64?: {
		...
	}
}
