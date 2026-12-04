// #Config is the fields circle6-nat64 reads from the shared file. It is open:
// a field this binary does not read is ignored, so a dns64 schema change cannot
// fail nat64 startup. dns64 keeps the closed schema as the strict check of the file.
#Config: {
	dns64: {
		prefix: *"64:ff9b::/96" | string
		...
	}
	stats: {
		enabled: *false | bool
		...
	}
	log_level: *"info" | "debug" | "warn" | "error"
	api: {
		tls_cert?: string
		tls_key?:  string
		jwt_key?:  string
		...
	}
	// nat64 is this binary's mode. proxy is the gVisor path; translate is packet
	// translation and then nat64.pool is required. Unknown fields stay ignored.
	// fakeip is closed: a typo in that block fails startup. It is valid only
	// with mode translate (checked in Go, the schema does not say so).
	nat64: {
		mode: *"proxy" | "translate"
		pool?: string
		fakeip?: {
			prefix: string
			source: string
			ttl: *"10m" | string
			max_entries: *65536 | int
		}
		...
	}
	...
}
