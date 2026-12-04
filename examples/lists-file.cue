// A runtime list seeded from a file at startup (#296). `dns64.lists.<name>.file` is read
// before the first query with the same parser and caps as PUT /v1/lists/<name>. A relative
// path is resolved against the directory of this file. API changes are memory only: a restart
// reloads the file and the program never writes it. A list with no file (see lists.cue) matches
// nothing until the API loads it.
//
// lists-direct.txt sits next to this file:
//   example.test
//   full:exact.example.test
dns64: {
	prefix: "2001:db8:64::/96"
	lists: {
		"direct": {file: "lists-direct.txt"}
	}
	rules: [
		{lists: ["direct"], prefix: "2001:db8:a::/96"},
	]
}

listen: [
	"[::1]:5300",
]

upstreams: [
	{address: "2606:4700:4700::1111", protocol: "tls", tls_name: "cloudflare-dns.com"},
]

api: {
	tls_cert: "api.pem"
	tls_key:  "api-key.pem"
	jwt_key:  "jwt.key"
}
