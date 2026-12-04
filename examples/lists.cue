// Runtime domain lists (#265, #296). A rule's `lists` names lists. `dns64.lists.<name>.file` seeds
// that list from a file at startup (see lists-file.cue). API changes are memory only: a restart
// reloads the file and drops the API edits; the program never writes the file. A list with no
// seed file matches nothing until it is loaded. The entries fill the rule's domain set beside
// its static `domains`.
//
// Load:   curl --cacert ca.pem -H "Authorization: Bearer $TOKEN" -X PUT --data-binary @list.txt \
//           https://[2001:db8::1]:8443/v1/lists/ru-direct
// Clear:  curl ... -X DELETE https://[2001:db8::1]:8443/v1/lists/ru-direct
// Status: curl ... https://[2001:db8::1]:8443/v1/lists
//
// Matching: the longest matching suffix wins over the static domains and every list of the rule; a
// `full:` entry of a list matches only that exact name; at equal length an exact entry wins, then a
// static domain, then rule order. Needs --api-listen with api.tls_cert, api.tls_key and api.jwt_key.
dns64: {
	prefix: "2001:db8:64::/96"
	rules: [
		{lists: ["ru-direct"], prefix: "2001:db8:a::/96"},
		{domains: ["static.example.ru"], lists: ["ru-blocked", "extra"], prefix: "2001:db8:b::/96"},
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
