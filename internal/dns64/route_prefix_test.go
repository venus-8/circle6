package dns64

import (
	"testing"

	"github.com/miekg/dns"
)

// A native AAAA inside the rule's prefix or the DNS64 prefix is a NAT64 destination: it is answered but
// never routed.
func TestRouteSkipsAddressesInsideNAT64Prefixes(t *testing.T) {
	up := zone{
		"mix.example.ru./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{
				aaaaRR("mix.example.ru", "2001:db8:a::7", 60), // rule prefix
				aaaaRR("mix.example.ru", "64:ff9b::5", 60),    // global DNS64 prefix
				aaaaRR("mix.example.ru", "2001:db8:1::9", 60),
			})
		},
		"mix.example.ru./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	env := newRouteEnv(t, up, true, true, nil, exRu, nil)
	resp, _ := env.ask(t, "mix.example.ru")
	if n := len(aaaaStrings(resp)); n != 3 {
		t.Fatalf("answered %d addresses, want all 3", n)
	}
	if !env.fr.has(routeTable, "2001:db8:1::9") {
		t.Error("the native address was not routed")
	}
	if env.fr.has(routeTable, "2001:db8:a::7") || env.fr.has(routeTable, "64:ff9b::5") {
		t.Error("an address inside a NAT64 prefix was routed")
	}
	if n := env.fr.count(); n != 1 {
		t.Errorf("%d routes, want 1", n)
	}
}
