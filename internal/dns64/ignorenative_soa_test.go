package dns64

import (
	"testing"

	"github.com/miekg/dns"
)

// A positive AAAA carries no authority. ignore_native NODATA must still carry one SOA,
// the A reply's, so the client has a negative TTL (RFC 2308, #241).
func TestIgnoreNativeNODATACarriesSOA(t *testing.T) {
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8::9", 60)})
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, nil, soaRR("v6.test", 30))
		},
	}.up()
	r, synth := resolveIgnoring(t, up, query("v6.test", dns.TypeAAAA))
	if synth || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("synth=%v rcode=%d answer=%v", synth, r.Rcode, r.Answer)
	}
	if len(r.Ns) == 0 {
		t.Errorf("NODATA without SOA in authority: no negative TTL for the client (RFC 2308)")
	}
}
