package hosts

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/ddr"
	"github.com/venus-8/circle6/internal/dns64"
	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

// countingUp is the upstream under a real dns64.Resolver: every name has a public A record, so a
// query that reaches it would let DNS64 synthesize an AAAA.
type countingUp struct{ n atomic.Int32 }

func (c *countingUp) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	c.n.Add(1)
	m := new(dns.Msg)
	m.SetReply(q)
	if q.Question[0].Qtype == dns.TypeA {
		m.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 7),
		}}
	}
	return m, nil
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func setup(recs map[string][]netip.Addr) (Resolver, *countingUp) {
	up := &countingUp{}
	return New(recs).Wrap(dns64.New(up, netip.MustParsePrefix("64:ff9b::/96"))), up
}

func ask(t *testing.T, r Resolver, name string, qtype uint16) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	m, synth, err := r.Resolve(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if synth {
		t.Errorf("%s %d: local answer marked synthesized", name, qtype)
	}
	return m
}

var recs = map[string][]netip.Addr{
	"router.home.arpa.":  addrs("2001:db8::1", "2001:db8::2", "192.0.2.1"),
	"nas.home.arpa.":     addrs("2001:db8::10"),
	"printer.home.arpa.": addrs("192.0.2.30"),
}

func TestAAAAFromList(t *testing.T) {
	r, up := setup(recs)
	m := ask(t, r, "router.home.arpa.", dns.TypeAAAA)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 2 {
		t.Fatalf("rcode %d answers %v", m.Rcode, m.Answer)
	}
	for i, want := range []string{"2001:db8::1", "2001:db8::2"} {
		a, ok := m.Answer[i].(*dns.AAAA)
		if !ok || a.AAAA.String() != want || a.Hdr.Ttl != 300 || a.Hdr.Name != "router.home.arpa." {
			t.Errorf("answer %d = %v", i, m.Answer[i])
		}
	}
	if up.n.Load() != 0 {
		t.Errorf("upstream queried %d times", up.n.Load())
	}
}

func TestAFromList(t *testing.T) {
	r, _ := setup(recs)
	m := ask(t, r, "router.home.arpa.", dns.TypeA)
	if len(m.Answer) != 1 {
		t.Fatalf("answers %v", m.Answer)
	}
	if a, ok := m.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.1" || a.Hdr.Ttl != 300 {
		t.Errorf("answer = %v", m.Answer[0])
	}
}

// printer.home.arpa has only an IPv4 record: AAAA is NOERROR empty, never a synthesized address,
// and the public A of the upstream is never asked.
func TestAbsentFamilyEmptyNoSynthesis(t *testing.T) {
	r, up := setup(recs)
	m := ask(t, r, "printer.home.arpa.", dns.TypeAAAA)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("AAAA of a v4-only name: rcode %d answers %v", m.Rcode, m.Answer)
	}
	m = ask(t, r, "nas.home.arpa.", dns.TypeA)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("A of a v6-only name: rcode %d answers %v", m.Rcode, m.Answer)
	}
	if up.n.Load() != 0 {
		t.Errorf("upstream queried %d times", up.n.Load())
	}
}

func TestOtherQtypesEmpty(t *testing.T) {
	r, up := setup(recs)
	for _, qt := range []uint16{dns.TypeTXT, dns.TypeMX, dns.TypeNS, dns.TypeSOA, dns.TypeANY, dns.TypeHTTPS, dns.TypeCNAME} {
		m := ask(t, r, "router.home.arpa.", qt)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
			t.Errorf("%s: rcode %d answers %v", dns.TypeToString[qt], m.Rcode, m.Answer)
		}
	}
	if up.n.Load() != 0 {
		t.Errorf("upstream queried %d times", up.n.Load())
	}
}

func TestCaseInsensitiveOwnerKeepsQueryCase(t *testing.T) {
	r, _ := setup(recs)
	m := ask(t, r, "NaS.Home.ARPA.", dns.TypeAAAA)
	if len(m.Answer) != 1 || m.Answer[0].Header().Name != "NaS.Home.ARPA." {
		t.Fatalf("answers %v", m.Answer)
	}
}

func TestPTRv6(t *testing.T) {
	r, up := setup(recs)
	rev, _ := dns.ReverseAddr("2001:db8::10")
	m := ask(t, r, rev, dns.TypePTR)
	if len(m.Answer) != 1 {
		t.Fatalf("answers %v", m.Answer)
	}
	p, ok := m.Answer[0].(*dns.PTR)
	if !ok || p.Ptr != "nas.home.arpa." || p.Hdr.Ttl != 300 || p.Hdr.Name != rev {
		t.Errorf("answer = %v", m.Answer[0])
	}
	if up.n.Load() != 0 {
		t.Errorf("upstream queried %d times", up.n.Load())
	}
}

func TestPTRv4(t *testing.T) {
	r, up := setup(recs)
	m := ask(t, r, "30.2.0.192.in-addr.arpa.", dns.TypePTR)
	if len(m.Answer) != 1 {
		t.Fatalf("answers %v", m.Answer)
	}
	if p, ok := m.Answer[0].(*dns.PTR); !ok || p.Ptr != "printer.home.arpa." {
		t.Errorf("answer = %v", m.Answer[0])
	}
	if up.n.Load() != 0 {
		t.Errorf("upstream queried %d times", up.n.Load())
	}
}

func TestPTRSmallestNameWins(t *testing.T) {
	for i := 0; i < 20; i++ { // map order is random: the result must not be
		r, _ := setup(map[string][]netip.Addr{
			"b.home.arpa.": addrs("2001:db8::5"),
			"a.home.arpa.": addrs("2001:db8::5"),
			"c.home.arpa.": addrs("2001:db8::5"),
		})
		rev, _ := dns.ReverseAddr("2001:db8::5")
		m := ask(t, r, rev, dns.TypePTR)
		if len(m.Answer) != 1 || m.Answer[0].(*dns.PTR).Ptr != "a.home.arpa." {
			t.Fatalf("answers %v", m.Answer)
		}
	}
}

func TestUnlistedPassesThrough(t *testing.T) {
	r, up := setup(recs)
	q := new(dns.Msg)
	q.SetQuestion("other.example.", dns.TypeA)
	m, _, err := r.Resolve(context.Background(), q)
	if err != nil || len(m.Answer) != 1 || up.n.Load() != 1 {
		t.Fatalf("answers %v err %v upstream %d", m.Answer, err, up.n.Load())
	}
	rev, _ := dns.ReverseAddr("2001:db8::99")
	if m := ask(t, r, rev, dns.TypePTR); len(m.Answer) != 0 || up.n.Load() != 2 {
		t.Errorf("unlisted PTR: answers %v, upstream queries %d (want 2)", m.Answer, up.n.Load())
	}
}

// TestDDRWinsOverHosts: the ddr wrapper sits outside, so a hosts entry for a DoT name or for
// resolver.arpa never overrides it.
func TestDDRWinsOverHosts(t *testing.T) {
	d := &ddr.Directory{}
	d.Set([]ddr.Endpoint{{Name: "dns.home.arpa.", Addr: netip.MustParseAddrPort("[2001:db8::53]:853"), Advertise: true}})
	up := &countingUp{}
	r := d.Wrap(New(map[string][]netip.Addr{
		"dns.home.arpa.":      addrs("2001:db8::99"),
		"_dns.resolver.arpa.": addrs("2001:db8::98"),
	}).Wrap(dns64.New(up, netip.MustParsePrefix("64:ff9b::/96"))))
	m := ask(t, r, "dns.home.arpa.", dns.TypeAAAA)
	if len(m.Answer) != 1 || m.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::53" {
		t.Errorf("tls.name answer = %v", m.Answer)
	}
	m = ask(t, r, "_dns.resolver.arpa.", dns.TypeAAAA)
	if len(m.Answer) != 0 {
		t.Errorf("resolver.arpa answer = %v", m.Answer)
	}
	if up.n.Load() != 0 {
		t.Errorf("upstream queried %d times", up.n.Load())
	}
}
