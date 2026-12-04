package ddr

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

type stub struct{ calls []string }

func (s *stub) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	s.calls = append(s.calls, q.Question[0].Name)
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(192, 0, 2, 1)}}
	return m, false, nil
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
		t.Errorf("%s: local answer marked synthesized", name)
	}
	return m
}

func setup(eps ...Endpoint) (Resolver, *stub) {
	d := &Directory{}
	d.Set(eps)
	s := &stub{}
	return d.Wrap(s), s
}

func ep(name, addr string, advertise bool) Endpoint {
	return Endpoint{Name: name, Addr: netip.MustParseAddrPort(addr), Advertise: advertise}
}

func TestSVCBContent(t *testing.T) {
	r, s := setup(ep("dns.example.", "[2001:db8::53]:853", true), ep("dns2.example.", "[::]:8853", true))
	m := ask(t, r, "_dns.resolver.arpa.", dns.TypeSVCB)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 2 {
		t.Fatalf("rcode %d, answers %v", m.Rcode, m.Answer)
	}
	a, ok := m.Answer[0].(*dns.SVCB)
	if !ok || a.Priority != 1 || a.Target != "dns.example." || a.Hdr.Ttl != 300 || a.Hdr.Name != "_dns.resolver.arpa." {
		t.Fatalf("svcb 0 = %v", m.Answer[0])
	}
	if len(a.Value) != 3 {
		t.Fatalf("params = %v", a.Value)
	}
	if v := a.Value[0].(*dns.SVCBAlpn).Alpn; len(v) != 1 || v[0] != "dot" {
		t.Errorf("alpn = %v", v)
	}
	if v := a.Value[1].(*dns.SVCBPort).Port; v != 853 {
		t.Errorf("port = %d", v)
	}
	if v := a.Value[2].(*dns.SVCBIPv6Hint).Hint; len(v) != 1 || v[0].String() != "2001:db8::53" {
		t.Errorf("ipv6hint = %v", v)
	}
	b := m.Answer[1].(*dns.SVCB)
	if b.Target != "dns2.example." || len(b.Value) != 2 {
		t.Errorf("unspecified address must carry no ipv6hint: %v", b)
	}
	if _, err := m.Pack(); err != nil {
		t.Errorf("pack: %v", err)
	}
	if len(s.calls) != 0 {
		t.Errorf("forwarded: %v", s.calls)
	}
}

func TestDDROptOutExcluded(t *testing.T) {
	r, _ := setup(ep("dns.example.", "[2001:db8::53]:853", false))
	if m := ask(t, r, "_dns.resolver.arpa.", dns.TypeSVCB); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("answers = %v", m.Answer)
	}
	m := ask(t, r, "dns.example.", dns.TypeAAAA)
	if len(m.Answer) != 1 {
		t.Errorf("name must still resolve with ddr false: %v", m.Answer)
	}
}

func TestNoEndpointsEmpty(t *testing.T) {
	for name, r := range map[string]Resolver{
		"set empty": func() Resolver { r, _ := setup(); return r }(),
		"never set": (&Directory{}).Wrap(&stub{}),
	} {
		m := ask(t, r, "_dns.resolver.arpa.", dns.TypeSVCB)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
			t.Errorf("%s: rcode %d answers %v", name, m.Rcode, m.Answer)
		}
	}
}

func TestResolverArpaNeverForwarded(t *testing.T) {
	r, s := setup(ep("dns.example.", "[2001:db8::53]:853", true))
	cases := []struct {
		name  string
		qtype uint16
		rcode int
	}{
		{"_dns.resolver.arpa.", dns.TypeAAAA, dns.RcodeSuccess},
		{"_DNS.Resolver.ARPA.", dns.TypeA, dns.RcodeSuccess},
		{"resolver.arpa.", dns.TypeSVCB, dns.RcodeSuccess},
		{"resolver.arpa.", dns.TypeNS, dns.RcodeSuccess},
		{"foo.resolver.arpa.", dns.TypeAAAA, dns.RcodeNameError},
		{"_dns.foo.resolver.arpa.", dns.TypeSVCB, dns.RcodeNameError},
	}
	for _, c := range cases {
		m := ask(t, r, c.name, c.qtype)
		if m.Rcode != c.rcode || len(m.Answer) != 0 {
			t.Errorf("%s %s: rcode %d answers %v", c.name, dns.TypeToString[c.qtype], m.Rcode, m.Answer)
		}
	}
	if len(s.calls) != 0 {
		t.Errorf("forwarded: %v", s.calls)
	}
}

func TestNameAnswers(t *testing.T) {
	r, s := setup(
		ep("dns.example.", "[2001:db8::53]:853", true),
		ep("dns.example.", "[2001:db8::53]:8853", true),
		ep("dns.example.", "[2001:db8::54]:853", false),
		ep("dns.example.", "[::]:9853", true))
	m := ask(t, r, "DNS.example.", dns.TypeAAAA)
	if len(m.Answer) != 2 {
		t.Fatalf("answers = %v", m.Answer)
	}
	for i, want := range []string{"2001:db8::53", "2001:db8::54"} {
		a := m.Answer[i].(*dns.AAAA)
		if a.AAAA.String() != want || a.Hdr.Ttl != 300 {
			t.Errorf("answer %d = %v", i, a)
		}
	}
	if len(s.calls) != 0 {
		t.Errorf("AAAA forwarded: %v", s.calls)
	}
	// every other type of the name goes to the next resolver (the name may have A, TXT, ... records)
	for i, qt := range []uint16{dns.TypeA, dns.TypeSVCB, dns.TypeTXT} {
		m := ask(t, r, "dns.example.", qt)
		if len(m.Answer) != 1 || len(s.calls) != i+1 {
			t.Errorf("%s: not forwarded: answers %v, calls %v", dns.TypeToString[qt], m.Answer, s.calls)
		}
	}
}

func TestPassThrough(t *testing.T) {
	r, s := setup(ep("dns.example.", "[2001:db8::53]:853", true))
	for _, name := range []string{"www.dns.example.", "example.", "arpa.", "resolver.arpa.example."} {
		m := ask(t, r, name, dns.TypeA)
		if len(m.Answer) != 1 {
			t.Errorf("%s: not passed through: %v", name, m.Answer)
		}
	}
	if len(s.calls) != 4 {
		t.Errorf("calls = %v", s.calls)
	}
}

func TestUnspecifiedOnlyNameNotAnswered(t *testing.T) {
	r, s := setup(ep("dns.example.", "[::]:853", true))
	ask(t, r, "dns.example.", dns.TypeAAAA)
	if len(s.calls) != 1 {
		t.Errorf("a name without a concrete address goes upstream: %v", s.calls)
	}
}
