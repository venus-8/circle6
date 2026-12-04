package dns64

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/cache"
	"github.com/venus-8/circle6/internal/config"
)

// TestRuleMaxTTLCapsAnswerAndCache is the red-then-green check for #281: a listed name's
// answer and authority TTLs are capped, a name outside the rule is not, and a cache hit is capped
// again on the way out.
func TestRuleMaxTTLCapsAnswerAndCache(t *testing.T) {
	const maxTTL uint32 = 30
	up := (&fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		name := q.Question[0].Name
		m := reply(q, dns.RcodeSuccess, []dns.RR{
			cnameRR(name, "target.example.", 3600),
			aaaaRR(name, "2001:db8::1", 3600),
		}, &dns.SOA{
			Hdr: hdr("example.", dns.TypeSOA, 3600), Ns: "ns.example.", Mbox: "h.example.", Minttl: 3600,
		})
		m.Extra = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232, Ttl: 0x8000}}}
		return m, nil
	}}).wrapCount()
	c := cache.New(up.fakeUp, 1<<20, nil)
	r := NewWithRules(c, wkp, false, []Rule{{Domains: []string{"listed.example."}, Prefix: wkp, MaxTTL: maxTTL}})

	ask := func(name string) *dns.Msg {
		t.Helper()
		q := withDNSSEC(query(name, dns.TypeAAAA), true, false)
		resp, _, err := r.Resolve(context.Background(), q)
		if err != nil {
			t.Fatalf("Resolve %s: %v", name, err)
		}
		return resp
	}
	assertCapped := func(resp *dns.Msg, limit uint32) {
		t.Helper()
		for _, rr := range append(append([]dns.RR{}, resp.Answer...), resp.Ns...) {
			if rr.Header().Rrtype == dns.TypeOPT {
				t.Errorf("OPT in answer or authority: %v", rr)
			}
			if got := rr.Header().Ttl; got > limit {
				t.Errorf("%s TTL %d, want <= %d", dns.TypeToString[rr.Header().Rrtype], got, limit)
			}
			if soa, ok := rr.(*dns.SOA); ok && soa.Minttl > limit {
				t.Errorf("SOA MINIMUM %d, want <= %d", soa.Minttl, limit)
			}
		}
	}

	first := ask("listed.example")
	assertCapped(first, maxTTL)
	if opt := first.IsEdns0(); opt == nil || opt.Hdr.Ttl != 0x8000 {
		t.Errorf("OPT after cap = %v, want TTL 0x8000", first.Extra)
	}
	calls := up.count()
	second := ask("listed.example")
	if up.count() != calls {
		t.Fatalf("second query reached upstream (%d -> %d): not a cache hit", calls, up.count())
	}
	assertCapped(second, maxTTL)
	other := ask("other.example")
	for _, rr := range append(append([]dns.RR{}, other.Answer...), other.Ns...) {
		if rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		if got := rr.Header().Ttl; got != 3600 {
			t.Errorf("outside rule %s TTL %d, want 3600", dns.TypeToString[rr.Header().Rrtype], got)
		}
		if soa, ok := rr.(*dns.SOA); ok && soa.Minttl != 3600 {
			t.Errorf("outside rule SOA MINIMUM %d, want 3600", soa.Minttl)
		}
	}
}

// countingUp keeps fakeUp's count while letting the test replace nothing else.
type countingUp struct{ *fakeUp }

func (u *fakeUp) wrapCount() *countingUp { return &countingUp{u} }

func negMsg(q *dns.Msg, rcode int) *dns.Msg {
	m := reply(q, rcode, nil,
		&dns.SOA{Hdr: hdr("example.", dns.TypeSOA, 1800), Ns: "ns.example.", Mbox: "h.example.", Minttl: 1800},
		&dns.NSEC{Hdr: hdr("example.", dns.TypeNSEC, 1800), NextDomain: "a.example."},
	)
	m.Extra = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232, Ttl: 0x8000}}}
	return m
}

func soaOf(t *testing.T, resp *dns.Msg) *dns.SOA {
	t.Helper()
	for _, rr := range resp.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}
	t.Fatal("no authority SOA")
	return nil
}

func nsecTTL(t *testing.T, resp *dns.Msg) uint32 {
	t.Helper()
	for _, rr := range resp.Ns {
		if rr.Header().Rrtype == dns.TypeNSEC {
			return rr.Header().Ttl
		}
	}
	t.Fatal("no authority NSEC")
	return 0
}

// TestNegativeMaxTTL caps SOA TTL and MINIMUM on NODATA and NXDOMAIN, leaves an NSEC and the OPT
// RR alone, lets a per-listener value differ on a shared resolver, and lets the smaller of the rule
// cap and the negative cap win. A cache hit is capped again.
func TestNegativeMaxTTL(t *testing.T) {
	up := (&fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		rc := dns.RcodeSuccess
		if strings.HasPrefix(q.Question[0].Name, "nx.") {
			rc = dns.RcodeNameError
		}
		return negMsg(q, rc), nil
	}}).wrapCount()
	c := cache.New(up.fakeUp, 1<<20, nil)
	shared := New(c, wkp)
	lo := LimitTTL(shared, shared, 30)
	hi := LimitTTL(shared, shared, 300)
	unset := LimitTTL(shared, shared, 0)

	ask := func(res interface {
		Resolve(context.Context, *dns.Msg) (*dns.Msg, bool, error)
	}, name string, qtype uint16) *dns.Msg {
		t.Helper()
		resp, _, err := res.Resolve(context.Background(), query(name, qtype))
		if err != nil {
			t.Fatalf("Resolve %s: %v", name, err)
		}
		return resp
	}
	checkSOA := func(resp *dns.Msg, ttl, minttl, nsec uint32) {
		t.Helper()
		soa := soaOf(t, resp)
		if soa.Hdr.Ttl != ttl || soa.Minttl != minttl {
			t.Errorf("SOA TTL %d MINIMUM %d, want %d and %d", soa.Hdr.Ttl, soa.Minttl, ttl, minttl)
		}
		if got := nsecTTL(t, resp); got != nsec {
			t.Errorf("NSEC TTL %d, want %d", got, nsec)
		}
		if opt := resp.IsEdns0(); opt == nil || opt.Hdr.Ttl != 0x8000 {
			t.Errorf("OPT = %v, want TTL 0x8000", resp.Extra)
		}
	}

	checkSOA(ask(lo, "nodata.example", dns.TypeA), 30, 30, 1800)
	checkSOA(ask(lo, "nx.example", dns.TypeAAAA), 30, 30, 1800)
	calls := up.count()
	checkSOA(ask(lo, "nodata.example", dns.TypeA), 30, 30, 1800)
	if up.count() != calls {
		t.Fatalf("second NODATA reached upstream (%d -> %d): not a cache hit", calls, up.count())
	}
	checkSOA(ask(hi, "other.example", dns.TypeA), 300, 300, 1800)
	checkSOA(ask(unset, "plain.example", dns.TypeA), 1800, 1800, 1800)

	ruleUp := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) { return negMsg(q, dns.RcodeSuccess), nil }}
	tight := NewWithRules(ruleUp, wkp, false, []Rule{{Domains: []string{"listed.example."}, Prefix: wkp, MaxTTL: 100}})
	checkSOA(ask(LimitTTL(tight, tight, 30), "listed.example", dns.TypeA), 30, 30, 100)
	loose := NewWithRules(ruleUp, wkp, false, []Rule{{Domains: []string{"listed.example."}, Prefix: wkp, MaxTTL: 20}})
	checkSOA(ask(LimitTTL(loose, loose, 100), "listed.example", dns.TypeA), 20, 20, 20)
}

func TestRuleMaxTTLCapsSynthesizedAAAA(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		name := q.Question[0].Name
		if q.Question[0].Qtype == dns.TypeA {
			return reply(q, dns.RcodeSuccess, []dns.RR{aRR(name, "93.184.216.34", 3600)}), nil
		}
		return reply(q, dns.RcodeSuccess, nil, &dns.SOA{
			Hdr: hdr("example.", dns.TypeSOA, 3600), Ns: "ns.example.", Mbox: "h.example.", Minttl: 3600,
		}), nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{Domains: []string{"listed.example."}, Prefix: wkp, MaxTTL: 30}})
	resp, synth, err := r.Resolve(context.Background(), query("listed.example", dns.TypeAAAA))
	if err != nil || !synth {
		t.Fatalf("synth=%v err=%v", synth, err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].Header().Ttl != 30 {
		t.Fatalf("synthesized TTL = %v, want 30", resp.Answer)
	}
}

func TestRuleMaxTTLCapsOtherQtype(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		return reply(q, dns.RcodeSuccess, []dns.RR{
			&dns.TXT{Hdr: hdr(q.Question[0].Name, dns.TypeTXT, 3600), Txt: []string{"x"}},
		}), nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{Domains: []string{"listed.example."}, Prefix: wkp, MaxTTL: 30}})
	resp, _, err := r.Resolve(context.Background(), query("listed.example", dns.TypeTXT))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Answer[0].Header().Ttl != 30 {
		t.Errorf("TXT TTL %d, want 30", resp.Answer[0].Header().Ttl)
	}
	other, _, err := r.Resolve(context.Background(), query("other.example", dns.TypeTXT))
	if err != nil {
		t.Fatal(err)
	}
	if other.Answer[0].Header().Ttl != 3600 {
		t.Errorf("outside rule TXT TTL %d, want 3600", other.Answer[0].Header().Ttl)
	}
}

// fixedRes is a resolver that never reaches dns64: the shape of a hosts or DDR answer.
type fixedRes struct{ msg *dns.Msg }

func (f fixedRes) Resolve(context.Context, *dns.Msg) (*dns.Msg, bool, error) {
	return f.msg.Copy(), false, nil
}

func TestLimitTTLCapsLocalAnswer(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		t.Errorf("upstream called for %s", q.Question[0].Name)
		return nil, nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{Domains: []string{"local.example."}, Prefix: wkp, MaxTTL: 30}})
	msg := reply(query("local.example", dns.TypeAAAA), dns.RcodeSuccess, []dns.RR{aaaaRR("local.example", "2001:db8::1", 300)})
	lim := LimitTTL(fixedRes{msg}, r, 0)
	resp, _, err := lim.Resolve(context.Background(), query("local.example", dns.TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Answer[0].Header().Ttl != 30 {
		t.Errorf("local TTL %d, want 30", resp.Answer[0].Header().Ttl)
	}
	other, _, err := lim.Resolve(context.Background(), query("other.example", dns.TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if other.Answer[0].Header().Ttl != 300 {
		t.Errorf("outside rule local TTL %d, want 300", other.Answer[0].Header().Ttl)
	}
}

// TestTTLCapDefaults is the red-then-green check for the #281 defaults. An unset rule caps
// the answer at 60 s and max_ttl 0 lets the upstream TTL through. negative_max_ttl is 60 when
// the config has no dns64 block; a listener with the field unset inherits the global value
// (a global 300 stays 300), 0 on the listener leaves the SOA untouched, and a listener 30
// applies while the global cap is off.
func TestTTLCapDefaults(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		name := q.Question[0].Name
		if q.Question[0].Qtype == dns.TypeAAAA {
			return reply(q, dns.RcodeSuccess, []dns.RR{aaaaRR(name, "2001:db8::1", 3600)}), nil
		}
		return reply(q, dns.RcodeNameError, nil, &dns.SOA{
			Hdr: hdr("example.", dns.TypeSOA, 1800), Ns: "ns.example.", Mbox: "h.example.", Minttl: 1800,
		}), nil
	}}
	const head = "upstreams: [{address: \"2001:db8::53\"}]\n"
	cases := []struct {
		name     string
		src      string
		listener int
		qname    string
		qtype    uint16
		wantTTL  uint32
		wantMin  uint32 // SOA MINIMUM; ^uint32(0) means the answer is not an SOA check
		wantNeg  uint32
		wantRule *uint32 // nil: this listener has no rule to check
	}{
		{
			name: "unset rule caps at 60",
			src: head + `dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96"}]` + "\n" +
				`listen: ["[::1]:5300"]` + "\n",
			qname: "example.ru", qtype: dns.TypeAAAA, wantTTL: 60, wantMin: ^uint32(0),
			wantNeg: 60, wantRule: uint32Ptr(60),
		},
		{
			name: "max_ttl 0 lets 3600 through",
			src: head + `dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: 0}]` + "\n" +
				`listen: ["[::1]:5300"]` + "\n",
			qname: "example.ru", qtype: dns.TypeAAAA, wantTTL: 3600, wantMin: ^uint32(0),
			wantNeg: 60, wantRule: uint32Ptr(0),
		},
		{
			name:  "no dns64 block caps negative SOA at 60",
			src:   head + `listen: ["[::1]:5300"]` + "\n",
			qname: "nx.example", qtype: dns.TypeA, wantTTL: 60, wantMin: 60,
			wantNeg: 60,
		},
		{
			name: "global 300 listener unset stays 300",
			src: head + `dns64: negative_max_ttl: 300` + "\n" +
				`listen: ["[::1]:5300", {address: "::1", port: 5301, dns64: {negative_max_ttl: 0}}]` + "\n",
			qname: "nx.example", qtype: dns.TypeA, wantTTL: 300, wantMin: 300,
			wantNeg: 300,
		},
		{
			name: "global 300 listener 0 leaves the SOA untouched",
			src: head + `dns64: negative_max_ttl: 300` + "\n" +
				`listen: ["[::1]:5300", {address: "::1", port: 5301, dns64: {negative_max_ttl: 0}}]` + "\n",
			listener: 1,
			qname:    "nx.example", qtype: dns.TypeA, wantTTL: 1800, wantMin: 1800,
			wantNeg: 0,
		},
		{
			name: "global 0 listener 30 caps at 30",
			src: head + `dns64: negative_max_ttl: 0` + "\n" +
				`listen: [{address: "::1", port: 5302, dns64: {negative_max_ttl: 30}}]` + "\n",
			qname: "nx.example", qtype: dns.TypeA, wantTTL: 30, wantMin: 30,
			wantNeg: 30,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := config.Parse("t.cue", []byte(tc.src))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			rt, err := c.Validate()
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if tc.listener >= len(rt.Listen) {
				t.Fatalf("listen = %+v", rt.Listen)
			}
			l := rt.Listen[tc.listener]
			if l.NegativeMaxTTL != tc.wantNeg {
				t.Errorf("NegativeMaxTTL = %d, want %d", l.NegativeMaxTTL, tc.wantNeg)
			}
			if tc.wantRule != nil {
				if len(l.Rules) != 1 || l.Rules[0].MaxTTL != *tc.wantRule {
					t.Fatalf("rules = %+v, want MaxTTL %d", l.Rules, *tc.wantRule)
				}
			}
			rules := make([]Rule, len(l.Rules))
			for i, ru := range l.Rules {
				rules[i] = Rule{Domains: ru.Domains, Prefix: ru.Prefix, MaxTTL: ru.MaxTTL}
			}
			r := NewWithRules(up, l.Prefix, false, rules)
			lim := LimitTTL(r, r, l.NegativeMaxTTL)
			resp, _, err := lim.Resolve(context.Background(), query(tc.qname, tc.qtype))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if tc.qtype == dns.TypeAAAA {
				if len(resp.Answer) != 1 || resp.Answer[0].Header().Ttl != tc.wantTTL {
					t.Fatalf("AAAA = %v, want TTL %d", resp.Answer, tc.wantTTL)
				}
				return
			}
			soa := soaOf(t, resp)
			if soa.Hdr.Ttl != tc.wantTTL || soa.Minttl != tc.wantMin {
				t.Errorf("SOA TTL %d MINIMUM %d, want %d and %d", soa.Hdr.Ttl, soa.Minttl, tc.wantTTL, tc.wantMin)
			}
		})
	}
}

func uint32Ptr(n uint32) *uint32 { return &n }

func TestRuleMaxTTLCapsIPv4Only(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		t.Errorf("ipv4only.arpa went upstream")
		return nil, nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{Domains: []string{"ipv4only.arpa."}, Prefix: wkp, MaxTTL: 30}})
	resp, _, err := r.Resolve(context.Background(), query("ipv4only.arpa", dns.TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) == 0 {
		t.Fatal("no answer")
	}
	for _, rr := range resp.Answer {
		if rr.Header().Ttl != 30 {
			t.Errorf("%s TTL %d, want 30", dns.TypeToString[rr.Header().Rrtype], rr.Header().Ttl)
		}
	}
}
