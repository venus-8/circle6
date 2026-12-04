package dns64

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

// --- RFC 6052 ---

func TestEmbedExtractRFC6052Examples(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.33")
	tests := []struct{ prefix, want string }{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::c000:221"},
		{"64:ff9b::/96", "64:ff9b::c000:221"},
	}
	for _, tt := range tests {
		p := netip.MustParsePrefix(tt.prefix)
		got, err := Embed(p, v4)
		if err != nil {
			t.Errorf("Embed(%s): %v", tt.prefix, err)
			continue
		}
		if want := netip.MustParseAddr(tt.want); got != want {
			t.Errorf("Embed(%s) = %s, want %s", tt.prefix, got, want)
		}
		back, err := Extract(p, got)
		if err != nil || back != v4 {
			t.Errorf("Extract(%s, %s) = %v, %v", tt.prefix, got, back, err)
		}
	}
}

func TestEmbedExtractErrors(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.33")
	if _, err := Embed(netip.MustParsePrefix("2001:db8::/80"), v4); err == nil {
		t.Error("/80 accepted")
	}
	if _, err := Embed(netip.MustParsePrefix("64:ff9b::/96"), netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Error("IPv6 'IPv4' accepted")
	}
	if _, err := Extract(netip.MustParsePrefix("64:ff9b::/96"), netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Error("address outside the prefix accepted")
	}
}

// --- fake upstream ---

var (
	wkp = netip.MustParsePrefix("64:ff9b::/96")
	nsp = netip.MustParsePrefix("2001:db8:64::/96")
)

type fakeUp struct {
	mu      sync.Mutex
	queries []*dns.Msg
	handler func(q *dns.Msg) (*dns.Msg, error)
}

func (f *fakeUp) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	f.queries = append(f.queries, q.Copy())
	f.mu.Unlock()
	return f.handler(q)
}

func (f *fakeUp) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queries)
}

func (f *fakeUp) last() *dns.Msg {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queries[len(f.queries)-1]
}

func hdr(name string, t uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: dns.Fqdn(name), Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
}

func aRR(name, ip string, ttl uint32) dns.RR {
	return &dns.A{Hdr: hdr(name, dns.TypeA, ttl), A: net.ParseIP(ip).To4()}
}

func aaaaRR(name, ip string, ttl uint32) dns.RR {
	return &dns.AAAA{Hdr: hdr(name, dns.TypeAAAA, ttl), AAAA: net.ParseIP(ip)}
}

func cnameRR(name, target string, ttl uint32) dns.RR {
	return &dns.CNAME{Hdr: hdr(name, dns.TypeCNAME, ttl), Target: dns.Fqdn(target)}
}

func soaRR(zone string, ttl uint32) dns.RR {
	return &dns.SOA{Hdr: hdr(zone, dns.TypeSOA, ttl), Ns: "ns." + zone + ".", Mbox: "h." + zone + ".", Minttl: 5}
}

func reply(q *dns.Msg, rcode int, answer []dns.RR, ns ...dns.RR) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(q)
	r.Rcode = rcode
	r.Answer = answer
	r.Ns = ns
	return r
}

// zone answers by (name, type): a map entry is the response builder.
type zone map[string]func(q *dns.Msg) *dns.Msg

func (z zone) up() *fakeUp {
	return &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		key := strings.ToLower(q.Question[0].Name) + "/" + dns.TypeToString[q.Question[0].Qtype]
		if h, ok := z[key]; ok {
			return h(q), nil
		}
		return reply(q, dns.RcodeNameError, nil), nil
	}}
}

func query(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.Id = dns.Id()
	return q
}

func withDNSSEC(q *dns.Msg, do, cd bool) *dns.Msg {
	q.SetEdns0(1232, do)
	q.CheckingDisabled = cd
	return q
}

func resolve(t *testing.T, prefix netip.Prefix, up *fakeUp, q *dns.Msg) (*dns.Msg, bool) {
	t.Helper()
	r, synth, err := New(up, prefix).Resolve(context.Background(), q)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return r, synth
}

func answers(r *dns.Msg, qtype uint16) []dns.RR {
	var out []dns.RR
	for _, rr := range r.Answer {
		if rr.Header().Rrtype == qtype {
			out = append(out, rr)
		}
	}
	return out
}

func aaaaStrings(r *dns.Msg) []string {
	var out []string
	for _, rr := range answers(r, dns.TypeAAAA) {
		out = append(out, rr.(*dns.AAAA).AAAA.String())
	}
	return out
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v, want %v", got, want)
	}
}

func nodata(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeSuccess, nil, soaRR("example.test", 30)) }

// --- AAAA ---

func TestRealAAAAPassesThrough(t *testing.T) {
	up := zone{"dual.test./AAAA": func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{aaaaRR("dual.test", "2001:db8::1", 60)})
	}}.up()
	r, synth := resolve(t, wkp, up, query("dual.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"2001:db8::1"})
	if synth || up.count() != 1 {
		t.Errorf("synth=%v queries=%d, want a single AAAA query and no synthesis", synth, up.count())
	}
}

func TestOnlyMappedAAAAIsSynthesized(t *testing.T) {
	up := zone{
		"m.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("m.test", "::ffff:192.0.2.1", 60)})
		},
		"m.test./A": func(q *dns.Msg) *dns.Msg { return reply(q, 0, []dns.RR{aRR("m.test", "93.184.216.34", 120)}) },
	}.up()
	r, synth := resolve(t, nsp, up, query("m.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"2001:db8:64::5db8:d822"})
	if !synth {
		t.Error("not marked synthesized")
	}
	if rr := answers(r, dns.TypeAAAA)[0]; rr.Header().Ttl != 120 {
		t.Errorf("TTL = %d, want the A TTL 120 (no SOA)", rr.Header().Ttl)
	}
}

func TestMappedAmongRealAAAAIsDropped(t *testing.T) {
	up := zone{"m.test./AAAA": func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{aaaaRR("m.test", "::ffff:192.0.2.1", 60), aaaaRR("m.test", "2001:db8::5", 60)})
	}}.up()
	r, synth := resolve(t, nsp, up, query("m.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"2001:db8::5"})
	if synth || up.count() != 1 {
		t.Errorf("synth=%v queries=%d", synth, up.count())
	}
}

func TestNODATASynthesizedWithTTLRule(t *testing.T) {
	tests := []struct {
		name  string
		soa   []dns.RR
		aTTL  uint32
		wantT uint32
	}{
		{"SOA below A", []dns.RR{soaRR("example.test", 30)}, 300, 30},
		{"A below SOA", []dns.RR{soaRR("example.test", 900)}, 10, 10},
		{"no SOA, A below 600", nil, 100, 100},
		{"no SOA, A above 600", nil, 3600, 600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := zone{
				"v4.test./AAAA": func(q *dns.Msg) *dns.Msg { return reply(q, 0, nil, tt.soa...) },
				"v4.test./A":    func(q *dns.Msg) *dns.Msg { return reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", tt.aTTL)}) },
			}.up()
			r, synth := resolve(t, wkp, up, query("v4.test", dns.TypeAAAA))
			eq(t, aaaaStrings(r), []string{"64:ff9b::5db8:d822"})
			if !synth || r.Rcode != dns.RcodeSuccess || len(answers(r, dns.TypeA)) != 0 {
				t.Errorf("synth=%v rcode=%d A records=%d", synth, r.Rcode, len(answers(r, dns.TypeA)))
			}
			if got := answers(r, dns.TypeAAAA)[0].Header().Ttl; got != tt.wantT {
				t.Errorf("TTL = %d, want %d", got, tt.wantT)
			}
		})
	}
}

func TestSynthesisUsesSameQuestionAndBits(t *testing.T) {
	up := zone{
		"v4.test./AAAA": func(q *dns.Msg) *dns.Msg { return nodata(q) },
		"v4.test./A":    func(q *dns.Msg) *dns.Msg { return reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", 60)}) },
	}.up()
	q := withDNSSEC(query("v4.test", dns.TypeAAAA), true, false)
	q.RecursionDesired = true
	resolve(t, wkp, up, q)
	if up.count() != 2 {
		t.Fatalf("%d upstream queries, want 2", up.count())
	}
	aq := up.last()
	if aq.Question[0].Qtype != dns.TypeA || aq.Question[0].Name != "v4.test." || !aq.RecursionDesired {
		t.Errorf("A query = %v", aq.Question)
	}
	if opt := aq.IsEdns0(); opt == nil || !opt.Do() {
		t.Error("A query lost the EDNS DO bit")
	}
	if aq.Id == q.Id {
		t.Error("A query reuses the client query ID")
	}
}

func TestCNAMEChainKept(t *testing.T) {
	up := zone{
		"www.v4.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{cnameRR("www.v4.test", "host.v4.test", 300)}, soaRR("v4.test", 60))
		},
		"www.v4.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{cnameRR("www.v4.test", "host.v4.test", 300), aRR("host.v4.test", "93.184.216.34", 300)})
		},
	}.up()
	r, synth := resolve(t, wkp, up, query("www.v4.test", dns.TypeAAAA))
	if !synth || len(r.Answer) != 2 {
		t.Fatalf("synth=%v answer=%v", synth, r.Answer)
	}
	if c, ok := r.Answer[0].(*dns.CNAME); !ok || c.Target != "host.v4.test." {
		t.Errorf("answer[0] = %v, want the CNAME", r.Answer[0])
	}
	aaaa, ok := r.Answer[1].(*dns.AAAA)
	if !ok || aaaa.Hdr.Name != "host.v4.test." || aaaa.AAAA.String() != "64:ff9b::5db8:d822" || aaaa.Hdr.Ttl != 60 {
		t.Errorf("answer[1] = %v", r.Answer[1])
	}
	if r.Question[0].Qtype != dns.TypeAAAA || r.Question[0].Name != "www.v4.test." {
		t.Errorf("question = %v", r.Question)
	}
}

func TestNXDOMAINUntouched(t *testing.T) {
	up := zone{}.up()
	r, synth := resolve(t, wkp, up, query("nope.test", dns.TypeAAAA))
	if r.Rcode != dns.RcodeNameError || synth || up.count() != 1 {
		t.Errorf("rcode=%d synth=%v queries=%d", r.Rcode, synth, up.count())
	}
}

func TestServfailAAAATreatedAsEmpty(t *testing.T) {
	up := zone{
		"v4.test./AAAA": func(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeServerFailure, nil) },
		"v4.test./A":    func(q *dns.Msg) *dns.Msg { return reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", 60)}) },
	}.up()
	r, synth := resolve(t, wkp, up, query("v4.test", dns.TypeAAAA))
	if !synth || r.Rcode != dns.RcodeSuccess {
		t.Errorf("synth=%v rcode=%d, want synthesis per RFC 6147 5.1.2", synth, r.Rcode)
	}
}

func TestNoARecordReturnsOriginal(t *testing.T) {
	up := zone{
		"none.test./AAAA": func(q *dns.Msg) *dns.Msg { return nodata(q) },
		"none.test./A":    func(q *dns.Msg) *dns.Msg { return nodata(q) },
	}.up()
	r, synth := resolve(t, wkp, up, query("none.test", dns.TypeAAAA))
	if synth || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Errorf("synth=%v rcode=%d answer=%d ns=%d, want the original NODATA", synth, r.Rcode, len(r.Answer), len(r.Ns))
	}
}

func TestNonGlobalIPv4NeverSynthesized(t *testing.T) {
	v4 := func(ips ...string) *fakeUp {
		return zone{
			"p.test./AAAA": func(q *dns.Msg) *dns.Msg { return nodata(q) },
			"p.test./A": func(q *dns.Msg) *dns.Msg {
				var rrs []dns.RR
				for _, ip := range ips {
					rrs = append(rrs, aRR("p.test", ip, 60))
				}
				return reply(q, 0, rrs)
			},
		}.up()
	}
	r, synth := resolve(t, wkp, v4("10.0.0.1"), query("p.test", dns.TypeAAAA))
	if synth || len(r.Answer) != 0 {
		t.Errorf("WKP + 10.0.0.1 synthesized: %v", r.Answer)
	}
	r, synth = resolve(t, nsp, v4("10.0.0.1"), query("p.test", dns.TypeAAAA))
	if synth || len(r.Answer) != 0 {
		t.Errorf("NSP + 10.0.0.1 synthesized: %v", r.Answer)
	}
	r, _ = resolve(t, nsp, v4("10.0.0.1", "93.184.216.34"), query("p.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"2001:db8:64::5db8:d822"})
	r, _ = resolve(t, wkp, v4("10.0.0.1", "93.184.216.34"), query("p.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"64:ff9b::5db8:d822"})
}

func TestDNSSECBits(t *testing.T) {
	newUp := func() *fakeUp {
		return zone{
			"v4.test./AAAA": func(q *dns.Msg) *dns.Msg { return nodata(q) },
			"v4.test./A": func(q *dns.Msg) *dns.Msg {
				r := reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", 60)})
				r.AuthenticatedData = true
				return r
			},
		}.up()
	}
	tests := []struct {
		name      string
		do, cd    bool
		edns      bool
		wantSynth bool
	}{
		{"no EDNS", false, false, false, true},
		{"DO=0 CD=0", false, false, true, true},
		{"DO=1 CD=0", true, false, true, true},
		{"DO=0 CD=1", false, true, true, true},
		{"DO=1 CD=1", true, true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := query("v4.test", dns.TypeAAAA)
			if tt.edns {
				withDNSSEC(q, tt.do, tt.cd)
			}
			up := newUp()
			r, synth := resolve(t, wkp, up, q)
			if synth != tt.wantSynth {
				t.Errorf("synth=%v, want %v", synth, tt.wantSynth)
			}
			if synth && r.AuthenticatedData {
				t.Error("AD set on a synthesized answer (RFC 6147 5.5: a non-validating DNS64 never sets AD)")
			}
			if !synth && up.count() != 1 {
				t.Errorf("%d queries on passthrough, want 1", up.count())
			}
		})
	}
}

func TestNonINAAAAPassesThrough(t *testing.T) {
	up := zone{"v4.test./AAAA": nodata}.up()
	q := query("v4.test", dns.TypeAAAA)
	q.Question[0].Qclass = dns.ClassCHAOS
	_, synth := resolve(t, wkp, up, q)
	if synth || up.count() != 1 {
		t.Errorf("synth=%v queries=%d", synth, up.count())
	}
}

func TestAQueryFailureIsAnError(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		if q.Question[0].Qtype == dns.TypeA {
			return nil, errors.New("down")
		}
		return nodata(q), nil
	}}
	if _, _, err := New(up, wkp).Resolve(context.Background(), query("v4.test", dns.TypeAAAA)); err == nil {
		t.Error("want an error when the A lookup fails")
	}
}

func TestDNS64OffIsPassthrough(t *testing.T) {
	up := zone{"v4.test./AAAA": nodata}.up()
	r, synth := resolve(t, netip.Prefix{}, up, query("v4.test", dns.TypeAAAA))
	if synth || len(r.Answer) != 0 || up.count() != 1 {
		t.Errorf("synth=%v answer=%v queries=%d", synth, r.Answer, up.count())
	}
}

// --- ipv4only.arpa (RFC 8880 section 7) ---

func TestIPv4OnlyArpa(t *testing.T) {
	up := zone{"ipv4only.arpa./DS": func(q *dns.Msg) *dns.Msg { return nodata(q) }}.up()

	r, synth := resolve(t, wkp, up, query("IPv4Only.ARPA", dns.TypeA))
	var as []string
	for _, rr := range answers(r, dns.TypeA) {
		as = append(as, rr.(*dns.A).A.String())
	}
	eq(t, as, []string{"192.0.0.170", "192.0.0.171"})
	if synth || up.count() != 0 {
		t.Errorf("A: synth=%v upstream queries=%d, want local answer", synth, up.count())
	}

	r, synth = resolve(t, wkp, up, query("ipv4only.arpa", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"64:ff9b::c000:aa", "64:ff9b::c000:ab"})
	if !synth || up.count() != 0 {
		t.Errorf("AAAA wkp: synth=%v upstream queries=%d", synth, up.count())
	}

	r, _ = resolve(t, nsp, up, query("ipv4only.arpa", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"2001:db8:64::c000:aa", "2001:db8:64::c000:ab"})

	r, synth = resolve(t, netip.Prefix{}, up, query("ipv4only.arpa", dns.TypeAAAA))
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || synth || up.count() != 0 {
		t.Errorf("AAAA with DNS64 off: rcode=%d answer=%v", r.Rcode, r.Answer)
	}
	r, _ = resolve(t, netip.Prefix{}, up, query("ipv4only.arpa", dns.TypeA))
	if len(answers(r, dns.TypeA)) != 2 {
		t.Errorf("A with DNS64 off: %v", r.Answer)
	}

	r, _ = resolve(t, wkp, up, query("ipv4only.arpa", dns.TypeTXT))
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || up.count() != 0 {
		t.Errorf("TXT: rcode=%d answer=%v", r.Rcode, r.Answer)
	}

	r, _ = resolve(t, wkp, up, query("x.ipv4only.arpa", dns.TypeA))
	if r.Rcode != dns.RcodeNameError || up.count() != 0 {
		t.Errorf("subdomain: rcode=%d", r.Rcode)
	}

	resolve(t, wkp, up, query("ipv4only.arpa", dns.TypeDS))
	if up.count() != 1 {
		t.Errorf("DS must be resolved the usual way, upstream queries=%d", up.count())
	}
}

// --- PTR (RFC 6147 section 5.3.1) ---

func ptrName(t *testing.T, addr string) string {
	t.Helper()
	n, err := dns.ReverseAddr(addr)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPTRMapped(t *testing.T) {
	up := zone{"34.216.184.93.in-addr.arpa./PTR": func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{&dns.PTR{Hdr: hdr("34.216.184.93.in-addr.arpa", dns.TypePTR, 300), Ptr: "host.example."}})
	}}.up()
	name := ptrName(t, "64:ff9b::5db8:d822")
	r, synth := resolve(t, wkp, up, query(name, dns.TypePTR))
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 2 {
		t.Fatalf("rcode=%d answer=%v", r.Rcode, r.Answer)
	}
	if c, ok := r.Answer[0].(*dns.CNAME); !ok || c.Hdr.Name != name || c.Target != "34.216.184.93.in-addr.arpa." {
		t.Errorf("answer[0] = %v", r.Answer[0])
	}
	if p, ok := r.Answer[1].(*dns.PTR); !ok || p.Ptr != "host.example." {
		t.Errorf("answer[1] = %v", r.Answer[1])
	}
	if synth {
		t.Error("PTR mapping is not an AAAA synthesis")
	}
	if got := up.last().Question[0]; got.Name != "34.216.184.93.in-addr.arpa." || got.Qtype != dns.TypePTR {
		t.Errorf("upstream question = %v", got)
	}
	if r.Question[0].Name != name {
		t.Errorf("question = %v", r.Question)
	}
}

func TestPTRMappedNXDOMAINKeepsCNAME(t *testing.T) {
	up := zone{}.up()
	r, _ := resolve(t, nsp, up, query(ptrName(t, "2001:db8:64::5db8:d822"), dns.TypePTR))
	if r.Rcode != dns.RcodeNameError || len(r.Answer) != 1 {
		t.Errorf("rcode=%d answer=%v", r.Rcode, r.Answer)
	}
}

func TestPTROtherIsPassthrough(t *testing.T) {
	up := zone{}.up()
	// outside the prefix
	name := ptrName(t, "2001:db8::1")
	resolve(t, wkp, up, query(name, dns.TypePTR))
	if q := up.last().Question[0]; q.Name != name {
		t.Errorf("forwarded %v", q)
	}
	// not a full 32-nibble name
	short := "0.0.0.0.b.9.f.f.4.6.0.0.ip6.arpa."
	resolve(t, wkp, up, query(short, dns.TypePTR))
	if q := up.last().Question[0]; q.Name != short {
		t.Errorf("forwarded %v", q)
	}
	// in-addr.arpa PTR
	resolve(t, wkp, up, query("1.2.0.192.in-addr.arpa", dns.TypePTR))
	if up.count() != 3 {
		t.Errorf("%d upstream queries, want 3", up.count())
	}
	// WKP with a non-global embedded address is not a valid embedding
	n := up.count()
	resolve(t, wkp, up, query(ptrName(t, "64:ff9b::a00:1"), dns.TypePTR))
	if up.count() != n+1 || up.last().Question[0].Name != ptrName(t, "64:ff9b::a00:1") {
		t.Errorf("non-global WKP PTR was mapped")
	}
	// the same under a network-specific prefix
	n = up.count()
	resolve(t, nsp, up, query(ptrName(t, "2001:db8:64::a00:1"), dns.TypePTR))
	if up.count() != n+1 || up.last().Question[0].Name != ptrName(t, "2001:db8:64::a00:1") {
		t.Errorf("non-global NSP PTR was mapped")
	}
}

func TestPTRForIPv4OnlyAddresses(t *testing.T) {
	up := zone{}.up()
	r, _ := resolve(t, wkp, up, query(ptrName(t, "64:ff9b::c000:aa"), dns.TypePTR))
	if up.count() != 0 {
		t.Errorf("%d upstream queries, RFC 8880 7.2.1 answers locally", up.count())
	}
	ptrs := answers(r, dns.TypePTR)
	if len(ptrs) != 1 || ptrs[0].(*dns.PTR).Ptr != "ipv4only.arpa." {
		t.Errorf("answer = %v", r.Answer)
	}
}

// --- everything else ---

func TestOtherQueriesPassThrough(t *testing.T) {
	up := zone{"a.test./A": func(q *dns.Msg) *dns.Msg { return reply(q, 0, []dns.RR{aRR("a.test", "192.0.2.1", 60)}) }}.up()
	r, synth := resolve(t, wkp, up, query("a.test", dns.TypeA))
	if synth || up.count() != 1 || len(r.Answer) != 1 {
		t.Errorf("synth=%v queries=%d answer=%v", synth, up.count(), r.Answer)
	}
}

// --- audit fixes (#108) ---

func v4Zone(aaaa, a func(q *dns.Msg) *dns.Msg) *fakeUp {
	return zone{"v4.test./AAAA": aaaa, "v4.test./A": a}.up()
}

func goodA(q *dns.Msg) *dns.Msg { return reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", 60)}) }

func TestARcodeReturnedNotAAAANodata(t *testing.T) {
	up := v4Zone(nodata, func(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeServerFailure, nil) })
	r, synth := resolve(t, wkp, up, query("v4.test", dns.TypeAAAA))
	if synth || r.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode=%d synth=%v, want the A SERVFAIL", r.Rcode, synth)
	}
}

func TestAAAATransportErrorQueriesA(t *testing.T) {
	failAAAA := func(a func(q *dns.Msg) (*dns.Msg, error)) *fakeUp {
		return &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
			if q.Question[0].Qtype == dns.TypeAAAA {
				return nil, context.DeadlineExceeded
			}
			return a(q)
		}}
	}
	t.Run("A answers", func(t *testing.T) {
		up := failAAAA(func(q *dns.Msg) (*dns.Msg, error) { return goodA(q), nil })
		r, synth := resolve(t, wkp, up, query("v4.test", dns.TypeAAAA))
		eq(t, aaaaStrings(r), []string{"64:ff9b::5db8:d822"})
		if !synth {
			t.Error("not synthesized")
		}
		if got := answers(r, dns.TypeAAAA)[0].Header().Ttl; got != 60 {
			t.Errorf("TTL = %d, want the A TTL (no SOA)", got)
		}
	})
	t.Run("A fails", func(t *testing.T) {
		up := failAAAA(func(q *dns.Msg) (*dns.Msg, error) { return nil, errors.New("a down") })
		_, _, err := New(up, wkp).Resolve(context.Background(), query("v4.test", dns.TypeAAAA))
		if err == nil || err.Error() != "a down" {
			t.Errorf("err = %v, want the A error", err)
		}
	})
	t.Run("A has nothing to synthesize", func(t *testing.T) {
		up := failAAAA(func(q *dns.Msg) (*dns.Msg, error) { return nodata(q), nil })
		_, _, err := New(up, wkp).Resolve(context.Background(), query("v4.test", dns.TypeAAAA))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want the AAAA error", err)
		}
	})
	t.Run("caller gone", func(t *testing.T) {
		up := failAAAA(func(q *dns.Msg) (*dns.Msg, error) { return goodA(q), nil })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := New(up, wkp).Resolve(ctx, query("v4.test", dns.TypeAAAA)); err == nil {
			t.Error("want the error of a cancelled caller")
		}
		if up.count() != 1 {
			t.Errorf("%d queries, want only the AAAA one", up.count())
		}
	})
	t.Run("CD and DO", func(t *testing.T) {
		up := failAAAA(func(q *dns.Msg) (*dns.Msg, error) { return goodA(q), nil })
		q := withDNSSEC(query("v4.test", dns.TypeAAAA), true, true)
		if _, _, err := New(up, wkp).Resolve(context.Background(), q); err == nil || up.count() != 1 {
			t.Errorf("err=%v queries=%d, no synthesis under CD+DO", err, up.count())
		}
	})
}

func TestTruncatedAAAAReturnedAsIs(t *testing.T) {
	up := v4Zone(func(q *dns.Msg) *dns.Msg {
		r := reply(q, 0, nil)
		r.Truncated = true
		return r
	}, goodA)
	r, synth := resolve(t, wkp, up, query("v4.test", dns.TypeAAAA))
	if synth || !r.Truncated || len(r.Answer) != 0 || up.count() != 1 {
		t.Errorf("synth=%v tc=%v answer=%v queries=%d, want the truncated message untouched", synth, r.Truncated, r.Answer, up.count())
	}
}

func TestPTRCDAndDOForwarded(t *testing.T) {
	up := zone{}.up()
	name := ptrName(t, "64:ff9b::5db8:d822")
	q := withDNSSEC(query(name, dns.TypePTR), true, true)
	r, synth := resolve(t, wkp, up, q)
	if synth || up.count() != 1 || up.last().Question[0].Name != name {
		t.Errorf("queries=%d last=%v, want the ip6.arpa query forwarded as is", up.count(), up.last().Question)
	}
	if len(r.Answer) != 0 {
		t.Errorf("answer = %v, want no invented CNAME", r.Answer)
	}
	// DO alone still maps
	resolve(t, wkp, up, withDNSSEC(query(name, dns.TypePTR), true, false))
	if got := up.last().Question[0].Name; got != "34.216.184.93.in-addr.arpa." {
		t.Errorf("DO without CD: upstream question %s, want the mapped name", got)
	}
}

func TestDropExcludedClearsADAndAAAASignature(t *testing.T) {
	up := zone{"m.test./AAAA": func(q *dns.Msg) *dns.Msg {
		r := reply(q, 0, []dns.RR{
			aaaaRR("m.test", "::ffff:192.0.2.1", 60),
			aaaaRR("m.test", "2001:db8::5", 60),
			&dns.RRSIG{Hdr: hdr("m.test", dns.TypeRRSIG, 60), TypeCovered: dns.TypeAAAA, SignerName: "m.test."},
			&dns.RRSIG{Hdr: hdr("m.test", dns.TypeRRSIG, 60), TypeCovered: dns.TypeCNAME, SignerName: "m.test."},
		})
		r.AuthenticatedData = true
		return r
	}}.up()
	r, synth := resolve(t, nsp, up, query("m.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"2001:db8::5"})
	if synth || r.AuthenticatedData {
		t.Errorf("synth=%v ad=%v, want AD cleared", synth, r.AuthenticatedData)
	}
	sigs := answers(r, dns.TypeRRSIG)
	if len(sigs) != 1 || sigs[0].(*dns.RRSIG).TypeCovered != dns.TypeCNAME {
		t.Errorf("RRSIGs = %v, want only the one not covering AAAA", sigs)
	}
}

func TestUntouchedAnswerKeepsADAndSignature(t *testing.T) {
	up := zone{"d.test./AAAA": func(q *dns.Msg) *dns.Msg {
		r := reply(q, 0, []dns.RR{
			aaaaRR("d.test", "2001:db8::5", 60),
			&dns.RRSIG{Hdr: hdr("d.test", dns.TypeRRSIG, 60), TypeCovered: dns.TypeAAAA, SignerName: "d.test."},
		})
		r.AuthenticatedData = true
		return r
	}}.up()
	r, _ := resolve(t, nsp, up, query("d.test", dns.TypeAAAA))
	if !r.AuthenticatedData || len(answers(r, dns.TypeRRSIG)) != 1 {
		t.Errorf("ad=%v answer=%v, nothing was dropped", r.AuthenticatedData, r.Answer)
	}
}

func resolveIgnoring(t *testing.T, up *fakeUp, q *dns.Msg) (*dns.Msg, bool) {
	t.Helper()
	r, synth, err := NewIgnoringNative(up, wkp).Resolve(context.Background(), q)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return r, synth
}

func TestIgnoreNativeOffKeepsNativeAAAA(t *testing.T) {
	up := zone{
		"dual.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("dual.test", "2001:db8::1", 60)})
		},
		"dual.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("dual.test", "93.184.216.34", 120)})
		},
	}.up()
	r, synth := resolve(t, wkp, up, query("dual.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"2001:db8::1"})
	if synth || up.count() != 1 {
		t.Errorf("synth=%v queries=%d, want the native AAAA and no A query", synth, up.count())
	}
}

func TestIgnoreNativeDualStackSynthesizedOnly(t *testing.T) {
	up := zone{
		"dual.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("dual.test", "2001:db8::1", 60)})
		},
		"dual.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("dual.test", "93.184.216.34", 120)})
		},
	}.up()
	r, synth := resolveIgnoring(t, up, query("dual.test", dns.TypeAAAA))
	eq(t, aaaaStrings(r), []string{"64:ff9b::5db8:d822"})
	if !synth || r.AuthenticatedData {
		t.Errorf("synth=%v ad=%v", synth, r.AuthenticatedData)
	}
}

func TestIgnoreNativeAAAAOnlyIsNODATA(t *testing.T) {
	up := zone{
		"v6.test./AAAA": func(q *dns.Msg) *dns.Msg {
			r := reply(q, 0, []dns.RR{aaaaRR("v6.test", "2001:db8::9", 60)})
			r.AuthenticatedData = true
			return r
		},
		"v6.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{cnameRR("v6.test", "host.v6.test", 60)}, soaRR("v6.test", 30))
		},
	}.up()
	r, synth := resolveIgnoring(t, up, query("v6.test", dns.TypeAAAA))
	if synth || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || r.AuthenticatedData {
		t.Fatalf("synth=%v rcode=%d ad=%v answer=%v", synth, r.Rcode, r.AuthenticatedData, r.Answer)
	}
	if r.Question[0].Qtype != dns.TypeAAAA || r.Question[0].Name != "v6.test." {
		t.Errorf("question = %v", r.Question)
	}
	if len(r.Ns) != 1 || len(r.Extra) != 0 {
		t.Fatalf("ns=%v extra=%v, want only the A SOA", r.Ns, r.Extra)
	}
	soa, ok := r.Ns[0].(*dns.SOA)
	if !ok || soa.Hdr.Name != "v6.test." || soa.Hdr.Ttl != 30 {
		t.Errorf("authority = %v, want the A SOA", r.Ns[0])
	}
}

func TestIgnoreNativeV4OnlyMatchesOff(t *testing.T) {
	mk := func() *fakeUp {
		return zone{
			"v4.test./AAAA": func(q *dns.Msg) *dns.Msg { return nodata(q) },
			"v4.test./A": func(q *dns.Msg) *dns.Msg {
				return reply(q, 0, []dns.RR{aRR("v4.test", "93.184.216.34", 120)})
			},
		}.up()
	}
	q := query("v4.test", dns.TypeAAAA)
	off, sOff := resolve(t, wkp, mk(), q)
	on, sOn := resolveIgnoring(t, mk(), q)
	if sOff != sOn || !sOn {
		t.Fatalf("synth off=%v on=%v", sOff, sOn)
	}
	eq(t, aaaaStrings(off), []string{"64:ff9b::5db8:d822"})
	eq(t, aaaaStrings(on), aaaaStrings(off))
	if off.Rcode != on.Rcode || answers(off, dns.TypeAAAA)[0].Header().Ttl != answers(on, dns.TypeAAAA)[0].Header().Ttl {
		t.Errorf("off rcode=%d ttl=%d, on rcode=%d ttl=%d", off.Rcode, answers(off, dns.TypeAAAA)[0].Header().Ttl, on.Rcode, answers(on, dns.TypeAAAA)[0].Header().Ttl)
	}
}

func TestIgnoreNativeKeepsCNAMEWhenSynthesized(t *testing.T) {
	up := zone{
		"www.v4.test./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("www.v4.test", "2001:db8::1", 60)})
		},
		"www.v4.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{cnameRR("www.v4.test", "host.v4.test", 300), aRR("host.v4.test", "93.184.216.34", 300)})
		},
	}.up()
	r, synth := resolveIgnoring(t, up, query("www.v4.test", dns.TypeAAAA))
	if !synth || len(r.Answer) != 2 {
		t.Fatalf("synth=%v answer=%v", synth, r.Answer)
	}
	if c, ok := r.Answer[0].(*dns.CNAME); !ok || c.Target != "host.v4.test." {
		t.Errorf("answer[0] = %v, want the CNAME", r.Answer[0])
	}
	eq(t, aaaaStrings(r), []string{"64:ff9b::5db8:d822"})
}

func TestIgnoreNativeDNSSECNoSynthesis(t *testing.T) {
	up := zone{
		"dual.test./AAAA": func(q *dns.Msg) *dns.Msg {
			r := reply(q, 0, []dns.RR{aaaaRR("dual.test", "2001:db8::1", 60)})
			r.Truncated = true
			r.AuthenticatedData = true
			return r
		},
		"dual.test./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("dual.test", "93.184.216.34", 60)})
		},
	}.up()
	q := withDNSSEC(query("dual.test", dns.TypeAAAA), true, true)
	r, synth := resolveIgnoring(t, up, q)
	eq(t, aaaaStrings(r), []string{"2001:db8::1"})
	if synth || !r.Truncated || !r.AuthenticatedData || up.count() != 1 {
		t.Errorf("synth=%v tc=%v ad=%v queries=%d, want the upstream AAAA unchanged", synth, r.Truncated, r.AuthenticatedData, up.count())
	}
}
