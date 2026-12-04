package dns64

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/hosts"
)

// no_a hides A and the address hints on HTTPS and SVCB. These cells are the four
// address shapes, each with ignore_native on and off. AAAA stays on the path it
// had without no_a. HTTPS and SVCB keep alpn and lose both hints.
func TestNoACells(t *testing.T) {
	const name = "listed.example"
	const native = "2001:db8::1"
	const synth = "64:ff9b::5db8:d822"
	cells := []struct {
		label      string
		a, aaaa    bool
		want       []string
		wantIgnore []string
	}{
		{"a-only", true, false, []string{synth}, []string{synth}},
		{"a-and-aaaa", true, true, []string{native}, []string{synth}},
		{"aaaa-only", false, true, []string{native}, nil},
		{"neither", false, false, nil, nil},
	}
	for _, cell := range cells {
		for _, ign := range []bool{false, true} {
			want := cell.want
			if ign {
				want = cell.wantIgnore
			}
			t.Run(cell.label+"/ignore_native="+boolWord(ign), func(t *testing.T) {
				up := noAUpstream(cell.a, cell.aaaa)
				r := NewWithRules(up, wkp, ign, []Rule{{
					Domains: []string{name + "."}, Prefix: wkp, NoA: true,
				}})
				resp, syn := resolveWith(t, r, name, dns.TypeA)
				if syn || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
					t.Errorf("A: synth=%v rcode=%d answer=%v", syn, resp.Rcode, resp.Answer)
				}
				soa, ok := authoritySOA(resp)
				if !ok || soa.Hdr.Ttl != 300 {
					t.Errorf("A authority %v, want one SOA of TTL 300", resp.Ns)
				}
				for _, qt := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
					resp, syn = resolveWith(t, r, name, qt)
					if syn || resp.Rcode != dns.RcodeSuccess {
						t.Fatalf("qtype %d: synth=%v rcode=%d", qt, syn, resp.Rcode)
					}
					assertStripped(t, resp)
				}
				resp, syn = resolveWith(t, r, name, dns.TypeAAAA)
				eq(t, aaaaStrings(resp), want)
				if syn != (len(want) == 1 && want[0] == synth) {
					t.Errorf("AAAA synth=%v answers=%v", syn, aaaaStrings(resp))
				}
			})
		}
	}
}

// TestNoAPassthrough is the byte-for-byte check: no_a false returns the upstream message itself.
func TestNoAPassthrough(t *testing.T) {
	for _, ign := range []bool{false, true} {
		var last *dns.Msg
		up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
			last = noAReply(q, true, true)
			return last, nil
		}}
		r := NewWithRules(up, wkp, ign, []Rule{{
			Domains: []string{"listed.example."}, Prefix: wkp, NoA: false,
		}})
		for _, qt := range []uint16{dns.TypeA, dns.TypeHTTPS, dns.TypeSVCB} {
			resp, _ := resolveWith(t, r, "listed.example", qt)
			if resp != last {
				t.Errorf("ignore_native=%v qtype %d: rewritten, want the upstream message", ign, qt)
			}
		}
	}
}

// Alias mode and a service record with no address hint are the upstream message.
func TestNoAAliasAndPlainUntouched(t *testing.T) {
	for _, alias := range []bool{false, true} {
		var last *dns.Msg
		up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
			rr := hintRR(q.Question[0].Name, q.Question[0].Qtype, 120)
			if !alias {
				body := svcbBody(rr)
				body.Value = []dns.SVCBKeyValue{
					&dns.SVCBAlpn{Alpn: []string{"h3"}},
					&dns.SVCBPort{Port: 443},
				}
			} else {
				svcbBody(rr).Priority = 0
			}
			last = reply(q, dns.RcodeSuccess, []dns.RR{rr}, noASOA(300, 100))
			return last, nil
		}}
		r := NewWithRules(up, wkp, false, []Rule{{
			Domains: []string{"listed.example."}, Prefix: wkp, NoA: true,
		}})
		for _, qt := range []uint16{dns.TypeHTTPS, dns.TypeSVCB} {
			resp, _ := resolveWith(t, r, "listed.example", qt)
			if resp != last {
				t.Fatalf("alias=%v qtype %d: rewritten", alias, qt)
			}
		}
	}
}

// An RR that does not parse as HTTPS stays in the answer.
func TestNoABadRRUntouched(t *testing.T) {
	var last *dns.Msg
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		last = reply(q, dns.RcodeSuccess, []dns.RR{
			&dns.RFC3597{Hdr: hdr(q.Question[0].Name, q.Question[0].Qtype, 120), Rdata: "c0000201"},
		})
		return last, nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{"listed.example."}, Prefix: wkp, NoA: true,
	}})
	resp, _ := resolveWith(t, r, "listed.example", dns.TypeHTTPS)
	if resp != last {
		t.Fatal("unparsed HTTPS was rewritten")
	}
}

// A stripped RR that does not pack is left as it arrived, hint included.
func TestNoAPackFailureLeavesRR(t *testing.T) {
	var last *dns.Msg
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		last = reply(q, dns.RcodeSuccess, []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
			Hdr:      hdr(q.Question[0].Name, dns.TypeHTTPS, 120),
			Priority: 1,
			Target:   ".",
			Value: []dns.SVCBKeyValue{
				&dns.SVCBAlpn{Alpn: []string{""}},
				&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("93.184.216.34").To4()}},
			},
		}}})
		return last, nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{"listed.example."}, Prefix: wkp, NoA: true,
	}})
	resp, _ := resolveWith(t, r, "listed.example", dns.TypeHTTPS)
	if resp != last {
		t.Fatal("unpackable HTTPS was replaced")
	}
	v, ok := viewSvc(resp.Answer[0])
	if !ok || v.v4 == 0 {
		t.Fatalf("hint dropped on pack failure: %+v", resp.Answer[0])
	}
}

// A listed name's other qtypes, and a name next to it, stay the upstream message.
// A child of the listed name loses address hints.
func TestNoANeighborUntouched(t *testing.T) {
	var last *dns.Msg
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		last = noAReply(q, true, true)
		return last, nil
	}}
	r := NewWithRules(up, wkp, true, []Rule{{
		Domains: []string{"listed.example."}, Prefix: wkp, NoA: true,
	}})
	resp, _ := resolveWith(t, r, "other.example", dns.TypeA)
	if resp != last || len(answers(resp, dns.TypeA)) != 1 {
		t.Fatalf("neighbor A = %v", resp.Answer)
	}
	resp, _ = resolveWith(t, r, "listed.example", dns.TypeTXT)
	if resp != last {
		t.Fatal("TXT on a no_a name was rewritten")
	}
	resp, syn := resolveWith(t, r, "a.listed.example", dns.TypeHTTPS)
	if syn {
		t.Fatal("child HTTPS synthesized")
	}
	assertStripped(t, resp)
}

// A list entry added after the resolver exists suppresses A on the next query
// and strips hints on SVCB. A name that is not in the list is untouched.
func TestNoARuntimeList(t *testing.T) {
	var last *dns.Msg
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		last = noAReply(q, true, false)
		return last, nil
	}}
	lists := NewLists([]string{"noa-list"})
	r := NewWithLists(up, wkp, false, []Rule{{
		Lists: []string{"noa-list"}, Prefix: wkp, NoA: true,
	}}, lists)
	resp, _ := resolveWith(t, r, "later.example", dns.TypeA)
	if resp != last || len(answers(resp, dns.TypeA)) != 1 {
		t.Fatalf("before load A = %v", resp.Answer)
	}
	loadAt(t, lists, "noa-list", "later.example\n")
	resp, _ = resolveWith(t, r, "later.example", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("after load A = rcode %d answer %v", resp.Rcode, resp.Answer)
	}
	if _, ok := authoritySOA(resp); !ok {
		t.Fatal("after load: no SOA")
	}
	resp, _ = resolveWith(t, r, "a.later.example", dns.TypeSVCB)
	assertStripped(t, resp)
	resp, _ = resolveWith(t, r, "other.example", dns.TypeHTTPS)
	if resp != last || len(resp.Answer) == 0 {
		t.Fatalf("unlisted name = %v", resp.Answer)
	}
}

// The rule cap applies to the SOA the client is sent, the same as any other answer.
func TestNoAMaxTTLCapsSOA(t *testing.T) {
	r := NewWithRules(noAUpstream(true, false), wkp, false, []Rule{{
		Domains: []string{"listed.example."}, Prefix: wkp, NoA: true, MaxTTL: 30,
	}})
	resp, _ := resolveWith(t, r, "listed.example", dns.TypeA)
	soa, ok := authoritySOA(resp)
	if !ok || soa.Hdr.Ttl != 30 || soa.Minttl != 30 || len(resp.Answer) != 0 {
		t.Fatalf("SOA ttl/min = %v answer=%v, want 30/30 and no answer", resp.Ns, resp.Answer)
	}
}

// max_ttl caps the stripped HTTPS the same way it caps a passthrough answer.
func TestNoAMaxTTLCapsStrippedHTTPS(t *testing.T) {
	r := NewWithRules(noAUpstream(true, false), wkp, false, []Rule{{
		Domains: []string{"listed.example."}, Prefix: wkp, NoA: true, MaxTTL: 30,
	}})
	resp, _ := resolveWith(t, r, "listed.example", dns.TypeHTTPS)
	assertStripped(t, resp)
	https := answers(resp, dns.TypeHTTPS)
	if len(https) != 1 || https[0].Header().Ttl != 30 {
		t.Fatalf("HTTPS ttl = %v, want 30", resp.Answer)
	}
	soa, ok := authoritySOA(resp)
	if !ok || soa.Hdr.Ttl != 30 || soa.Minttl != 30 {
		t.Fatalf("SOA = %v, want ttl/min 30", resp.Ns)
	}
}

// A positive upstream answer with no authority SOA stays a NODATA with no SOA.
func TestNoAUpstreamWithoutSOA(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		return reply(q, dns.RcodeSuccess, []dns.RR{aRR(q.Question[0].Name, "93.184.216.34", 120)}), nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{"listed.example."}, Prefix: wkp, NoA: true,
	}})
	resp, _ := resolveWith(t, r, "listed.example", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 || len(resp.Ns) != 0 {
		t.Fatalf("rcode=%d answer=%v ns=%v", resp.Rcode, resp.Answer, resp.Ns)
	}
}

// A listed qname's CNAME chain does not deliver the real A. The A query is NODATA,
// with no CNAME. The HTTPS query keeps the CNAME and the service params, drops the
// A record and the address hints.
func TestNoAListedCNAMEDoesNotLeakA(t *testing.T) {
	const qname = "listed.example"
	const target = "real.example"
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		switch q.Question[0].Qtype {
		case dns.TypeA:
			return reply(q, dns.RcodeSuccess, []dns.RR{
				cnameRR(qname, target, 60),
				aRR(target, "93.184.216.34", 120),
			}, noASOA(300, 100)), nil
		case dns.TypeHTTPS:
			return reply(q, dns.RcodeSuccess, []dns.RR{
				cnameRR(qname, target, 60),
				aRR(target, "93.184.216.34", 120),
				hintRR(target, dns.TypeHTTPS, 120),
			}, noASOA(300, 100)), nil
		default:
			return reply(q, dns.RcodeSuccess, nil), nil
		}
	}}
	r := NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{qname + "."}, Prefix: wkp, NoA: true,
	}})
	resp, syn := resolveWith(t, r, qname, dns.TypeA)
	if syn || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("A answer = %v, want NODATA with no CNAME", resp.Answer)
	}
	resp, syn = resolveWith(t, r, qname, dns.TypeHTTPS)
	if syn || len(answers(resp, dns.TypeCNAME)) != 1 || len(answers(resp, dns.TypeA)) != 0 {
		t.Fatalf("HTTPS answer = %v", resp.Answer)
	}
	assertStripped(t, resp)
}

// An unlisted qname whose CNAME target is listed is not a no_a match. The A passes.
func TestNoAUnlistedCNAMETargetPasses(t *testing.T) {
	const qname = "other.example"
	const target = "listed.example"
	var last *dns.Msg
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		last = reply(q, dns.RcodeSuccess, []dns.RR{
			cnameRR(qname, target, 60),
			aRR(target, "93.184.216.34", 120),
		})
		return last, nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{target + "."}, Prefix: wkp, NoA: true,
	}})
	resp, _ := resolveWith(t, r, qname, dns.TypeA)
	if resp != last || len(answers(resp, dns.TypeA)) != 1 {
		t.Fatalf("unlisted qname A = %v", resp.Answer)
	}
}

// ipv4only.arpa is answered before rules, so no_a does not hide its A.
func TestNoAIPv4OnlyStaysLocal(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		t.Errorf("ipv4only.arpa reached upstream: %s", q.Question[0].Name)
		return reply(q, dns.RcodeSuccess, nil), nil
	}}
	r := NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{"ipv4only.arpa."}, Prefix: wkp, NoA: true,
	}})
	resp, _ := resolveWith(t, r, "ipv4only.arpa", dns.TypeA)
	if got := answers(resp, dns.TypeA); len(got) != 2 {
		t.Fatalf("A = %v, want the two well-known addresses", resp.Answer)
	}
}

// A hosts entry is answered by the wrapper, before the resolver sees the question.
func TestNoAHostsAnswerBeforeRules(t *testing.T) {
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		t.Errorf("hosts name reached upstream: %s", q.Question[0].Name)
		return reply(q, dns.RcodeSuccess, nil), nil
	}}
	inner := NewWithRules(up, wkp, false, []Rule{{
		Domains: []string{"lan.example."}, Prefix: wkp, NoA: true,
	}})
	h := hosts.New(map[string][]netip.Addr{
		"lan.example.": {netip.MustParseAddr("192.0.2.55"), netip.MustParseAddr("2001:db8::55")},
	})
	resp, _, err := h.Wrap(inner).Resolve(context.Background(), query("lan.example", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	got := answers(resp, dns.TypeA)
	if len(got) != 1 || got[0].(*dns.A).A.String() != "192.0.2.55" {
		t.Fatalf("A = %v", resp.Answer)
	}
}

func noAUpstream(hasA, hasAAAA bool) *fakeUp {
	return &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		return noAReply(q, hasA, hasAAAA), nil
	}}
}

func noAReply(q *dns.Msg, hasA, hasAAAA bool) *dns.Msg {
	name := q.Question[0].Name
	var ans []dns.RR
	switch q.Question[0].Qtype {
	case dns.TypeA:
		if hasA {
			ans = []dns.RR{aRR(name, "93.184.216.34", 120)}
		}
	case dns.TypeAAAA:
		if hasAAAA {
			ans = []dns.RR{aaaaRR(name, "2001:db8::1", 60)}
		}
	case dns.TypeHTTPS, dns.TypeSVCB:
		// An ipv4hint is present even when the name has no A, so the aaaa-only
		// and neither cells still fail when no_a does not strip it.
		ans = []dns.RR{hintRR(name, q.Question[0].Qtype, 120)}
	default:
		ans = []dns.RR{&dns.TXT{Hdr: hdr(name, q.Question[0].Qtype, 120), Txt: []string{"pass"}}}
	}
	return reply(q, dns.RcodeSuccess, ans, noASOA(300, 100))
}

func hintRR(name string, qtype uint16, ttl uint32) dns.RR {
	body := dns.SVCB{
		Hdr:      hdr(name, qtype, ttl),
		Priority: 1,
		Target:   ".",
		Value: []dns.SVCBKeyValue{
			&dns.SVCBAlpn{Alpn: []string{"h3"}},
			&dns.SVCBPort{Port: 443},
			&dns.SVCBECHConfig{ECH: []byte{0xfe, 0x0d}},
			&dns.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("93.184.216.34").To4()}},
			&dns.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::1")}},
		},
	}
	if qtype == dns.TypeHTTPS {
		return &dns.HTTPS{SVCB: body}
	}
	return &body
}

func noASOA(ttl, minttl uint32) dns.RR {
	return &dns.SOA{Hdr: hdr("example.", dns.TypeSOA, ttl), Ns: "ns.example.", Mbox: "h.example.", Minttl: minttl}
}

func boolWord(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func authoritySOA(resp *dns.Msg) (*dns.SOA, bool) {
	if len(resp.Ns) != 1 {
		return nil, false
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	return soa, ok
}

type svcView struct {
	alpn   []string
	port   uint16
	ech    []byte
	v4, v6 int
	alias  bool
}

func viewSvc(rr dns.RR) (svcView, bool) {
	body := svcbBody(rr)
	if body == nil {
		return svcView{}, false
	}
	v := svcView{alias: body.Priority == 0}
	for _, p := range body.Value {
		switch p := p.(type) {
		case *dns.SVCBAlpn:
			v.alpn = append(v.alpn, p.Alpn...)
		case *dns.SVCBPort:
			v.port = p.Port
		case *dns.SVCBECHConfig:
			v.ech = append([]byte(nil), p.ECH...)
		case *dns.SVCBIPv4Hint:
			v.v4 += len(p.Hint)
		case *dns.SVCBIPv6Hint:
			v.v6 += len(p.Hint)
		}
	}
	return v, true
}

func assertStripped(t *testing.T, resp *dns.Msg) {
	t.Helper()
	saw := false
	for _, rr := range resp.Answer {
		if rr != nil && rr.Header().Rrtype == dns.TypeA {
			t.Fatalf("A leaked: %v", resp.Answer)
		}
		v, ok := viewSvc(rr)
		if !ok || v.alias {
			continue
		}
		saw = true
		if v.v4 != 0 || v.v6 != 0 || len(v.alpn) != 1 || v.alpn[0] != "h3" || v.port != 443 || len(v.ech) != 2 {
			t.Fatalf("svc = %+v, want alpn h3, port 443, ech kept, no hints", v)
		}
	}
	if !saw {
		t.Fatalf("no service record in %v", resp.Answer)
	}
}
