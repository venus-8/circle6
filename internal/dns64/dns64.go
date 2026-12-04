// Package dns64 implements DNS64 (RFC 6147) with RFC 6052 address embedding and the RFC 8880
// ipv4only.arpa rules. IN-class AAAA and PTR queries are altered. For a name matched by a
// rule with no_a, A is NODATA and HTTPS and SVCB lose ipv4hint and ipv6hint (#295).
// A rule dual_stack, when set, replaces the process fakeip flag for that name (#302).
// Every other query passes through.
package dns64

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/dns64/route"
	"github.com/venus-8/circle6/internal/rfc6052"
	"github.com/venus-8/circle6/internal/upstream"
)

// WellKnownPrefix is 64:ff9b::/96 (RFC 6052 section 2.1).
var WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

const (
	ipv4onlyName = "ipv4only.arpa."
	// ipv4onlyTTL: RFC 8880 section 7 sets no TTL; its example zone uses a day, one hour keeps a
	// prefix change visible sooner.
	ipv4onlyTTL = 3600
	// noSOATTLCap is RFC 6147 section 5.1.7: with no SOA in the negative answer the synthesized
	// TTL is the A TTL or 600 seconds, whichever is shorter.
	noSOATTLCap = 600
	// ptrCNAMETTL is used when the in-addr.arpa answer carries no TTL to copy.
	ptrCNAMETTL = 60
)

var (
	mappedV4      = netip.MustParsePrefix("::ffff:0:0/96") // RFC 6147 section 5.1.4 default exclusion
	ipv4onlyAddrs = []netip.Addr{netip.MustParseAddr("192.0.0.170"), netip.MustParseAddr("192.0.0.171")}
)

func bytePos(bits, i int) int {
	if bits == 96 {
		return 12 + i
	}
	n := bits/8 + i
	if n >= 8 { // bits 64..71 are the reserved "u" octet (RFC 6052 section 2.2)
		n++
	}
	return n
}

func checkPrefix(p netip.Prefix) error {
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return fmt.Errorf("prefix %s is not an IPv6 prefix", p)
	}
	switch p.Bits() {
	case 32, 40, 48, 56, 64, 96:
		return nil
	}
	return fmt.Errorf("prefix %s: length must be 32, 40, 48, 56, 64 or 96", p)
}

// Embed builds the IPv4-embedded IPv6 address of RFC 6052 section 2.2 and 2.3.
func Embed(prefix netip.Prefix, v4 netip.Addr) (netip.Addr, error) {
	if err := checkPrefix(prefix); err != nil {
		return netip.Addr{}, err
	}
	if !v4.Is4() {
		return netip.Addr{}, fmt.Errorf("%s is not an IPv4 address", v4)
	}
	out := prefix.Masked().Addr().As16()
	a := v4.As4()
	for i := range a {
		out[bytePos(prefix.Bits(), i)] = a[i]
	}
	return netip.AddrFrom16(out), nil
}

// Extract is the reverse of Embed.
func Extract(prefix netip.Prefix, addr netip.Addr) (netip.Addr, error) {
	if err := checkPrefix(prefix); err != nil {
		return netip.Addr{}, err
	}
	if !prefix.Contains(addr) {
		return netip.Addr{}, fmt.Errorf("%s is outside %s", addr, prefix)
	}
	in := addr.As16()
	var a [4]byte
	for i := range a {
		a[i] = in[bytePos(prefix.Bits(), i)]
	}
	return netip.AddrFrom4(a), nil
}

// Resolver answers queries through up, applying DNS64 when its prefix is valid.
type Resolver struct {
	up           upstream.Exchanger
	prefix       netip.Prefix
	ignoreNative bool
	rules        map[string]*Rule // lower-case FQDN suffix -> rule; nil when none
	listRefs     []listRef        // lists of the rules, in rule order, one entry per list; nil when none
	ptrPrefixes  []netip.Prefix   // prefix, then each rule prefix: the ones a PTR name is reversed under
	fake         *FakeTable       // nil: ignore_native IPv6-only names stay NODATA (#233)
}

// Rule gives the domains and their subdomains their own synthesis prefix. Domains are lower-case
// FQDNs. Lists name runtime lists (Lists) whose entries count as Domains. A nil IgnoreNative keeps the
// resolver's value for the matched names. A non-nil Route makes the rule install a /128 route for every
// native AAAA it answers (#272). MaxTTL 0 means no cap; a positive value is the per-rule ceiling, in
// seconds, applied to the answer sent to the client (#281). NoA answers A for a matched name
// with NODATA and strips ipv4hint and ipv6hint from HTTPS and SVCB; false leaves those types
// unchanged (#295).
type Rule struct {
	Domains      []string
	Lists        []string
	Prefix       netip.Prefix
	IgnoreNative *bool
	Route        *route.Rule
	MaxTTL       uint32
	NoA          bool
	DualStack    *bool // nil inherits FakeTable.dualStack; set, it is the decision for a match (#302)
}

// New returns a Resolver; a zero prefix turns DNS64 off (ipv4only.arpa is still answered locally).
// ignore_native is off: a real AAAA passes through.
func New(up upstream.Exchanger, prefix netip.Prefix) *Resolver {
	return newResolver(up, prefix, false)
}

// NewIgnoringNative is New with ignore_native on: an AAAA answer is only addresses synthesized from A.
// A zero prefix still turns DNS64 off; the flag does not turn it on.
func NewIgnoringNative(up upstream.Exchanger, prefix netip.Prefix) *Resolver {
	return newResolver(up, prefix, true)
}

// NewWithRules is New or NewIgnoringNative (ignoreNative) plus per-domain rules. A query name that
// equals a rule domain or sits under it (on a label boundary) is synthesized with that rule's prefix;
// of several matching domains the longest wins, and the first rule listed wins a repeated domain.
// A rule does not turn DNS64 on: with a zero prefix the resolver stays off.
func NewWithRules(up upstream.Exchanger, prefix netip.Prefix, ignoreNative bool, rules []Rule) *Resolver {
	return NewWithLists(up, prefix, ignoreNative, rules, nil)
}

// NewWithLists is NewWithRules where a rule's Lists also fill its domain set, read from lists at every
// query (a nil registry, or a name it lacks, matches nothing). Longest match wins as above; at equal
// length an exact (full:) list entry beats a suffix entry, a rule's static Domains beat lists, then
// the rule listed first wins.
func NewWithLists(up upstream.Exchanger, prefix netip.Prefix, ignoreNative bool, rules []Rule, lists *Lists) *Resolver {
	r := newResolver(up, prefix, ignoreNative)
	seenList := map[string]bool{}
	for i := range rules {
		for _, d := range rules[i].Domains {
			d = strings.ToLower(dns.Fqdn(d))
			if _, dup := r.rules[d]; dup {
				continue
			}
			if r.rules == nil {
				r.rules = map[string]*Rule{}
			}
			r.rules[d] = &rules[i]
		}
		for _, n := range rules[i].Lists {
			if l := lists.get(n); l != nil && !seenList[n] {
				seenList[n] = true
				r.listRefs = append(r.listRefs, listRef{list: l, rule: &rules[i]})
			}
		}
		r.ptrPrefixes = append(r.ptrPrefixes, rules[i].Prefix)
		if rr := &rules[i]; rr.Route != nil {
			rr.Route.SetMatch(func(name string) bool { return r.ruleFor(name) == rr })
		}
	}
	return r
}

func newResolver(up upstream.Exchanger, prefix netip.Prefix, ignoreNative bool) *Resolver {
	return &Resolver{up: up, prefix: prefix, ignoreNative: ignoreNative, ptrPrefixes: []netip.Prefix{prefix}}
}

// SetFakeIP attaches the process-wide fake-address table (#233). Nil leaves ignore_native NODATA
// as it is. Call it before the first query. One table is shared by every resolver of the process.
func (r *Resolver) SetFakeIP(f *FakeTable) { r.fake = f }

// modeFor returns the synthesis prefix and ignore_native for name: the longest matching rule's
// values, the resolver's own otherwise. Per label it costs one map lookup for the static domains and
// one per list the resolver's rules name.
func (r *Resolver) modeFor(name string) (netip.Prefix, bool) {
	prefix, ignoreNative, _ := r.modeRule(name)
	return prefix, ignoreNative
}

// ruleFor is the rule that matches name, nil when none does.
func (r *Resolver) ruleFor(name string) *Rule {
	_, _, ru := r.modeRule(name)
	return ru
}

// modeRule is modeFor plus the matched rule (nil: the resolver's own values apply).
func (r *Resolver) modeRule(name string) (netip.Prefix, bool, *Rule) {
	for n := name; (len(r.rules) > 0 || len(r.listRefs) > 0) && n != ""; {
		if ru := r.ruleAt(n, n == name); ru != nil {
			if ru.IgnoreNative != nil {
				return ru.Prefix, *ru.IgnoreNative, ru
			}
			return ru.Prefix, r.ignoreNative, ru
		}
		_, rest, found := strings.Cut(n, ".")
		if !found {
			break
		}
		n = rest
	}
	return r.prefix, r.ignoreNative, nil
}

// ruleAt is the rule that matches the label suffix n: an exact list entry (only when n is the whole
// query name), then a static domain, then a list suffix entry, lists in rule order.
func (r *Resolver) ruleAt(n string, whole bool) *Rule {
	if whole {
		for _, lr := range r.listRefs {
			if s := lr.list.cur.Load(); s != nil {
				if _, ok := s.exact[n]; ok {
					return lr.rule
				}
			}
		}
	}
	if ru, ok := r.rules[n]; ok {
		return ru
	}
	for _, lr := range r.listRefs {
		if s := lr.list.cur.Load(); s != nil {
			if _, ok := s.suffix[n]; ok {
				return lr.rule
			}
		}
	}
	return nil
}

func (r *Resolver) enabled() bool { return r.prefix.IsValid() }

// Resolve answers q. synthesized is true when the answer holds addresses built here. An error means
// no usable upstream answer (the caller replies SERVFAIL).
func (r *Resolver) Resolve(ctx context.Context, q *dns.Msg) (resp *dns.Msg, synthesized bool, err error) {
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery || q.Question[0].Qclass != dns.ClassINET {
		return r.pass(ctx, q)
	}
	qs := q.Question[0]
	name := strings.ToLower(dns.Fqdn(qs.Name))
	// The cache packs the upstream TTL before Exchange returns. Cap the copy the client is sent,
	// including a hit. aaaa caps before it reads TTLs for a route, so this runs twice there; min does
	// not raise a TTL.
	defer func() {
		if err == nil {
			r.capRule(resp, name)
		}
	}()
	if name == ipv4onlyName && qs.Qtype != dns.TypeDS {
		resp, synthesized = r.ipv4only(q, qs.Qtype)
		return resp, synthesized, nil
	}
	if strings.HasSuffix(name, "."+ipv4onlyName) {
		return rcodeMsg(q, dns.RcodeNameError), false, nil
	}
	if !r.enabled() {
		return r.pass(ctx, q)
	}
	switch qs.Qtype {
	case dns.TypeAAAA:
		return r.aaaa(ctx, q, name)
	case dns.TypePTR:
		return r.ptr(ctx, q, name)
	case dns.TypeA, dns.TypeHTTPS, dns.TypeSVCB:
		// no_a hides the real A and strips address hints from HTTPS and SVCB. The match is
		// modeRule, so a list loaded after start applies on the next query. Synthesis asks the
		// upstream for A on its own and does not come through here.
		if _, _, ru := r.modeRule(name); ru != nil && ru.NoA {
			return r.noA(ctx, q)
		}
	}
	return r.pass(ctx, q)
}

func (r *Resolver) pass(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	resp, err := r.up.Exchange(ctx, q)
	return resp, false, err
}

func rcodeMsg(q *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Rcode = rcode
	return m
}

func rrHdr(name string, qtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: qtype, Class: dns.ClassINET, Ttl: ttl}
}

func dnssecOK(q *dns.Msg) bool {
	opt := q.IsEdns0()
	return opt != nil && opt.Do()
}

// ipv4only answers ipv4only.arpa locally (RFC 8880 section 7).
func (r *Resolver) ipv4only(q *dns.Msg, qtype uint16) (*dns.Msg, bool) {
	m := rcodeMsg(q, dns.RcodeSuccess)
	name := q.Question[0].Name
	switch qtype {
	case dns.TypeA:
		for _, a := range ipv4onlyAddrs {
			m.Answer = append(m.Answer, &dns.A{Hdr: rrHdr(name, dns.TypeA, ipv4onlyTTL), A: a.AsSlice()})
		}
	case dns.TypeAAAA:
		if !r.enabled() {
			break
		}
		for _, a := range ipv4onlyAddrs {
			v6, err := Embed(r.prefix, a) // the non-global rule does not apply here
			if err != nil {
				continue
			}
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: rrHdr(name, dns.TypeAAAA, ipv4onlyTTL), AAAA: v6.AsSlice()})
		}
	}
	return m, len(m.Answer) > 0 && qtype == dns.TypeAAAA
}

// aaaa implements RFC 6147 section 5.1. name is the lower-case FQDN of the question; a matching rule
// replaces the prefix and, when it sets it, ignore_native for this query only.
//
// A rule with a Route installs a /128 route for every native AAAA of the answer before returning it
// (#272); with ignore_native and no A to synthesize from, the native AAAA answer is returned for that
// rule instead of an empty one. Synthesized addresses are never routed. The route lifetime uses the
// TTL after the rule's max_ttl cap (#281).
//
// With a FakeTable, that empty ignore_native answer (no route) is fake addresses instead (#233).
// dual_stack also fakes a name that has an A, before synthesis; a failed push keeps that synthesis (#300).
// A matched rule's dual_stack, when set, replaces the table flag for that name (#302).
func (r *Resolver) aaaa(ctx context.Context, q *dns.Msg, name string) (*dns.Msg, bool, error) {
	prefix, ignoreNative, ru := r.modeRule(name)
	var rt *route.Rule
	if ru != nil {
		rt = ru.Route
	}
	resp, synthesized, err := r.aaaaMode(ctx, q, prefix, ignoreNative, rt != nil, r.effectiveDualStack(ru))
	if err == nil {
		r.capRule(resp, name) // before Ensure reads the AAAA TTL (#281)
	}
	if rt != nil && err == nil && !synthesized && resp != nil {
		var found []route.Answer
		for _, rr := range resp.Answer {
			if aaaa, ok := rr.(*dns.AAAA); ok {
				// An address inside the rule's prefix or the DNS64 prefix is a NAT64 destination, never a native one.
				if a, ok := netip.AddrFromSlice(aaaa.AAAA); ok && a.IsGlobalUnicast() && !a.Is4In6() && !ru.Prefix.Contains(a) && !r.prefix.Contains(a) {
					found = append(found, route.Answer{Addr: a, TTL: aaaa.Hdr.Ttl})
				}
			}
		}
		if len(found) > 0 {
			rt.Ensure(name, found)
		}
	}
	return resp, synthesized, err
}

// effectiveDualStack is the rule's dual_stack when that rule sets it, otherwise the
// process FakeTable flag. No table is false. The table flag stays the default (#302).
func (r *Resolver) effectiveDualStack(ru *Rule) bool {
	if ru != nil && ru.DualStack != nil {
		return *ru.DualStack
	}
	return r.fake != nil && r.fake.dualStack
}

// aaaaMode is aaaa with the mode already decided. nativeFallback is true for a rule
// with a Route. dualStack is the effective fakeip decision for this name (#300, #302).
func (r *Resolver) aaaaMode(ctx context.Context, q *dns.Msg, prefix netip.Prefix, ignoreNative, nativeFallback, dualStack bool) (*dns.Msg, bool, error) {
	noSynth := q.CheckingDisabled && dnssecOK(q) // section 5.5: DO and CD set, no synthesis
	resp, aaaaErr := r.up.Exchange(ctx, q)
	if aaaaErr != nil {
		// A transport failure of the AAAA leg is an empty answer (section 5.1.2) while the caller is
		// alive: the A leg still decides. A cancelled caller or a no-synthesis query gets the error.
		if ctx.Err() != nil || noSynth {
			return nil, false, aaaaErr
		}
		resp = nil
	} else {
		if resp.Rcode == dns.RcodeNameError || noSynth {
			return resp, false, nil
		}
		// ignore_native does not return a positive or truncated AAAA: either can carry a native address.
		// A SOA in that message's authority is still read below for the TTL cap.
		if !ignoreNative {
			if resp.Rcode == dns.RcodeSuccess && dropExcluded(resp) > 0 {
				return resp, false, nil
			}
			if resp.Truncated { // an incomplete answer says nothing about the name's AAAA set
				return resp, false, nil
			}
		}
	}
	// section 5.1.2: any other non-zero rcode is treated as an empty answer; here no real AAAA.
	aq := q.Copy()
	aq.Id = dns.Id()
	aq.Question[0].Qtype = dns.TypeA
	aresp, err := r.up.Exchange(ctx, aq)
	if err != nil {
		return nil, false, err
	}
	if aresp.Rcode != dns.RcodeSuccess {
		return aresp, false, nil
	}
	limit := uint32(noSOATTLCap)
	if resp != nil {
		for _, rr := range resp.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				limit = soa.Hdr.Ttl
				break
			}
		}
	}
	out := new(dns.Msg)
	out.SetReply(q)
	out.RecursionAvailable = aresp.RecursionAvailable
	var synth []dns.RR
	for _, rr := range aresp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			v4, ok := netip.AddrFromSlice(v.A)
			if !ok {
				continue
			}
			v4 = v4.Unmap()
			if !rfc6052.IsGlobalIPv4(v4) { // a forged A for a private address must not name a NAT64 destination
				continue
			}
			v6, err := Embed(prefix, v4)
			if err != nil {
				continue
			}
			synth = append(synth, &dns.AAAA{Hdr: rrHdr(v.Hdr.Name, dns.TypeAAAA, min(v.Hdr.Ttl, limit)), AAAA: v6.AsSlice()})
		case *dns.RRSIG:
			if v.TypeCovered != dns.TypeA {
				out.Answer = append(out.Answer, rr)
			}
		default:
			out.Answer = append(out.Answer, rr)
		}
	}
	// dual_stack (#300, #302): native global AAAA is faked even when the A leg produced
	// records, when the effective flag is on. The eligible test is FakeTable.answer's.
	// A route rule keeps today's answer. A failed push, or no fake, falls through so the
	// A synthesis below still answers the name. A rule dual_stack of false skips this
	// and synthesizes into the rule prefix; AAAA-only names still take the fake path below.
	if len(synth) > 0 && r.fake != nil && dualStack && ignoreNative && !nativeFallback &&
		resp != nil && resp.Rcode == dns.RcodeSuccess {
		if fake, ok := r.fake.answer(ctx, q, resp, prefix); ok {
			return fake, true, nil
		}
	}
	if len(synth) == 0 {
		if resp == nil { // no AAAA answer and nothing to build one from
			return nil, false, aaaaErr
		}
		if ignoreNative { // no native AAAA, including a CNAME-only A answer
			if nativeFallback && resp.Rcode == dns.RcodeSuccess && dropExcluded(resp) > 0 {
				return resp, false, nil // an IPv6-only name: the native answer, routed by the caller
			}
			// Fake addresses replace NODATA only. A route rule already returned the native answer.
			// The cache stores what Exchange returned; this builds a new message.
			if r.fake != nil && resp.Rcode == dns.RcodeSuccess {
				if out, ok := r.fake.answer(ctx, q, resp, prefix); ok {
					return out, true, nil
				}
			}
			return nodataNoNative(q, resp, aresp), false, nil
		}
		return resp, false, nil
	}
	out.Answer = append(out.Answer, synth...)
	out.Ns = aresp.Ns
	for _, rr := range aresp.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			out.Extra = append(out.Extra, rr)
		}
	}
	return out, true, nil
}

// nodataNoNative is the ignore_native empty answer: the client's AAAA question, AD clear, no native
// AAAA. One SOA is copied and nothing else: the AAAA authority's when it has one, otherwise the A
// reply's. A positive AAAA carries no authority, so the negative TTL (RFC 2308) comes from the A NODATA.
func nodataNoNative(q, aaaa, a *dns.Msg) *dns.Msg {
	m := rcodeMsg(q, dns.RcodeSuccess)
	for _, rr := range aaaa.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			m.Ns = []dns.RR{soa}
			return m
		}
	}
	for _, rr := range a.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			m.Ns = []dns.RR{soa}
			break
		}
	}
	return m
}

// dropExcluded removes AAAA records in the exclusion set from resp.Answer (RFC 6147 section 5.1.4)
// and returns how many AAAA records remain. When it removed anything the RRSIGs covering AAAA no
// longer match the RRset and AD no longer holds, so they are dropped too.
func dropExcluded(resp *dns.Msg) int {
	kept := resp.Answer[:0:0]
	real := 0
	for _, rr := range resp.Answer {
		if aaaa, ok := rr.(*dns.AAAA); ok {
			if a, ok := netip.AddrFromSlice(aaaa.AAAA); !ok || mappedV4.Contains(a) {
				continue
			}
			real++
		}
		kept = append(kept, rr)
	}
	if len(kept) == len(resp.Answer) {
		return real
	}
	resp.Answer = kept[:0:0]
	for _, rr := range kept {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeAAAA {
			continue
		}
		resp.Answer = append(resp.Answer, rr)
	}
	resp.AuthenticatedData = false
	return real
}

// ptr implements RFC 6147 section 5.3.1 (synthesized CNAME) and RFC 8880 section 7.2.1.
func (r *Resolver) ptr(ctx context.Context, q *dns.Msg, name string) (*dns.Msg, bool, error) {
	v4, ok := r.ptrTarget(name)
	if !ok {
		return r.pass(ctx, q)
	}
	isIPv4Only := v4 == ipv4onlyAddrs[0] || v4 == ipv4onlyAddrs[1]
	if !rfc6052.IsGlobalIPv4(v4) && !isIPv4Only {
		return r.pass(ctx, q)
	}
	b := v4.As4()
	target := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
	qname := q.Question[0].Name

	if isIPv4Only {
		m := rcodeMsg(q, dns.RcodeSuccess)
		m.Answer = []dns.RR{
			&dns.CNAME{Hdr: rrHdr(qname, dns.TypeCNAME, ipv4onlyTTL), Target: target},
			&dns.PTR{Hdr: rrHdr(target, dns.TypePTR, ipv4onlyTTL), Ptr: ipv4onlyName},
		}
		return m, false, nil
	}

	if q.CheckingDisabled && dnssecOK(q) { // section 5.5: the CNAME is unsigned, a validating client must see the real answer
		return r.pass(ctx, q)
	}
	pq := q.Copy()
	pq.Id = dns.Id()
	pq.Question[0].Name = target
	resp, err := r.up.Exchange(ctx, pq)
	if err != nil {
		return nil, false, err
	}
	ttl := uint32(ptrCNAMETTL)
	found := false
	for _, rr := range resp.Answer {
		if !found || rr.Header().Ttl < ttl {
			ttl, found = rr.Header().Ttl, true
		}
	}
	if !found {
		for _, rr := range resp.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				ttl = soa.Hdr.Ttl
			}
		}
	}
	out := rcodeMsg(q, resp.Rcode)
	out.RecursionAvailable = resp.RecursionAvailable
	out.Answer = append([]dns.RR{&dns.CNAME{Hdr: rrHdr(qname, dns.TypeCNAME, ttl), Target: target}}, resp.Answer...)
	out.Ns = resp.Ns
	for _, rr := range resp.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			out.Extra = append(out.Extra, rr)
		}
	}
	return out, false, nil
}

// ptrTarget returns the embedded IPv4 address when name is a full 32-nibble ip6.arpa name inside
// the prefix or a rule's prefix.
func (r *Resolver) ptrTarget(name string) (netip.Addr, bool) {
	rest, ok := strings.CutSuffix(name, ".ip6.arpa.")
	if !ok {
		return netip.Addr{}, false
	}
	labels := strings.Split(rest, ".")
	if len(labels) != 32 {
		return netip.Addr{}, false
	}
	var raw [16]byte
	for i, l := range labels { // labels[0] is the least significant nibble
		if len(l) != 1 {
			return netip.Addr{}, false
		}
		var n byte
		switch c := l[0]; {
		case c >= '0' && c <= '9':
			n = c - '0'
		case c >= 'a' && c <= 'f':
			n = c - 'a' + 10
		default:
			return netip.Addr{}, false
		}
		j := 31 - i
		if j%2 == 0 {
			raw[j/2] |= n << 4
		} else {
			raw[j/2] |= n
		}
	}
	addr := netip.AddrFrom16(raw)
	for _, p := range r.ptrPrefixes { // the listener prefix first, then each rule's
		if !p.Contains(addr) {
			continue
		}
		v4, err := Extract(p, addr)
		if err != nil {
			return netip.Addr{}, false
		}
		return v4, true
	}
	return netip.Addr{}, false
}
