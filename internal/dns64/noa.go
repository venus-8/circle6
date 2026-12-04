package dns64

import (
	"context"
	"errors"

	"github.com/miekg/dns"
)

// noA answers a no_a rule (#295). An A query is the ignore_native NODATA shape
// (NOERROR, no answer, one SOA from this reply's authority when it has one).
// HTTPS and SVCB keep the upstream records and lose only ipv4hint and ipv6hint,
// so alpn, ech and port stay. Alias mode and a record with neither hint are the
// upstream message. An RR that cannot be parsed or packed is left as it arrived.
// An A record in the answer or additional section is not returned. AAAA synthesis
// exchanges its own A query and does not call noA.
func (r *Resolver) noA(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	resp, err := r.up.Exchange(ctx, q)
	if err != nil {
		return nil, false, err
	}
	if resp == nil {
		return nil, false, errors.New("dns64: empty upstream answer")
	}
	if len(q.Question) == 1 {
		switch q.Question[0].Qtype {
		case dns.TypeHTTPS, dns.TypeSVCB:
			return stripAddressHints(resp), false, nil
		}
	}
	return nodataNoNative(q, resp, resp), false, nil
}

// stripAddressHints rewrites resp in place when a service-mode HTTPS or SVCB
// carries an address hint, or an A record is riding along. Otherwise resp is
// the same pointer the upstream returned, and capRule caps it like any other
// passthrough answer.
func stripAddressHints(resp *dns.Msg) *dns.Msg {
	if resp == nil {
		return nil
	}
	if ans, changed := rewriteHintSection(resp.Answer); changed {
		resp.Answer = ans
	}
	if extra, changed := rewriteHintSection(resp.Extra); changed {
		resp.Extra = extra
	}
	return resp
}

// rewriteHintSection drops A records and address hints. changed is false when
// every RR is the same pointer that arrived.
func rewriteHintSection(rrs []dns.RR) ([]dns.RR, bool) {
	changed := false
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if rr != nil && rr.Header().Rrtype == dns.TypeA {
			changed = true
			continue
		}
		next, ok := rrWithoutAddressHints(rr)
		if ok {
			changed = true
			out = append(out, next)
			continue
		}
		out = append(out, rr)
	}
	return out, changed
}

// rrWithoutAddressHints returns a copy of rr with ipv4hint and ipv6hint removed.
// ok is false when rr is returned untouched: alias mode, no address hint, or a
// parse or pack failure.
func rrWithoutAddressHints(rr dns.RR) (dns.RR, bool) {
	parsed := asServiceRR(rr)
	if parsed == nil {
		return rr, false
	}
	body := svcbBody(parsed)
	if body == nil || body.Priority == 0 || !hasAddressHint(body.Value) {
		return rr, false
	}
	copied := dns.Copy(parsed)
	dst := svcbBody(copied)
	if copied == nil || dst == nil {
		return rr, false
	}
	kept := make([]dns.SVCBKeyValue, 0, len(dst.Value))
	for _, v := range dst.Value {
		if addressHint(v) {
			continue
		}
		kept = append(kept, v)
	}
	dst.Value = kept
	buf := make([]byte, dns.Len(copied))
	if _, err := dns.PackRR(copied, buf, 0, nil, false); err != nil {
		return rr, false
	}
	return copied, true
}

// asServiceRR returns an HTTPS or SVCB. An opaque RR of those types is unpacked;
// a parse failure returns nil so the caller leaves the original untouched.
func asServiceRR(rr dns.RR) dns.RR {
	switch rr.(type) {
	case *dns.HTTPS, *dns.SVCB:
		return rr
	}
	raw, ok := rr.(*dns.RFC3597)
	if !ok || (raw.Hdr.Rrtype != dns.TypeHTTPS && raw.Hdr.Rrtype != dns.TypeSVCB) {
		return nil
	}
	dup := dns.Copy(raw)
	if dup == nil {
		return nil
	}
	buf := make([]byte, dns.Len(dup))
	off, err := dns.PackRR(dup, buf, 0, nil, false)
	if err != nil {
		return nil
	}
	parsed, _, err := dns.UnpackRR(buf[:off], 0)
	if err != nil {
		return nil
	}
	switch parsed.(type) {
	case *dns.HTTPS, *dns.SVCB:
		return parsed
	default:
		return nil
	}
}

func svcbBody(rr dns.RR) *dns.SVCB {
	switch rr := rr.(type) {
	case *dns.HTTPS:
		return &rr.SVCB
	case *dns.SVCB:
		return rr
	default:
		return nil
	}
}

func hasAddressHint(vs []dns.SVCBKeyValue) bool {
	for _, v := range vs {
		if addressHint(v) {
			return true
		}
	}
	return false
}

func addressHint(v dns.SVCBKeyValue) bool {
	if v == nil {
		return false
	}
	switch v.(type) {
	case *dns.SVCBIPv4Hint, *dns.SVCBIPv6Hint:
		return true
	}
	switch v.Key() {
	case dns.SVCB_IPV4HINT, dns.SVCB_IPV6HINT:
		return true
	}
	return false
}
