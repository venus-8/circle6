package dns64

import (
	"context"
	"strings"

	"github.com/miekg/dns"
)

// TTLLimit caps TTLs on the message about to be sent to the client (#281). The answer cache sits
// below the resolver and keeps the upstream TTL; a hit is capped again here. neg is this listener's
// negative_max_ttl (0 means no negative cap). Rule caps come from res, so two listeners can share a
// resolver and still differ in neg.
type TTLLimit struct {
	next interface {
		Resolve(context.Context, *dns.Msg) (*dns.Msg, bool, error)
	}
	res *Resolver
	neg uint32
}

// LimitTTL wraps next (the ddr, hosts and dns64 chain for one listener). res may be nil when there
// is no resolver to match rules against. negMax 0 leaves NODATA and NXDOMAIN untouched.
func LimitTTL(next interface {
	Resolve(context.Context, *dns.Msg) (*dns.Msg, bool, error)
}, res *Resolver, negMax uint32) *TTLLimit {
	return &TTLLimit{next: next, res: res, neg: negMax}
}

// Resolve caps the response next returns. A rule max_ttl and negative_max_ttl both apply; the
// smaller one wins on an authority SOA.
func (l *TTLLimit) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	resp, syn, err := l.next.Resolve(ctx, q)
	if err != nil || resp == nil || len(q.Question) != 1 {
		return resp, syn, err
	}
	var ruleMax uint32
	if l.res != nil {
		if ru := l.res.ruleFor(strings.ToLower(dns.Fqdn(q.Question[0].Name))); ru != nil {
			ruleMax = ru.MaxTTL
		}
	}
	applyClientCaps(resp, q.Question[0].Qtype, ruleMax, l.neg)
	return resp, syn, err
}

// capRule caps answer and authority TTLs when name matches a rule with MaxTTL set. 0 is no cap.
// The match is ruleFor: the question name, not a CNAME target.
func (r *Resolver) capRule(msg *dns.Msg, name string) {
	if msg == nil || name == "" {
		return
	}
	ru := r.ruleFor(name)
	if ru == nil || ru.MaxTTL == 0 {
		return
	}
	capSections(msg, ru.MaxTTL)
}

// capSections lowers RR header TTLs in the answer and authority sections to limit, and an SOA
// MINIMUM with them. The OPT pseudo-RR is never here (it lives in Extra; its TTL is EDNS flags).
func capSections(msg *dns.Msg, limit uint32) {
	if msg == nil || limit == 0 {
		return
	}
	capRRs(msg.Answer, limit)
	capRRs(msg.Ns, limit)
}

func capRRs(rrs []dns.RR, limit uint32) {
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		h := rr.Header()
		if h == nil || h.Rrtype == dns.TypeOPT {
			continue
		}
		if h.Ttl > limit {
			h.Ttl = limit
		}
		if soa, ok := rr.(*dns.SOA); ok && soa.Minttl > limit {
			soa.Minttl = limit
		}
	}
}

// applyClientCaps is the client write. ruleMax caps every answer and authority RR. negMax then
// lowers only the authority SOA of a NODATA or NXDOMAIN, so the smaller cap wins and a positive
// answer is left to the rule.
func applyClientCaps(msg *dns.Msg, qtype uint16, ruleMax, negMax uint32) {
	if ruleMax > 0 {
		capSections(msg, ruleMax)
	}
	if negMax == 0 || !negativeAnswer(msg, qtype) {
		return
	}
	for _, rr := range msg.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}
		if soa.Hdr.Ttl > negMax {
			soa.Hdr.Ttl = negMax
		}
		if soa.Minttl > negMax {
			soa.Minttl = negMax
		}
	}
}

// negativeAnswer is NXDOMAIN, or NOERROR with no answer RR of qtype (a CNAME-only answer counts).
func negativeAnswer(msg *dns.Msg, qtype uint16) bool {
	switch msg.Rcode {
	case dns.RcodeNameError:
		return true
	case dns.RcodeSuccess:
		for _, rr := range msg.Answer {
			if rr != nil && rr.Header().Rrtype == qtype {
				return false
			}
		}
		return true
	default:
		return false
	}
}
