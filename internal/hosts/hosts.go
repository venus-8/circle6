// Package hosts answers the static records of the `hosts` config section (a LAN name -> LAN
// addresses) in front of DNS64 and the upstreams. A listed name is answered locally for every
// qtype and never reaches the upstream; PTR of a listed address answers the name.
package hosts

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

const ttl = 300

// Resolver is the server.Resolver method set (declared here to avoid an import cycle).
type Resolver interface {
	Resolve(ctx context.Context, q *dns.Msg) (resp *dns.Msg, synthesized bool, err error)
}

type entry struct {
	v6, v4 []net.IP
}

// Table is the validated record set: names are lower-case FQDNs.
type Table struct {
	names map[string]entry
	ptr   map[string]string // reverse (ip6.arpa. / in-addr.arpa.) name -> FQDN
}

// New builds the table from names (lower-case FQDN) and their addresses. Several names on one
// address: PTR answers the lexicographically smallest name.
func New(recs map[string][]netip.Addr) *Table {
	t := &Table{names: make(map[string]entry, len(recs)), ptr: map[string]string{}}
	for name, addrs := range recs {
		var e entry
		seen := map[netip.Addr]bool{}
		for _, a := range addrs {
			if seen[a] {
				continue
			}
			seen[a] = true
			ip := net.IP(a.AsSlice())
			if a.Is4() {
				e.v4 = append(e.v4, ip)
			} else {
				e.v6 = append(e.v6, ip)
			}
			if rev, err := dns.ReverseAddr(a.String()); err == nil {
				if have, ok := t.ptr[rev]; !ok || name < have {
					t.ptr[rev] = name
				}
			}
		}
		t.names[name] = e
	}
	return t
}

// Wrap returns a Resolver that answers the table's names and addresses and passes everything else
// to next.
func (t *Table) Wrap(next Resolver) Resolver { return &wrapper{t: t, next: next} }

type wrapper struct {
	t    *Table
	next Resolver
}

func (w *wrapper) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	if len(q.Question) != 1 || q.Opcode != dns.OpcodeQuery || q.Question[0].Qclass != dns.ClassINET {
		return w.next.Resolve(ctx, q)
	}
	qn := q.Question[0]
	name := strings.ToLower(qn.Name)
	if e, ok := w.t.names[name]; ok {
		m := new(dns.Msg)
		m.SetReply(q)
		hdr := func(rrtype uint16) dns.RR_Header {
			return dns.RR_Header{Name: qn.Name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: ttl}
		}
		switch qn.Qtype {
		case dns.TypeAAAA:
			for _, ip := range e.v6 {
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: ip})
			}
		case dns.TypeA:
			for _, ip := range e.v4 {
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: ip})
			}
		}
		return m, false, nil
	}
	if qn.Qtype == dns.TypePTR {
		if target, ok := w.t.ptr[name]; ok {
			m := new(dns.Msg)
			m.SetReply(q)
			m.Answer = []dns.RR{&dns.PTR{
				Hdr: dns.RR_Header{Name: qn.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl},
				Ptr: target,
			}}
			return m, false, nil
		}
	}
	return w.next.Resolve(ctx, q)
}
