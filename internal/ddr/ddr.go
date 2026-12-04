// Package ddr answers the local names of DoT listeners: the Discovery of Designated Resolvers query
// _dns.resolver.arpa (RFC 9462) and the AAAA of each listener's certificate name (other types of
// that name go on to the next resolver). It wraps a listener's resolver; nothing under
// resolver.arpa is ever forwarded upstream. Lives apart from dns64 and server because the answers
// depend on the bound listener set, known only after binding.
package ddr

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/miekg/dns"
)

const (
	ttl = 300

	arpaZone = "resolver.arpa."
	ddrName  = "_dns.resolver.arpa."
)

// Resolver is the server.Resolver method set (declared here to avoid an import cycle).
type Resolver interface {
	Resolve(ctx context.Context, q *dns.Msg) (resp *dns.Msg, synthesized bool, err error)
}

// Endpoint is one bound DoT listener. Name is the certificate FQDN (lower case); Advertise is the
// tls.ddr switch.
type Endpoint struct {
	Name      string
	Addr      netip.AddrPort
	Advertise bool
}

// Directory holds the endpoints. Empty until Set: no endpoint advertised, no name answered.
type Directory struct {
	cur atomic.Pointer[state]
}

type state struct {
	svcb  []dns.RR
	names map[string][]net.IP // name -> distinct concrete addresses
}

// Set replaces the endpoints; call after the listeners are bound (the port is the bound port).
func (d *Directory) Set(eps []Endpoint) {
	st := &state{names: map[string][]net.IP{}}
	for _, e := range eps {
		concrete := !e.Addr.Addr().IsUnspecified()
		if concrete {
			ip := net.IP(e.Addr.Addr().AsSlice())
			dup := false
			for _, have := range st.names[e.Name] {
				dup = dup || have.Equal(ip)
			}
			if !dup {
				st.names[e.Name] = append(st.names[e.Name], ip)
			}
		}
		if !e.Advertise {
			continue
		}
		kv := []dns.SVCBKeyValue{
			&dns.SVCBAlpn{Alpn: []string{"dot"}},
			&dns.SVCBPort{Port: e.Addr.Port()},
		}
		if concrete {
			kv = append(kv, &dns.SVCBIPv6Hint{Hint: []net.IP{net.IP(e.Addr.Addr().AsSlice())}})
		}
		st.svcb = append(st.svcb, &dns.SVCB{
			Hdr:      dns.RR_Header{Name: ddrName, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: ttl},
			Priority: 1,
			Target:   e.Name,
			Value:    kv,
		})
	}
	d.cur.Store(st)
}

// Wrap returns a Resolver that answers the local names from d and passes everything else to next.
func (d *Directory) Wrap(next Resolver) Resolver { return &wrapper{d: d, next: next} }

type wrapper struct {
	d    *Directory
	next Resolver
}

func (w *wrapper) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, bool, error) {
	if len(q.Question) != 1 {
		return w.next.Resolve(ctx, q)
	}
	name := strings.ToLower(q.Question[0].Name)
	qtype := q.Question[0].Qtype
	st := w.d.cur.Load()
	if st == nil {
		st = &state{}
	}

	reply := func(rcode int) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Rcode = rcode
		return m
	}
	switch {
	case name == ddrName:
		m := reply(dns.RcodeSuccess)
		if qtype == dns.TypeSVCB {
			for _, rr := range st.svcb {
				m.Answer = append(m.Answer, dns.Copy(rr))
			}
		}
		return m, false, nil
	case name == arpaZone:
		return reply(dns.RcodeSuccess), false, nil
	case dns.IsSubDomain(arpaZone, name):
		return reply(dns.RcodeNameError), false, nil
	}
	if ips, ok := st.names[name]; ok && qtype == dns.TypeAAAA {
		m := reply(dns.RcodeSuccess)
		for _, ip := range ips {
			m.Answer = append(m.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: ip,
			})
		}
		return m, false, nil
	}
	return w.next.Resolve(ctx, q)
}
