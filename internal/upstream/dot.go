package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"sync"

	"github.com/miekg/dns"
)

// maxIdle is the size of the idle connection pool.
const maxIdle = 4

// TLS is a DoT upstream over tcp6 with a small pool of idle connections.
type TLS struct {
	addr netip.AddrPort
	cfg  *tls.Config

	mu   sync.Mutex
	idle []*dns.Conn
}

// NewTLS returns the DoT exchanger for addr. The certificate must be valid for serverName
// (roots nil means the system roots).
func NewTLS(addr netip.AddrPort, serverName string, roots *x509.CertPool) *TLS {
	return &TLS{
		addr: addr,
		cfg:  &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, RootCAs: roots},
	}
}

func (t *TLS) String() string { return "tls://" + t.addr.String() + "#" + t.cfg.ServerName }

// Exchange implements Exchanger. An error on a reused connection closes it and retries once on a
// fresh dial: the server may have dropped the idle connection, and queries are idempotent.
func (t *TLS) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := withDeadline(ctx)
	defer cancel()
	q = padQuery(q)
	conn := t.take()
	reused := conn != nil
	for {
		if conn == nil {
			var err error
			if conn, err = t.dial(ctx); err != nil {
				return nil, err
			}
		}
		r, _, err := client("tcp6").ExchangeWithConnContext(ctx, q, conn)
		if err == nil {
			t.put(conn)
			return r, nil
		}
		_ = conn.Close()
		conn = nil
		if !reused {
			return nil, err
		}
		reused = false
	}
}

const (
	// padBlock is the RFC 8467 block length for queries.
	padBlock = 128
	// padOptionHeader is the option code and length of an EDNS option.
	padOptionHeader = 4
	// padUDPSize is the UDP size of an OPT added only to carry the padding.
	padUDPSize = 1232
)

// padQuery returns a copy of q with an EDNS padding option (RFC 7830) that brings the packed length
// to a multiple of padBlock (RFC 8467). q is never modified. A query without OPT gets one (UDP
// size 1232, DO off); an existing padding option is replaced.
func padQuery(q *dns.Msg) *dns.Msg {
	p := q.Copy()
	p.Compress = false // the measured length is the sent length
	opt := p.IsEdns0()
	if opt == nil {
		p.SetEdns0(padUDPSize, false)
		opt = p.IsEdns0()
	}
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		if _, ok := o.(*dns.EDNS0_PADDING); !ok {
			kept = append(kept, o)
		}
	}
	opt.Option = kept
	wire, err := p.Pack()
	if err != nil {
		return q // unpackable queries fail in the client with the real error
	}
	pad := (padBlock - (len(wire)+padOptionHeader)%padBlock) % padBlock
	opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, pad)})
	return p
}

func (t *TLS) dial(ctx context.Context) (*dns.Conn, error) {
	raw, err := dial(ctx, "tcp6", t.addr.String())
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, t.cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &dns.Conn{Conn: conn}, nil
}

func (t *TLS) take() *dns.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.idle)
	if n == 0 {
		return nil
	}
	c := t.idle[n-1]
	t.idle = t.idle[:n-1]
	return c
}

func (t *TLS) put(c *dns.Conn) {
	t.mu.Lock()
	if len(t.idle) < maxIdle {
		t.idle = append(t.idle, c)
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	_ = c.Close()
}
