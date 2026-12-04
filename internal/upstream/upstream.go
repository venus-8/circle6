// Package upstream sends DNS queries to the configured resolvers: udp (UDP, TCP on truncation),
// DoT with a small idle connection pool, and a chain (chain.go) that orders upstreams by measured
// RTT, falls back on failure and skips upstreams marked down until a periodic probe sees them
// answer.
package upstream

import (
	"context"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

// Exchanger sends one query and returns the response. Implementations never modify q and bound
// their work by ctx.
type Exchanger interface {
	Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}

// defaultBudget bounds an exchange whose ctx has no deadline.
const defaultBudget = 10 * time.Second

// client returns a miekg client whose own timeouts never fire first: the deadline is ctx's.
func client(network string) *dns.Client {
	return &dns.Client{Net: network, Timeout: time.Hour}
}

func withDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultBudget)
}

func exchangeOnce(ctx context.Context, c *dns.Client, addr string, q *dns.Msg) (*dns.Msg, error) {
	raw, err := dial(ctx, c.Net, addr)
	if err != nil {
		return nil, err
	}
	conn := &dns.Conn{Conn: raw, UDPSize: c.UDPSize}
	defer func() { _ = conn.Close() }()
	r, _, err := c.ExchangeWithConnContext(ctx, q, conn)
	return r, err
}

// UDP is a UDP upstream: UDP over udp6, a truncated answer is retried over tcp6. With tcp
// set every query goes over tcp6 only.
type UDP struct {
	addr netip.AddrPort
	tcp  bool
}

// NewUDP returns the UDP exchanger for addr.
func NewUDP(addr netip.AddrPort) *UDP { return &UDP{addr: addr} }

// NewTCP returns the UDP-type exchanger for addr with TCP forced.
func NewTCP(addr netip.AddrPort) *UDP { return &UDP{addr: addr, tcp: true} }

func (p *UDP) String() string {
	if p.tcp {
		return "tcp://" + p.addr.String()
	}
	return "udp://" + p.addr.String()
}

// Exchange implements Exchanger.
func (p *UDP) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := withDeadline(ctx)
	defer cancel()
	if p.tcp {
		return exchangeOnce(ctx, client("tcp6"), p.addr.String(), q)
	}
	r, err := exchangeOnce(ctx, client("udp6"), p.addr.String(), q)
	if err != nil {
		return nil, err
	}
	if r.Truncated {
		return exchangeOnce(ctx, client("tcp6"), p.addr.String(), q)
	}
	return r, nil
}
