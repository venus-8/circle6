// Package stats counts what the server answered, cumulative since start (Totals, read by the API),
// and logs one `stats` debug line per interval from the deltas between two Takes. Counting is atomic
// and independent of log_queries; only distinct clients take a mutex.
package stats

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/venus-8/circle6/internal/upstream"
)

// Interval is the period of the `stats` line.
const Interval = 60 * time.Second

// WindowClientCap bounds the distinct clients remembered per window (between two Takes); a window
// with more reports WindowClientCap, a lower bound. It keeps the set small when Take rarely runs.
const WindowClientCap = 16384

// AAAA classifies the answer to a client AAAA query.
type AAAA uint8

// Values of AAAA. AAAANone is every non-AAAA query.
const (
	AAAANone AAAA = iota
	AAAANative
	AAAASynthesized
	AAAAEmpty
)

// Counters holds the cumulative counters and the distinct clients of the current window.
type Counters struct {
	queries, upstream, cache, local, servfail atomic.Int64
	aaaaNative, aaaaSynthesized, aaaaEmpty    atomic.Int64

	top  *Top
	errs *Errors
	cl   *ClientTable // nil: per-client counting off

	mu      sync.Mutex
	clients map[netip.Addr]struct{}
	prev    Totals // cumulative values at the last Take
}

// New returns empty counters.
func New() *Counters {
	return &Counters{clients: map[netip.Addr]struct{}{}, top: NewTop(time.Now), errs: NewErrors(time.Now)}
}

// Top is the per-minute top ring fed by Record.
func (c *Counters) Top() *Top { return c.top }

// NoteAttempt counts one failed upstream attempt. See Errors.NoteAttempt.
func (c *Counters) NoteAttempt(upstream, kind string) { c.errs.NoteAttempt(upstream, kind) }

// NoteQueryError counts one client query that ended SERVFAIL or REFUSED. See Errors.NoteQueryError.
func (c *Counters) NoteQueryError(qname string) { c.errs.NoteQueryError(qname) }

// ErrorSnapshot is the last five minutes of attempts and client errors, plus AttemptsTotal since start.
func (c *Counters) ErrorSnapshot() ErrorSnapshot { return c.errs.Snapshot() }

// EnableClients turns on per-client counting in Record; call before the server serves.
func (c *Counters) EnableClients() { c.cl = NewClientTable(time.Now) }

// Clients is the per-client table, nil when EnableClients was not called.
func (c *Counters) Clients() *ClientTable { return c.cl }

// Window is one window's counts.
type Window struct {
	Queries, Clients, Upstream, Cache, Local, Servfail int64
}

// Totals are the counts since start. Upstream, Cache and Local partition Queries by Route source; the
// AAAA fields partition the client AAAA queries.
type Totals struct {
	Queries, Upstream, Cache, Local, Servfail int64
	AAAANative, AAAASynthesized, AAAAEmpty    int64
}

// ClientIP extracts the IP (port and zone ignored, v4-mapped unmapped) from a remote address.
func ClientIP(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	default:
		return netip.Addr{}
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap().WithZone("")
}

// Record counts one handled request: its client, the transport it arrived on (Transport* constants),
// the question name ("" for a malformed request), the Route source ("" or unknown counts as local), whether the response sent to the client was
// SERVFAIL and the AAAA class of the answer. It also feeds the Top ring.
func (c *Counters) Record(client netip.Addr, transport, qname, source string, servfail bool, aaaa AAAA) {
	c.top.Record(qname, client, aaaa == AAAASynthesized) // first: a reader that sees the query counted sees it in the tops
	if c.cl != nil {
		c.cl.Record(client, transport, qname)
	}
	c.queries.Add(1)
	switch source {
	case upstream.SourceUpstream:
		c.upstream.Add(1)
	case upstream.SourceCache:
		c.cache.Add(1)
	default:
		c.local.Add(1)
	}
	if servfail {
		c.servfail.Add(1)
	}
	switch aaaa {
	case AAAANative:
		c.aaaaNative.Add(1)
	case AAAASynthesized:
		c.aaaaSynthesized.Add(1)
	case AAAAEmpty:
		c.aaaaEmpty.Add(1)
	case AAAANone:
	}
	if client.IsValid() {
		c.mu.Lock()
		if len(c.clients) < WindowClientCap {
			c.clients[client] = struct{}{}
		}
		c.mu.Unlock()
	}
}

// Totals returns the counts since start.
func (c *Counters) Totals() Totals {
	return Totals{
		Queries:         c.queries.Load(),
		Upstream:        c.upstream.Load(),
		Cache:           c.cache.Load(),
		Local:           c.local.Load(),
		Servfail:        c.servfail.Load(),
		AAAANative:      c.aaaaNative.Load(),
		AAAASynthesized: c.aaaaSynthesized.Load(),
		AAAAEmpty:       c.aaaaEmpty.Load(),
	}
}

// Take returns the counts since the previous Take (since start for the first) and the distinct
// clients seen in that window (at most WindowClientCap), and starts a new window. The totals are not reset.
func (c *Counters) Take() Window {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.clients)
	clear(c.clients)
	cur := c.Totals()
	prev := c.prev
	c.prev = cur
	return Window{
		Queries:  cur.Queries - prev.Queries,
		Clients:  int64(n),
		Upstream: cur.Upstream - prev.Upstream,
		Cache:    cur.Cache - prev.Cache,
		Local:    cur.Local - prev.Local,
		Servfail: cur.Servfail - prev.Servfail,
	}
}

// Run logs a `stats` debug line every Interval until ctx is done. snapshot returns extra attributes
// read at log time (cache size, upstream order); it may be nil.
func Run(ctx context.Context, c *Counters, log *slog.Logger, snapshot func() []any) {
	t := time.NewTicker(Interval)
	defer t.Stop()
	run(ctx, t.C, c, log, snapshot)
}

func run(ctx context.Context, tick <-chan time.Time, c *Counters, log *slog.Logger, snapshot func() []any) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			w := c.Take()
			attrs := []any{
				"queries", w.Queries, "clients", w.Clients,
				"upstream", w.Upstream, "cache", w.Cache, "local", w.Local, "servfail", w.Servfail,
			}
			if snapshot != nil {
				attrs = append(attrs, snapshot()...)
			}
			log.Debug("stats", attrs...)
		}
	}
}
