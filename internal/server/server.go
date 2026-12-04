// Package server listens on IPv6 addresses (plain DNS on UDP and TCP, DoT on TCP; IPv6-only
// sockets) and answers each query through a Resolver.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"

	qcap "github.com/venus-8/circle6/internal/capture"
	"github.com/venus-8/circle6/internal/stats"
	"github.com/venus-8/circle6/internal/upstream"
)

// sourceLocal is the query log source of an answer that involved no exchange (ipv4only.arpa, errors).
const sourceLocal = "local"

const (
	// udpSizeNoEDNS is the classic UDP limit for clients that sent no OPT record.
	udpSizeNoEDNS = 512
	// advertisedUDPSize is the UDP size we announce to EDNS clients (the DNS flag day value).
	advertisedUDPSize = 1232
)

// Resolver answers one query. synthesized is true when the answer holds addresses built locally;
// an error makes the server reply SERVFAIL. The query's ID is already a fresh upstream ID.
type Resolver interface {
	Resolve(ctx context.Context, q *dns.Msg) (resp *dns.Msg, synthesized bool, err error)
}

// Bind is one listen address and the resolver that answers on it. TLS non-nil makes it a DoT bind:
// tcp6 only, wrapped in TLS (ALPN dot, TLS 1.2 minimum), recorded as transport dot.
type Bind struct {
	Addr netip.AddrPort
	Res  Resolver
	TLS  *tls.Config
}

// Server is a bound but not yet serving listener set.
type Server struct {
	logQueries atomic.Bool
	log        *slog.Logger
	stats      atomic.Pointer[stats.Counters] // nil: not counting
	capHub     atomic.Pointer[qcap.Hub]       // nil: capture off
	resolveLog warnLimiter                    // the "resolve failed" warning

	addrs []netip.AddrPort
	pcs   []net.PacketConn
	lns   []net.Listener
	srvs  []*dns.Server

	ctx     context.Context
	cancel  context.CancelFunc
	started chan struct{}
}

// handler binds one Resolver to the sockets of one address.
type handler struct {
	s         *Server
	res       Resolver
	transport string         // "" derives udp or tcp from the connection
	listener  netip.AddrPort // address the sockets were bound to, port included
}

func (h handler) ServeDNS(w dns.ResponseWriter, req *dns.Msg) { h.s.serveDNS(h, w, req) }

// Listen binds udp6 and tcp6 sockets for every address (port 0 picks one port shared by both); each
// address is answered by its own Resolver. A failure names the address and the error and releases
// what was bound.
func Listen(binds []Bind, logQueries bool, log *slog.Logger) (*Server, error) {
	s := &Server{log: log, started: make(chan struct{})}
	s.logQueries.Store(logQueries)
	s.ctx, s.cancel = context.WithCancel(context.Background())
	for _, b := range binds {
		a := b.Addr
		h := handler{s: s, res: b.Res}
		if b.TLS != nil {
			ln, err := net.Listen("tcp6", a.String())
			if err != nil {
				_ = s.Close()
				return nil, bindError(a, "tls", err)
			}
			s.lns = append(s.lns, ln)
			bound := ln.Addr().(*net.TCPAddr).AddrPort()
			s.addrs = append(s.addrs, bound)
			cfg := b.TLS.Clone()
			cfg.NextProtos = []string{"dot"}
			cfg.MinVersion = tls.VersionTLS12
			h.transport = stats.TransportDoT
			h.listener = bound
			s.srvs = append(s.srvs, &dns.Server{Listener: tls.NewListener(ln, cfg), Net: "tcp-tls", Handler: h})
			continue
		}
		pc, ln, bound, err := listenPair(a)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		s.pcs = append(s.pcs, pc)
		s.lns = append(s.lns, ln)
		s.addrs = append(s.addrs, bound)
		h.listener = bound
		s.srvs = append(s.srvs,
			&dns.Server{PacketConn: pc, Handler: h, UDPSize: advertisedUDPSize},
			&dns.Server{Listener: ln, Handler: h})
	}
	return s, nil
}

// SetStats makes the server count every request it handles in c; nil stops counting. Safe while serving.
func (s *Server) SetStats(c *stats.Counters) { s.stats.Store(c) }

// SetLogQueries switches the per-query log line on or off. Safe while serving.
func (s *Server) SetLogQueries(on bool) { s.logQueries.Store(on) }

// SetCapture sends one-question answers to h. Nil turns capture off. Safe while serving.
// Capture is independent of the query log and of metrics.
func (s *Server) SetCapture(h *qcap.Hub) { s.capHub.Store(h) }

// LogQueries reports whether the per-query log line is on.
func (s *Server) LogQueries() bool { return s.logQueries.Load() }

// listenPair binds UDP and TCP on one address. With port 0 the kernel picks the UDP port and the
// TCP socket must take the same number, which another socket may already hold: the pair is then
// retried with a new port (a fixed port is never retried).
func listenPair(a netip.AddrPort) (net.PacketConn, net.Listener, netip.AddrPort, error) {
	attempts := 1
	if a.Port() == 0 {
		attempts = 16
	}
	for i := 1; ; i++ {
		pc, err := net.ListenPacket("udp6", a.String())
		if err != nil {
			return nil, nil, netip.AddrPort{}, bindError(a, "udp", err)
		}
		bound := pc.LocalAddr().(*net.UDPAddr).AddrPort()
		ln, err := net.Listen("tcp6", bound.String())
		if err == nil {
			return pc, ln, bound, nil
		}
		_ = pc.Close()
		if i >= attempts || !errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, netip.AddrPort{}, bindError(bound, "tcp", err)
		}
	}
}

func bindError(a netip.AddrPort, proto string, err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("listen %s on %s: %w (binding ports below 1024 may need elevated privileges)", a, proto, err)
	}
	return fmt.Errorf("listen %s on %s: %w", a, proto, err)
}

// Addrs returns the bound addresses (the actual port when 0 was requested).
func (s *Server) Addrs() []netip.AddrPort { return s.addrs }

// Close releases the sockets of a Server that never served.
func (s *Server) Close() error {
	s.cancel()
	var first error
	for _, pc := range s.pcs {
		if err := pc.Close(); err != nil && first == nil {
			first = err
		}
	}
	for _, ln := range s.lns {
		if err := ln.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Serve runs every listener and blocks until Shutdown (nil) or a listener failure.
func (s *Server) Serve() error {
	var started, done sync.WaitGroup
	errs := make(chan error, len(s.srvs))
	for _, srv := range s.srvs {
		started.Add(1)
		done.Add(1)
		var once sync.Once
		notify := func() { once.Do(started.Done) }
		srv.NotifyStartedFunc = notify
		go func() {
			defer done.Done()
			if err := srv.ActivateAndServe(); err != nil {
				notify() // a listener that failed before it started must not hold started.Wait
				errs <- err
				go func() { _ = s.Shutdown(context.Background()) }()
			}
		}()
	}
	started.Wait()
	close(s.started)
	done.Wait()
	close(errs)
	return <-errs
}

// Shutdown stops every listener and then cancels in-flight upstream work.
func (s *Server) Shutdown(ctx context.Context) error {
	select {
	case <-s.started:
	case <-ctx.Done():
		return ctx.Err()
	}
	var first error
	for _, srv := range s.srvs {
		if err := srv.ShutdownContext(ctx); err != nil && first == nil {
			first = err
		}
	}
	s.cancel()
	return first
}

func (s *Server) serveDNS(h handler, w dns.ResponseWriter, req *dns.Msg) {
	start := time.Now()
	_, isUDP := w.RemoteAddr().(*net.UDPAddr)

	var resp *dns.Msg
	synthesized := false
	ctx, route := upstream.WithRoute(s.ctx)
	switch {
	case len(req.Question) != 1:
		resp = new(dns.Msg).SetRcodeFormatError(req)
	case req.Opcode != dns.OpcodeQuery:
		resp = new(dns.Msg).SetRcode(req, dns.RcodeNotImplemented)
	default:
		var err error
		resp, synthesized, err = h.res.Resolve(ctx, upstreamQuery(req))
		if err != nil || resp == nil {
			s.warnResolveFailed(req.Question[0].Name, err)
			resp = new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
		}
	}
	counters := s.stats.Load() // one load per query: a switch mid-query does not split its accounting
	aaaa := stats.AAAANone
	qname := ""
	if counters != nil {
		if len(req.Question) == 1 {
			qname = req.Question[0].Name
		}
		aaaa = classifyAAAA(req, resp, synthesized) // before finalize: truncation must not turn an answer into "empty"
	}
	finalize(req, resp, isUDP)
	writeErr := w.WriteMsg(resp)
	if writeErr != nil {
		s.log.Debug("write response failed", "error", writeErr)
	}
	// Capture is not the query log: one question, after a successful write, and only when a hub is set.
	if writeErr == nil && len(req.Question) == 1 {
		if hub := s.capHub.Load(); hub != nil {
			q := req.Question[0]
			hub.Note(stats.ClientIP(w.RemoteAddr()), q.Name, dns.Type(q.Qtype).String(), rcodeName(resp.Rcode), time.Now())
		}
	}
	source, up := route.Get()
	if source == "" {
		source = sourceLocal
	}
	if counters != nil {
		transport := h.transport
		switch {
		case transport != "":
		case isUDP:
			transport = stats.TransportUDP
		default:
			transport = stats.TransportTCP
		}
		counters.Record(stats.ClientIP(w.RemoteAddr()), transport, qname, source, resp.Rcode == dns.RcodeServerFailure, aaaa)
		if qname != "" && (resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused) {
			counters.NoteQueryError(qname)
		}
	}
	if s.logQueries.Load() && len(req.Question) == 1 {
		attrs := []any{
			"qname", req.Question[0].Name,
			"qtype", dns.TypeToString[req.Question[0].Qtype],
			"rcode", dns.RcodeToString[resp.Rcode],
			"synthesized", synthesized,
			"source", source,
			"client", stats.ClientIP(w.RemoteAddr()).String(),
			"listener", h.listener.String(),
		}
		if up != "" && s.log.Enabled(ctx, slog.LevelDebug) {
			attrs = append(attrs, "upstream", up)
		}
		s.log.Info("query", append(attrs, "duration", time.Since(start))...)
	}
}

// rcodeName is the response code capture stores. This miekg has no Rcode type:
// known codes use the query-log map, unknown codes are RCODE<n>.
func rcodeName(r int) string {
	if s := dns.RcodeToString[r]; s != "" {
		return s
	}
	return fmt.Sprintf("RCODE%d", r)
}

// classifyAAAA classes the answer to a client AAAA query: AAAA records the resolver built
// (synthesized) are synthesized, other AAAA records native, no AAAA record empty (any rcode).
// Other queries are AAAANone.
func classifyAAAA(req, resp *dns.Msg, synthesized bool) stats.AAAA {
	if len(req.Question) != 1 || req.Question[0].Qtype != dns.TypeAAAA {
		return stats.AAAANone
	}
	for _, rr := range resp.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			if synthesized {
				return stats.AAAASynthesized
			}
			return stats.AAAANative
		}
	}
	return stats.AAAAEmpty
}

// finalize makes resp the reply to req: client ID and question, RA, our own OPT, UDP truncation.
func finalize(req, resp *dns.Msg, isUDP bool) {
	resp.Id = req.Id
	resp.Response = true
	resp.RecursionDesired = req.RecursionDesired
	resp.RecursionAvailable = true
	resp.Compress = true
	if len(req.Question) > 0 {
		resp.Question = append(resp.Question[:0:0], req.Question...)
	}
	extra := resp.Extra[:0:0]
	for _, rr := range resp.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	resp.Extra = extra
	size := dns.MaxMsgSize
	if opt := req.IsEdns0(); opt != nil {
		resp.SetEdns0(advertisedUDPSize, opt.Do())
		if isUDP {
			size = min(max(int(opt.UDPSize()), udpSizeNoEDNS), advertisedUDPSize)
		}
	} else if isUDP {
		size = udpSizeNoEDNS
	}
	resp.Truncate(size)
}
