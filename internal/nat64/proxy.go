// Package nat64 is a userspace NAT64 built as an L4 proxy on a gVisor netstack. IPv6 packets to
// prefix::a.b.c.d (a /96) arrive on a stack.LinkEndpoint (a TUN in production, link/channel in
// tests). TCP and UDP are terminated in the netstack and re-originated as ordinary tcp4/udp4
// sockets to a.b.c.d through an injected Dialer; ICMPv6 echo is answered after an IPv4 echo
// through an injected Pinger. ICMP errors are not translated.
package nat64

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/venus-8/circle6/internal/nat64/stats"
)

const (
	// UDPIdleTimeout is RFC 6146 section 3.5.1 UDP_DEFAULT (5 minutes): a UDP flow with no
	// datagram in either direction for this long is closed.
	UDPIdleTimeout = 5 * time.Minute
	// TCPIdleTimeout is RFC 6146 section 3.5.2.2 TCP_EST (2 hours 4 minutes): an established TCP
	// flow with no byte in either direction for this long is closed.
	TCPIdleTimeout = 2*time.Hour + 4*time.Minute
	// dialTimeout bounds one egress dial; on expiry a TCP client gets RST.
	dialTimeout = 30 * time.Second
	// pingTimeout bounds one IPv4 echo; a later reply is dropped.
	pingTimeout = 5 * time.Second
	// maxPingsInFlight caps concurrent echoes; requests beyond it are dropped.
	maxPingsInFlight = 64
	// tcpMaxInFlight caps TCP connection attempts being dialed; SYNs beyond it are dropped.
	tcpMaxInFlight = 1024
	nicID          = tcpip.NICID(1)
	// tcpCopyBuf and udpCopyBuf are the per-direction copy buffers. UDP is one datagram per
	// Read, into a buffer one byte longer than udpCopyBuf: n above udpCopyBuf means the
	// datagram did not fit. gonet.UDPConn.Read (the client side) returns that prefix and a
	// nil error; net.UDPConn reports MSG_TRUNC. readCopy fails the flow either way instead
	// of forwarding the cut bytes. On the production TUN a client datagram fits: the gate
	// drops fragments, so the payload is at most the link MTU minus the IPv6 and UDP headers.
	tcpCopyBuf = 4 << 10
	udpCopyBuf = 8 << 10
	// tcpRcvWnd is the receive window passed to tcp.NewForwarder and the default TCP send
	// and receive buffer. Zero would keep gVisor's 1 MiB default. The stack range is min
	// 4 KiB, this default, max 64 KiB.
	tcpRcvWnd = 32 << 10
)

// errUDPTruncated is a UDP datagram that did not fit in udpCopyBuf. net.UDPConn.Read and
// gonet.UDPConn.Read return the prefix and a nil error; the flow fails with this instead.
var errUDPTruncated = errors.New("udp datagram truncated")

// Dialer opens egress connections. network is "tcp4" or "udp4", address "a.b.c.d:port".
// Production passes NewDialer(mark): one mark per process, chosen by the router's fwmark policy.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Pinger sends one ICMPv4 echo request to dst and returns nil once the matching reply arrived.
type Pinger interface {
	Ping(ctx context.Context, dst netip.Addr, id, seq uint16, payload []byte) error
}

// Config wires a Proxy. Pinger may be nil: echo requests are then dropped.
type Config struct {
	Prefix netip.Prefix // IPv6 /96
	Dialer Dialer
	Pinger Pinger
	Log    *slog.Logger
	// MaxFlows caps live TCP+UDP flows: at the cap a new TCP flow gets RST and a new UDP flow is
	// dropped. 0 means no cap; the CLI passes DefaultMaxFlows.
	MaxFlows int
	// InterfaceAddrs lists the host's interface addresses (default net.InterfaceAddrs); a
	// destination equal to one of its IPv4 addresses is refused. Read at New and every
	// OwnAddrInterval.
	InterfaceAddrs func() ([]net.Addr, error)
	// OwnAddrInterval is the refresh period of InterfaceAddrs (default 30 s).
	OwnAddrInterval time.Duration
}

// Proxy is the NAT64 netstack. Create it with New, stop it with Close.
type Proxy struct {
	prefix  netip.Prefix
	dialer  Dialer
	pinger  Pinger
	log     *slog.Logger
	stack   *stack.Stack
	gate    *gate
	pingSem chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc

	maxFlows   int
	ifaceAddrs func() ([]net.Addr, error)
	own        atomic.Pointer[ownAddrs]
	ownInfo    ownInfo
	ctr        counters
	flows      flowReg
	egress     *egress
	hist       *history
	obs        atomic.Pointer[observe]
	logFlows   atomic.Bool
	now        func() time.Time

	// Idle timeouts; tests in this package shorten them before traffic starts.
	udpIdle, tcpIdle time.Duration

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup // flows and pings
}

// New builds the netstack on ep: IPv6 only, TCP and UDP forwarders, promiscuous and spoofing
// NIC, route ::/0 to it.
func New(ep stack.LinkEndpoint, cfg Config) (*Proxy, error) {
	if !cfg.Prefix.IsValid() || !cfg.Prefix.Addr().Is6() || cfg.Prefix.Addr().Is4In6() || cfg.Prefix.Bits() != 96 {
		return nil, fmt.Errorf("nat64: prefix %v must be an IPv6 /96", cfg.Prefix)
	}
	if cfg.Dialer == nil {
		return nil, errors.New("nat64: Dialer is required")
	}
	if cfg.MaxFlows < 0 {
		return nil, fmt.Errorf("nat64: MaxFlows %d is negative", cfg.MaxFlows)
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{
		prefix:  cfg.Prefix.Masked(),
		dialer:  cfg.Dialer,
		pinger:  cfg.Pinger,
		log:     log,
		pingSem: make(chan struct{}, maxPingsInFlight),
		ctx:     ctx,
		cancel:  cancel,
		udpIdle: UDPIdleTimeout,
		tcpIdle: TCPIdleTimeout,

		maxFlows:   cfg.MaxFlows,
		ifaceAddrs: cfg.InterfaceAddrs,
		now:        time.Now,
	}
	p.flows.set = map[*liveFlow]struct{}{}
	p.egress = newEgress(func() time.Time { return p.now() })
	p.hist = newHistory()
	if p.ifaceAddrs == nil {
		p.ifaceAddrs = net.InterfaceAddrs
	}
	if err := p.refreshOwn(); err != nil {
		log.Warn("own address list unavailable", "error", err)
		p.own.Store(&ownAddrs{})
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		cancel()
		return nil, fmt.Errorf("nat64: tcp sack: %s", err)
	}
	sendBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: tcpRcvWnd, Max: 64 << 10}
	recvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: tcpRcvWnd, Max: 64 << 10}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sendBuf); err != nil {
		cancel()
		return nil, fmt.Errorf("nat64: tcp send buffer: %s", err)
	}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &recvBuf); err != nil {
		cancel()
		return nil, fmt.Errorf("nat64: tcp receive buffer: %s", err)
	}
	p.gate = newGate(ep, p)
	if err := s.CreateNIC(nicID, p.gate); err != nil {
		cancel()
		return nil, fmt.Errorf("nat64: create nic: %s", err)
	}
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		cancel()
		return nil, fmt.Errorf("nat64: promiscuous: %s", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		cancel()
		return nil, fmt.Errorf("nat64: spoofing: %s", err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, tcpRcvWnd, tcpMaxInFlight, p.handleTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, p.handleUDP).HandlePacket)
	p.stack = s
	interval := cfg.OwnAddrInterval
	if interval <= 0 {
		interval = ownAddrInterval
	}
	p.wg.Add(2)
	go p.watchOwn(interval)
	go p.watchHistory()
	return p, nil
}

// Close ends every flow, waits for their goroutines and tears the netstack down, closing ep.
func (p *Proxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	p.cancel()
	p.stack.Close()
	p.wg.Wait()
	p.stack.Wait()
}

// track registers a flow goroutine; false once Close started.
func (p *Proxy) track() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.wg.Add(1)
	return true
}

// target returns the IPv4 address embedded in dst (its last 32 bits) when dst is in the prefix.
func (p *Proxy) target(dst netip.Addr) (netip.Addr, bool) {
	if !p.prefix.Contains(dst) {
		return netip.Addr{}, false
	}
	b := dst.As16()
	return netip.AddrFrom4([4]byte(b[12:16])), true
}

func toAddr(a tcpip.Address) netip.Addr { return netip.AddrFrom16(a.As16()) }

// logFlow writes the `flow` line for a finished or refused flow, at info when the flow log is on
// and at debug when it is off. It is also where refused, failed-dial and cap-dropped flows are
// counted into the error window. For a refused flow err is the reason (non_global, own_address).
func (p *Proxy) logFlow(proto string, client netip.AddrPort, dst string, up, down int64, start time.Time, result string, err error) {
	switch result {
	case "refused":
		p.count(&p.ctr.refused, 1, histRefused)
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		p.noteFailure(refusalKind(reason), client.Addr(), dst)
	case "dial_failed":
		p.count(&p.ctr.dialFailed, 1, histDial)
		p.noteFailure(classifyDial(err), client.Addr(), dst)
	case "cap_dropped":
		p.noteFailure(stats.KindCapDropped, client.Addr(), dst)
	}
	level := p.flowLogLevel()
	if !p.log.Enabled(context.Background(), level) {
		return
	}
	attrs := []any{"proto", proto, "client", client.String(), "dst", dst}
	if result != "refused" && result != "cap_dropped" {
		attrs = append(attrs, "bytes_up", up, "bytes_down", down, "duration", time.Since(start).Round(time.Millisecond))
	}
	attrs = append(attrs, "result", result)
	if err != nil {
		key := "error"
		if result == "refused" {
			key = "reason"
		}
		attrs = append(attrs, key, err.Error())
	}
	p.log.Log(context.Background(), level, "flow", attrs...)
}

// handleTCP runs in its own goroutine per SYN (tcp.Forwarder). It dials first and completes the
// handshake only on success; a refused destination or a failed dial gets RST.
func (p *Proxy) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	client := netip.AddrPortFrom(toAddr(id.RemoteAddress), id.RemotePort)
	v4, ok := p.target(toAddr(id.LocalAddress))
	if !ok {
		r.Complete(true)
		return
	}
	dst := netip.AddrPortFrom(v4, id.LocalPort)
	if reason := p.refuseReason(v4); reason != "" {
		r.Complete(true)
		p.logFlow("tcp", client, dst.String(), 0, 0, time.Time{}, "refused", errors.New(reason))
		return
	}
	if !p.track() {
		r.Complete(true)
		return
	}
	defer p.wg.Done()
	if !p.admit(false) {
		r.Complete(true)
		p.logFlow("tcp", client, dst.String(), 0, 0, time.Time{}, "cap_dropped", nil)
		return
	}
	defer p.release(false)
	start := time.Now()
	var up, down int64
	p.noteAdmit("tcp", client, dst)
	defer p.noteEnd(client.Addr(), dst.Addr(), &up, &down)
	f := p.flows.add("tcp", client, dst.String(), start)
	defer p.flows.remove(f)
	ctx, cancel := context.WithTimeout(p.ctx, dialTimeout)
	out, err := p.dialer.DialContext(ctx, "tcp4", dst.String())
	cancel()
	if err != nil {
		p.egress.note(false, err)
		r.Complete(true)
		p.logFlow("tcp", client, dst.String(), 0, 0, start, "dial_failed", err)
		return
	}
	p.egress.note(true, nil)
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		_ = out.Close()
		p.logFlow("tcp", client, dst.String(), 0, 0, start, "error", errors.New(terr.String()))
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	var result string
	up, down, result, err = p.splice(in, out, p.tcpIdle, true, f)
	p.logFlow("tcp", client, dst.String(), up, down, start, result, err)
}

// handleUDP runs on the netstack's receive path for the first datagram of a 4-tuple. It creates
// the connected endpoint (later datagrams of the tuple go to it) and dials in a goroutine.
func (p *Proxy) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	v4, ok := p.target(toAddr(id.LocalAddress))
	if !ok || p.refuseReason(v4) != "" {
		return false // unreachable: gate drops these before the netstack
	}
	if !p.track() {
		return false
	}
	client := netip.AddrPortFrom(toAddr(id.RemoteAddress), id.RemotePort)
	dst := netip.AddrPortFrom(v4, id.LocalPort)
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		p.wg.Done()
		p.logFlow("udp", client, dst.String(), 0, 0, time.Now(), "error", errors.New(terr.String()))
		return true
	}
	if !p.admit(true) {
		// Dropped without an answer: returning false would make the netstack send an ICMPv6 port
		// unreachable, and the request's packet reference is released only by CreateEndpoint.
		ep.Close()
		p.wg.Done()
		p.logFlow("udp", client, dst.String(), 0, 0, time.Time{}, "cap_dropped", nil)
		return true
	}
	start := time.Now()
	p.noteAdmit("udp", client, dst)
	f := p.flows.add("udp", client, dst.String(), start)
	in := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer p.wg.Done()
		defer p.release(true)
		defer p.flows.remove(f)
		var up, down int64
		defer p.noteEnd(client.Addr(), dst.Addr(), &up, &down)
		ctx, cancel := context.WithTimeout(p.ctx, dialTimeout)
		out, err := p.dialer.DialContext(ctx, "udp4", dst.String())
		cancel()
		if err != nil {
			p.egress.note(false, err)
			_ = in.Close()
			p.logFlow("udp", client, dst.String(), 0, 0, start, "dial_failed", err)
			return
		}
		p.egress.note(true, nil)
		var result string
		up, down, result, err = p.splice(in, out, p.udpIdle, false, f)
		p.logFlow("udp", client, dst.String(), up, down, start, result, err)
	}()
	return true
}

// splice copies both ways until both directions end, an error, the idle timeout or Close. With
// halfClose (TCP) EOF on one side becomes CloseWrite on the other and the reverse direction
// keeps going; without it (UDP) the first direction to end closes both. result is ok, idle,
// shutdown or error.
func (p *Proxy) splice(in, out net.Conn, idle time.Duration, halfClose bool, f *liveFlow) (up, down int64, result string, err error) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			now := time.Now()
			_ = in.SetDeadline(now)
			_ = out.SetDeadline(now)
			_ = in.Close()
			_ = out.Close()
		})
	}
	w := watchIdle(p.ctx, idle, closeBoth)
	errc := make(chan error, 2)
	run := func(dst, src net.Conn, toIPv4 bool) {
		e := p.pump(dst, src, w, f, toIPv4, !halfClose)
		if e == nil && halfClose {
			closeWrite(dst)
		} else {
			closeBoth()
		}
		errc <- e
	}
	go run(out, in, true)
	go run(in, out, false)
	e1, e2 := <-errc, <-errc
	w.stop()
	closeBoth()
	up, down = f.to.Load(), f.from.Load()
	switch {
	case w.fired.Load():
		return up, down, "idle", nil
	case p.ctx.Err() != nil:
		return up, down, "shutdown", nil
	case e1 != nil:
		return up, down, "error", e1
	case e2 != nil:
		return up, down, "error", e2
	}
	return up, down, "ok", nil
}

// pump copies src to dst one Read at a time (one datagram for UDP); nil means src reached EOF.
// Payload bytes update the flow's atomics (and the idle watch) with no lock. The proxy-wide
// totals move only while metrics are enabled; history folds those totals off this path.
func (p *Proxy) pump(dst, src net.Conn, w *idleWatch, f *liveFlow, toIPv4, datagram bool) error {
	nbuf := tcpCopyBuf
	if datagram {
		// One byte past udpCopyBuf, so a datagram that does not fit is visible as n > udpCopyBuf.
		nbuf = udpCopyBuf + 1
	}
	buf := make([]byte, nbuf)
	for {
		k, err := readCopy(src, buf, datagram)
		if k > 0 {
			w.touch()
			f.touch()
			if _, werr := dst.Write(buf[:k]); werr != nil {
				return werr
			}
			n := int64(k)
			if toIPv4 {
				f.to.Add(n)
				p.ctr.add(&p.ctr.bytesTo, n)
			} else {
				f.from.Add(n)
				p.ctr.add(&p.ctr.bytesFrom, n)
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readCopy reads one chunk. For UDP, a datagram larger than udpCopyBuf is errUDPTruncated
// and no bytes. The pump buffer is one byte longer than udpCopyBuf: gonet.UDPConn.Read has
// no truncation flag and returns a short prefix with a nil error, so n > udpCopyBuf is that
// datagram. net.UDPConn reports the same case as MSG_TRUNC (also when buf is only udpCopyBuf).
func readCopy(src net.Conn, buf []byte, datagram bool) (int, error) {
	if !datagram {
		return src.Read(buf)
	}
	if c, ok := src.(*net.UDPConn); ok {
		n, _, flags, _, err := c.ReadMsgUDP(buf, nil)
		if flags&syscall.MSG_TRUNC != 0 || n > udpCopyBuf {
			return 0, errUDPTruncated
		}
		return n, err
	}
	n, err := src.Read(buf)
	if n > udpCopyBuf {
		return 0, errUDPTruncated
	}
	return n, err
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// idleWatch calls onIdle once no traffic was seen for timeout, or when ctx ends.
type idleWatch struct {
	base  time.Time
	last  atomic.Int64 // nanoseconds since base of the last byte in either direction
	fired atomic.Bool  // onIdle ran because of the timeout
	done  chan struct{}
	once  sync.Once
}

func watchIdle(ctx context.Context, timeout time.Duration, onIdle func()) *idleWatch {
	w := &idleWatch{base: time.Now(), done: make(chan struct{})}
	go func() {
		t := time.NewTimer(timeout)
		defer t.Stop()
		for {
			select {
			case <-w.done:
				return
			case <-ctx.Done():
				onIdle()
				return
			case <-t.C:
				since := time.Since(w.base) - time.Duration(w.last.Load())
				if since >= timeout {
					w.fired.Store(true)
					onIdle()
					return
				}
				t.Reset(timeout - since)
			}
		}
	}()
	return w
}

func (w *idleWatch) touch() { w.last.Store(int64(time.Since(w.base))) }

func (w *idleWatch) stop() { w.once.Do(func() { close(w.done) }) }
