package nat64

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

// --- helpers ---

// ifaceList is an InterfaceAddrs returning the given IPv4 addresses (and a loopback IPv6 one).
func ifaceList(ips ...string) func() ([]net.Addr, error) {
	return func() ([]net.Addr, error) {
		as := []net.Addr{&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)}}
		for _, ip := range ips {
			as = append(as, &net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(24, 32)})
		}
		return as, nil
	}
}

// waitStats polls the counters until cond holds.
func waitStats(t *testing.T, px *Proxy, what string, cond func(Stats) bool) Stats {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := px.Stats()
		if cond(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats never reached %s: %+v", what, s)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// icmpv6Packet builds an IPv6 packet carrying an ICMPv6 message of the given type with an 8-byte
// header (the MTU field of Packet Too Big) and a 48-byte body, checksum valid.
func icmpv6Packet(src, dst netip.Addr, typ header.ICMPv6Type, mtu uint32) []byte {
	s, d := tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16())
	b := echoReply(s, d, 0, 0, make([]byte, 48))
	msg := header.ICMPv6(b[header.IPv6MinimumSize:])
	msg.SetType(typ)
	msg.SetMTU(mtu)
	msg.SetChecksum(0)
	msg.SetChecksum(icmpv6Checksum(msg, s, d))
	return b
}

// --- own address ---

func TestOwnAddressRefused(t *testing.T) {
	d := newFakeDialer(t)
	fp := &fakePinger{}
	px, nep, logs := newProxyCfg(t, Config{Prefix: wkp, Dialer: d, Pinger: fp, InterfaceAddrs: ifaceList("8.8.8.8")})
	c := newClient(t, nep)

	if _, err := dialTCP(t, c, "[64:ff9b::808:808]:80", 5*time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("tcp to the host's own address: err = %v, want connection refused (RST)", err)
	}
	waitLog(t, logs, "proto=tcp", "dst=8.8.8.8:80", "result=refused", "reason=own_address")

	conn := dialUDP(t, c, "[64:ff9b::808:808]:53")
	if _, err := conn.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var ne net.Error
	if _, err := conn.Read(make([]byte, 10)); !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("udp to the host's own address: read err = %v, want a timeout (dropped)", err)
	}
	waitLog(t, logs, "proto=udp", "dst=8.8.8.8:53", "result=refused", "reason=own_address")

	inject(nep, echoRequest(clientIP, netip.MustParseAddr("64:ff9b::808:808"), 1, 1, []byte("x")))
	if b := readOut(nep, 300*time.Millisecond); b != nil {
		t.Errorf("echo to the host's own address answered: %x", b)
	}
	waitLog(t, logs, "proto=icmp", "dst=8.8.8.8", "result=refused", "reason=own_address")

	if calls := d.Calls(); len(calls) != 0 {
		t.Errorf("dialed the host's own address: %q", calls)
	}
	if calls := fp.Calls(); len(calls) != 0 {
		t.Errorf("pinged the host's own address: %+v", calls)
	}
	// Any other global address still passes.
	tcpEcho(t, c, "[64:ff9b::909:909]:7", "other")
	if calls := d.Calls(); len(calls) != 1 || calls[0] != "tcp4 9.9.9.9:7" {
		t.Errorf("dials = %q, want only 9.9.9.9", calls)
	}
	_ = px
}

func TestOwnAddressRefresh(t *testing.T) {
	var mu sync.Mutex
	list, fail := ifaceList(), error(nil)
	addrs := func() ([]net.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		if fail != nil {
			return nil, fail
		}
		return list()
	}
	set := func(l func() ([]net.Addr, error), err error) {
		mu.Lock()
		list, fail = l, err
		mu.Unlock()
	}
	d := newFakeDialer(t)
	_, nep, logs := newProxyCfg(t, Config{Prefix: wkp, Dialer: d, InterfaceAddrs: addrs, OwnAddrInterval: 20 * time.Millisecond})
	c := newClient(t, nep)
	tcpEcho(t, c, "[64:ff9b::808:808]:7", "before")

	// The interface gets 8.8.8.8: refused once the refresher has seen it.
	set(ifaceList("8.8.8.8"), nil)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := dialTCP(t, c, "[64:ff9b::808:808]:7", 2*time.Second)
		if err != nil && strings.Contains(err.Error(), "refused") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a new own address was never refused, last err = %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A failing interface read keeps the previous list and warns once.
	set(nil, errors.New("fake: netlink down"))
	waitLog(t, logs, "level=WARN", "own address refresh failed", "fake: netlink down")
	time.Sleep(100 * time.Millisecond)
	if _, err := dialTCP(t, c, "[64:ff9b::808:808]:7", 2*time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("own address allowed after a failed refresh: err = %v", err)
	}
	if n := strings.Count(logs.String(), "own address refresh failed"); n != 1 {
		t.Errorf("failed refresh warned %d times, want once per streak", n)
	}
	// The address leaves the interface: allowed again.
	set(ifaceList(), nil)
	waitLog(t, logs, "own address refresh recovered")
	tcpEcho(t, c, "[64:ff9b::808:808]:7", "after")
}

// --- flow cap ---

func TestFlowCapTCP(t *testing.T) {
	d := newFakeDialer(t)
	px, nep, logs := newProxyCfg(t, Config{Prefix: wkp, Dialer: d, MaxFlows: 1})
	px.SetMetrics(true)
	c := newClient(t, nep)

	first, err := dialTCP(t, c, "[64:ff9b::808:808]:7", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitStats(t, px, "one live tcp flow", func(s Stats) bool { return s.FlowsTCPLive == 1 })

	if _, err := dialTCP(t, c, "[64:ff9b::909:909]:7", 5*time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("tcp flow over the cap: err = %v, want connection refused (RST)", err)
	}
	if calls := d.Calls(); len(calls) != 1 {
		t.Errorf("dials = %q, want only the first flow's", calls)
	}
	waitLog(t, logs, "proto=tcp", "dst=9.9.9.9:7", "result=cap_dropped")
	rep := px.ErrorReport()
	if len(rep.Types) != 1 || rep.Types[0].Type != "cap_dropped" || rep.Types[0].Count != 1 || rep.FailedTotal != 1 {
		t.Errorf("errors after the cap drop: %+v", rep)
	}
	if s := px.Stats(); s.FlowsCapDroppedTotal != 1 || s.FlowsTCPLive != 1 || s.FlowsMax != 1 {
		t.Errorf("stats after the drop: %+v", s)
	}

	// The slot comes back when the flow ends.
	_ = first.Close()
	waitStats(t, px, "no live flow", func(s Stats) bool { return s.FlowsTCPLive == 0 })
	tcpEcho(t, c, "[64:ff9b::909:909]:7", "again")
}

func TestFlowCapUDPAndShared(t *testing.T) {
	d := newFakeDialer(t)
	px, nep, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: d, MaxFlows: 1})
	px.SetMetrics(true)
	c := newClient(t, nep)

	first := dialUDP(t, c, "[64:ff9b::808:808]:53")
	buf := make([]byte, 100)
	_ = first.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := first.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if n, err := first.Read(buf); err != nil || string(buf[:n]) != "one" {
		t.Fatalf("first udp flow: %q, %v", buf[:n], err)
	}
	waitStats(t, px, "one live udp flow", func(s Stats) bool { return s.FlowsUDPLive == 1 })

	// A second UDP flow is dropped without an answer (no ICMP error either).
	second := dialUDP(t, c, "[64:ff9b::909:909]:53")
	if _, err := second.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	_ = second.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	var ne net.Error
	if _, err := second.Read(buf); !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("udp flow over the cap: read err = %v, want a timeout (dropped silently)", err)
	}
	// The cap counts TCP and UDP together.
	if _, err := dialTCP(t, c, "[64:ff9b::909:909]:7", 5*time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("tcp flow while a udp flow holds the cap: err = %v, want refused", err)
	}
	if calls := d.Calls(); len(calls) != 1 {
		t.Errorf("dials = %q, want only the first flow's", calls)
	}
	s := waitStats(t, px, "two cap drops", func(s Stats) bool { return s.FlowsCapDroppedTotal == 2 })
	if s.FlowsUDPLive != 1 || s.FlowsTCPLive != 0 {
		t.Errorf("live gauges after the drops: %+v", s)
	}
}

func TestFlowCapZeroMeansNoCap(t *testing.T) {
	d := newFakeDialer(t)
	px, nep, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: d, MaxFlows: 0})
	c := newClient(t, nep)
	for range 3 {
		conn, err := dialTCP(t, c, "[64:ff9b::808:808]:7", 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
	}
	s := waitStats(t, px, "three live flows", func(s Stats) bool { return s.FlowsTCPLive == 3 })
	if s.FlowsMax != 0 || s.FlowsCapDroppedTotal != 0 {
		t.Errorf("stats: %+v", s)
	}
}

func TestNewRejectsNegativeMaxFlows(t *testing.T) {
	if p, err := New(channel.New(1, MTU, ""), Config{Prefix: wkp, Dialer: &fakeDialer{}, MaxFlows: -1}); err == nil {
		p.Close()
		t.Error("accepted MaxFlows -1")
	}
}

// --- counters ---

func TestCountersOnlyWhileEnabled(t *testing.T) {
	d := newFakeDialer(t)
	d.fail["7.7.7.7:7"] = errors.New("fake: no route")
	fp := &fakePinger{}
	// A discarding logger: the counts must not depend on the debug log being on.
	px, nep, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: d, Pinger: fp, MaxFlows: 8, Log: slog.New(slog.DiscardHandler)})
	c := newClient(t, nep)

	// Off (the default): flows run, only the live gauges move, totals stay zero.
	hold, err := dialTCP(t, c, "[64:ff9b::808:808]:7", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitStats(t, px, "one live flow", func(s Stats) bool { return s.FlowsTCPLive == 1 })
	_ = hold.Close()
	tcpEcho(t, c, "[64:ff9b::808:808]:7", "off")
	waitStats(t, px, "no live flow", func(s Stats) bool { return s.FlowsTCPLive == 0 })
	if s := px.Stats(); s != (Stats{FlowsMax: 8}) {
		t.Fatalf("totals counted while disabled: %+v", s)
	}

	px.SetMetrics(true)
	tcpEcho(t, c, "[64:ff9b::808:808]:7", "abcde") // 5 bytes each way
	if _, err := dialTCP(t, c, "[64:ff9b::707:707]:7", 5*time.Second); err == nil {
		t.Error("dial to 7.7.7.7 should fail")
	}
	if _, err := dialTCP(t, c, "[64:ff9b::a00:1]:80", 5*time.Second); err == nil {
		t.Error("non-global tcp should be refused")
	}
	conn := dialUDP(t, c, "[64:ff9b::808:808]:53")
	_, _ = conn.Write([]byte("xy")) // 2 bytes each way
	buf := make([]byte, 10)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conn.Read(buf); err != nil || n != 2 {
		t.Fatalf("udp echo: %d, %v", n, err)
	}
	// A refused UDP datagram counts without the debug log (the gate path).
	refused := dialUDP(t, c, "[64:ff9b::a00:1]:53")
	_, _ = refused.Write([]byte("q"))
	inject(nep, echoRequest(clientIP, netip.MustParseAddr("64:ff9b::808:808"), 1, 1, []byte("ok")))
	waitStats(t, px, "one finished ping", func(s Stats) bool { return s.PingsTotal == 1 && s.PingsInFlight == 0 })
	fp.mu.Lock()
	fp.err = errors.New("fake: timeout")
	fp.mu.Unlock()
	inject(nep, echoRequest(clientIP, netip.MustParseAddr("64:ff9b::808:808"), 2, 2, []byte("lost")))

	s := waitStats(t, px, "all counters", func(s Stats) bool {
		return s.FlowsTCPTotal == 2 && s.FlowsUDPTotal == 1 && s.FlowsRefusedTotal == 2 && s.FlowsDialFailedTotal == 1 &&
			s.BytesToIPv4Total == 7 && s.BytesFromIPv4Total == 7 && s.PingsTotal == 2 && s.PingsFailedTotal == 1 && s.PingsInFlight == 0
	})
	if s.FlowsCapDroppedTotal != 0 || s.PingsInFlight != 0 {
		t.Errorf("stats: %+v", s)
	}

	px.SetMetrics(false)
	if s := px.Stats(); s.FlowsTCPTotal != 0 || s.BytesToIPv4Total != 0 || s.PingsTotal != 0 || s.FlowsRefusedTotal != 0 {
		t.Errorf("disable did not zero the totals: %+v", s)
	}
}

// --- ICMPv6 filter ---

func TestICMPv6FilterOnlyEchoAndPacketTooBig(t *testing.T) {
	px, nep, _ := newProxy(t, wkp, newFakeDialer(t), &fakePinger{})
	dst := netip.MustParseAddr("64:ff9b::808:808")
	icmpStats := px.stack.Stats().ICMP.V6.PacketsReceived

	inject(nep, icmpv6Packet(clientIP, dst, header.ICMPv6PacketTooBig, 1279)) // below the IPv6 minimum
	inject(nep, icmpv6Packet(clientIP, dst, header.ICMPv6DstUnreachable, 0))  // unsolicited error
	inject(nep, icmpv6Packet(clientIP, dst, header.ICMPv6TimeExceeded, 0))    // unsolicited error
	inject(nep, icmpv6Packet(clientIP, dst, header.ICMPv6NeighborSolicit, 0)) // not for this link
	inject(nep, icmpv6Packet(clientIP, dst, header.ICMPv6PacketTooBig, 1280)) // delivered
	inject(nep, icmpv6Packet(clientIP, dst, header.ICMPv6PacketTooBig, 1500)) // delivered
	deadline := time.Now().Add(5 * time.Second)
	for icmpStats.PacketTooBig.Value() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("Packet Too Big with MTU >= 1280 never reached the netstack (got %d)", icmpStats.PacketTooBig.Value())
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := icmpStats.PacketTooBig.Value(); got != 2 {
		t.Errorf("Packet Too Big seen by the netstack = %d, want 2 (MTU 1280 and 1500; 1279 dropped)", got)
	}
	if got := icmpStats.DstUnreachable.Value(); got != 0 {
		t.Errorf("destination unreachable reached the netstack: %d", got)
	}
	if got := icmpStats.TimeExceeded.Value(); got != 0 {
		t.Errorf("time exceeded reached the netstack: %d", got)
	}
	if got := icmpStats.NeighborSolicit.Value(); got != 0 {
		t.Errorf("neighbor solicitation reached the netstack: %d", got)
	}
	// A Packet Too Big too short to carry its MTU field is dropped too.
	short := icmpv6Packet(clientIP, dst, header.ICMPv6PacketTooBig, 1500)[:header.IPv6MinimumSize+4]
	header.IPv6(short).SetPayloadLength(4)
	inject(nep, short)
	time.Sleep(100 * time.Millisecond)
	if got := icmpStats.PacketTooBig.Value(); got != 2 {
		t.Errorf("short Packet Too Big reached the netstack: %d", got)
	}
}

// --- raw ICMP echo identifier ---

func TestEchoMatchesIdentifierOnRawSocketOnly(t *testing.T) {
	e := &icmp.Echo{ID: 0x2222, Seq: 5, Data: []byte("p")}
	for _, c := range []struct {
		network string
		want    bool
	}{
		{"ip4:icmp", false}, // another process's echo with the same seq and payload
		{"udp4", true},      // linux rewrites the identifier on datagram sockets
	} {
		if got := echoMatches(c.network, e, 0x1111, 5, []byte("p")); got != c.want {
			t.Errorf("%s: foreign identifier matched = %v, want %v", c.network, got, c.want)
		}
	}
	if !echoMatches("ip4:icmp", e, 0x2222, 5, []byte("p")) {
		t.Error("raw socket: own identifier not matched")
	}
	if echoMatches("ip4:icmp", e, 0x2222, 6, []byte("p")) || echoMatches("ip4:icmp", e, 0x2222, 5, []byte("q")) {
		t.Error("raw socket: wrong sequence or payload matched")
	}
}

// --- TUN: GRO overflow and write failures ---

// scriptTUN is a fakeTUN whose first Read returns the scripted packets and error, and whose Write
// can fail.
type scriptTUN struct {
	*fakeTUN
	first    [][]byte
	firstErr error
	once     sync.Once
	writeErr error
	writes   atomic.Int64
}

func (s *scriptTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var n int
	var err error
	scripted := false
	s.once.Do(func() {
		scripted = true
		for i, b := range s.first {
			sizes[i] = copy(bufs[i][offset:], b)
		}
		// wireguard-go: the index of the last filled buffer, not the count, with ErrTooManySegments.
		n, err = len(s.first), s.firstErr
		if err != nil {
			n--
		}
	})
	if scripted {
		return n, err
	}
	return s.fakeTUN.Read(bufs, sizes, offset)
}

func (s *scriptTUN) Write(bufs [][]byte, offset int) (int, error) {
	s.writes.Add(1)
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return s.fakeTUN.Write(bufs, offset)
}

func TestGROOverflowInjectsEveryFilledBuffer(t *testing.T) {
	dst := netip.MustParseAddr("64:ff9b::101:101")
	dev := &scriptTUN{
		fakeTUN:  newFakeTUN(2),
		first:    [][]byte{echoRequest(clientIP, dst, 1, 1, []byte("a")), echoRequest(clientIP, dst, 2, 2, []byte("b"))},
		firstErr: tun.ErrTooManySegments,
	}
	logs := &syncBuf{}
	link := NewTUNLink(dev, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	px, err := New(link.Endpoint(), Config{Prefix: wkp, Dialer: &fakeDialer{}, Pinger: &fakePinger{}, InterfaceAddrs: noOwnAddrs})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- link.Run(t.Context()) }()
	t.Cleanup(func() {
		px.Close()
		_ = dev.Close()
		<-done
	})

	seen := map[uint16]bool{}
	for range 2 {
		b := dev.recv(5 * time.Second)
		if b == nil {
			break
		}
		seen[header.ICMPv6(header.IPv6(b).Payload()).Ident()] = true
	}
	if !seen[1] || !seen[2] {
		t.Errorf("echo replies for ids %v, want both 1 and 2: the last segment of an overflowed read was lost", seen)
	}
	waitLog(t, logs, "level=WARN", "segmentation overflowed", "injected=2")
}

func TestTUNWriteFailureWarnsRateLimited(t *testing.T) {
	dev := &scriptTUN{fakeTUN: newFakeTUN(1), first: [][]byte{{0x45}}, writeErr: errors.New("fake: write failed")}
	logs := &syncBuf{}
	link := NewTUNLink(dev, slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	px, err := New(link.Endpoint(), Config{Prefix: wkp, Dialer: &fakeDialer{}, Pinger: &fakePinger{}, InterfaceAddrs: noOwnAddrs})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- link.Run(t.Context()) }()
	t.Cleanup(func() {
		px.Close()
		_ = dev.Close()
		<-done
	})

	dst := netip.MustParseAddr("64:ff9b::101:101")
	dev.send(echoRequest(clientIP, dst, 1, 1, []byte("a")))
	dev.send(echoRequest(clientIP, dst, 2, 2, []byte("b")))
	deadline := time.Now().Add(5 * time.Second)
	for dev.writes.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d device writes attempted", dev.writes.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitLog(t, logs, "level=WARN", "tun write failed", "fake: write failed")
	if n := strings.Count(logs.String(), "tun write failed"); n != 1 {
		t.Errorf("%d warnings for failing writes in a burst, want 1 (rate-limited)", n)
	}
}
