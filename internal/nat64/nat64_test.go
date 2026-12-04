package nat64

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

var (
	wkp      = netip.MustParsePrefix("64:ff9b::/96")
	nsp      = netip.MustParsePrefix("2001:db8:64::/96")
	clientIP = netip.MustParseAddr("2001:db8::1")
	// nonGlobal are prefix suffixes for 127.0.0.1, 10.0.0.1 and 192.168.1.1.
	nonGlobal = []struct{ suffix, v4 string }{{"7f00:1", "127.0.0.1"}, {"a00:1", "10.0.0.1"}, {"c0a8:101", "192.168.1.1"}}
)

// --- fakes ---

// fakeDialer records every dial and connects tcp4/udp4 to echo servers on [::1].
type fakeDialer struct {
	mu        sync.Mutex
	calls     []string
	fail      map[string]error // by address
	tcpTarget string
	udpTarget string
}

func newFakeDialer(t *testing.T) *fakeDialer {
	t.Helper()
	return &fakeDialer{tcpTarget: tcpEchoServer(t), udpTarget: udpEchoServer(t), fail: map[string]error{}}
}

func (d *fakeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.calls = append(d.calls, network+" "+address)
	err := d.fail[address]
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	var nd net.Dialer
	switch network {
	case "tcp4":
		return nd.DialContext(ctx, "tcp6", d.tcpTarget)
	case "udp4":
		return nd.DialContext(ctx, "udp6", d.udpTarget)
	}
	return nil, fmt.Errorf("fake dialer: unexpected network %q", network)
}

func (d *fakeDialer) Calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

type ping struct {
	dst     netip.Addr
	id, seq uint16
	payload string
}

type fakePinger struct {
	mu    sync.Mutex
	calls []ping
	err   error
}

func (f *fakePinger) Ping(_ context.Context, dst netip.Addr, id, seq uint16, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ping{dst, id, seq, string(payload)})
	return f.err
}

func (f *fakePinger) Calls() []ping {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ping(nil), f.calls...)
}

// tcpEchoServer reads until EOF, then writes everything back and closes: the reply crosses the
// proxy only after the client's FIN, so it proves half-close in both directions.
func tcpEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				data, err := io.ReadAll(c)
				if err == nil {
					_, _ = c.Write(data)
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func udpEchoServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// --- harness ---

// newProxy returns a proxy on an in-memory endpoint (nep) and its debug log.
func newProxy(t *testing.T, prefix netip.Prefix, d Dialer, p Pinger) (*Proxy, *channel.Endpoint, *syncBuf) {
	t.Helper()
	return newProxyCfg(t, Config{Prefix: prefix, Dialer: d, Pinger: p})
}

// noOwnAddrs is the interface list of a host with no IPv4 address, so a test never depends on the
// machine it runs on. newProxyCfg uses it unless the test sets its own.
func noOwnAddrs() ([]net.Addr, error) { return nil, nil }

// newProxyCfg is newProxy with the rest of the Config given; a nil Log means the debug buffer.
func newProxyCfg(t *testing.T, cfg Config) (*Proxy, *channel.Endpoint, *syncBuf) {
	t.Helper()
	logs := &syncBuf{}
	nep := channel.New(256, MTU, "")
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	if cfg.InterfaceAddrs == nil {
		cfg.InterfaceAddrs = noOwnAddrs
	}
	px, err := New(nep, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(px.Close)
	return px, nep, logs
}

// newClient joins a client netstack ([2001:db8::1], route ::/0) to nep with two pumps.
func newClient(t *testing.T, nep *channel.Endpoint) *stack.Stack {
	t.Helper()
	cep := channel.New(256, MTU, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(1, cep); err != nil {
		t.Fatal(err)
	}
	addr := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom16(clientIP.As16()).WithPrefix()}
	if err := s.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); cross(ctx, cep, nep) }()
	go func() { defer wg.Done(); cross(ctx, nep, cep) }()
	t.Cleanup(func() { cancel(); wg.Wait(); s.Destroy() })
	return s
}

func cross(ctx context.Context, from, to *channel.Endpoint) {
	for {
		pkt := from.ReadContext(ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		inject(to, v.AsSlice())
		v.Release()
	}
}

func inject(ep *channel.Endpoint, b []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	ep.InjectInbound(header.IPv6ProtocolNumber, pkt)
	pkt.DecRef()
}

// readOut returns the next outbound packet of ep, or nil after wait.
func readOut(ep *channel.Endpoint, wait time.Duration) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	pkt := ep.ReadContext(ctx)
	if pkt == nil {
		return nil
	}
	v := pkt.ToView()
	pkt.DecRef()
	defer v.Release()
	return append([]byte(nil), v.AsSlice()...)
}

func full(a netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom16(a.Addr().As16()), Port: a.Port()}
}

func dialTCP(t *testing.T, s *stack.Stack, to string, wait time.Duration) (*gonet.TCPConn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return gonet.DialContextTCP(ctx, s, full(netip.MustParseAddrPort(to)), ipv6.ProtocolNumber)
}

func dialUDP(t *testing.T, s *stack.Stack, to string) *gonet.UDPConn {
	t.Helper()
	raddr := full(netip.MustParseAddrPort(to))
	c, err := gonet.DialUDP(s, nil, &raddr, ipv6.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// echoRequest builds an IPv6 packet with an ICMPv6 echo request.
func echoRequest(src, dst netip.Addr, id, seq uint16, payload []byte) []byte {
	s, d := tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16())
	b := echoReply(s, d, id, seq, payload)
	msg := header.ICMPv6(b[header.IPv6MinimumSize:])
	msg.SetType(header.ICMPv6EchoRequest)
	msg.SetChecksum(icmpv6Checksum(msg, s, d))
	return b
}

// udpPacket builds an IPv6 packet with a UDP datagram (valid checksum).
func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, header.IPv6MinimumSize+header.UDPMinimumSize+len(payload))
	s, d := tcpip.AddrFrom16(src.Addr().As16()), tcpip.AddrFrom16(dst.Addr().As16())
	header.IPv6(b).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.UDPMinimumSize + len(payload)),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           s,
		DstAddr:           d,
	})
	u := header.UDP(b[header.IPv6MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(header.UDPMinimumSize + len(payload))})
	copy(u.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, s, d, uint16(len(u)))
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return b
}

// waitLog waits for a log line holding every substring.
func waitLog(t *testing.T, logs *syncBuf, subs ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, line := range strings.Split(logs.String(), "\n") {
			ok := true
			for _, s := range subs {
				if !strings.Contains(line, s) {
					ok = false
					break
				}
			}
			if ok {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no log line with %q in:\n%s", subs, logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func tcpEcho(t *testing.T, s *stack.Stack, to, msg string) {
	t.Helper()
	conn, err := dialTCP(t, s, to, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", to, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != msg {
		t.Fatalf("echo via %s = %q, %v; want %q", to, got, err, msg)
	}
}

// --- tests ---

func TestTCPEchoHalfClose(t *testing.T) {
	d := newFakeDialer(t)
	_, nep, logs := newProxy(t, wkp, d, nil)
	c := newClient(t, nep)
	tcpEcho(t, c, "[64:ff9b::808:808]:7", "hello nat64")
	if calls := d.Calls(); len(calls) != 1 || calls[0] != "tcp4 8.8.8.8:7" {
		t.Errorf("dials = %q, want [tcp4 8.8.8.8:7]", calls)
	}
	waitLog(t, logs, "msg=flow", "proto=tcp", "client=[2001:db8::1]:", "dst=8.8.8.8:7", "bytes_up=11", "bytes_down=11", "result=ok")
}

func TestUDPEchoOneFlowThenIdle(t *testing.T) {
	d := newFakeDialer(t)
	px, nep, logs := newProxy(t, wkp, d, nil)
	px.udpIdle = 300 * time.Millisecond
	c := newClient(t, nep)
	conn := dialUDP(t, c, "[64:ff9b::808:808]:53")
	buf := make([]byte, 100)
	for _, msg := range []string{"one", "two"} {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("echo = %q, %v; want %q", buf[:n], err, msg)
		}
	}
	if calls := d.Calls(); len(calls) != 1 || calls[0] != "udp4 8.8.8.8:53" {
		t.Errorf("dials = %q, want one udp4 8.8.8.8:53 for both datagrams", calls)
	}
	waitLog(t, logs, "msg=flow", "proto=udp", "dst=8.8.8.8:53", "bytes_up=6", "bytes_down=6", "result=idle")
}

// A client datagram is one IPv6 packet (the gate drops fragments). udpCopyBuf has to hold the
// largest of those, or gonet.UDPConn.Read would return a short payload and a nil error.
func TestUDPCopyBufCoversLinkMTU(t *testing.T) {
	maxPayload := MTU - header.IPv6MinimumSize - header.UDPMinimumSize
	if udpCopyBuf < maxPayload {
		t.Fatalf("udpCopyBuf = %d, max client UDP payload = %d", udpCopyBuf, maxPayload)
	}
}

func TestReadCopyUDPTruncation(t *testing.T) {
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	c, err := net.Dial("udp6", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	uc := c.(*net.UDPConn)
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))

	small := []byte("abcd")
	if _, err := pc.WriteTo(small, c.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpCopyBuf)
	n, err := readCopy(uc, buf, true)
	if err != nil || n != len(small) || string(buf[:n]) != string(small) {
		t.Fatalf("small datagram = %d %q %v", n, buf[:n], err)
	}

	big := bytes.Repeat([]byte{'Z'}, udpCopyBuf+1)
	if _, err := pc.WriteTo(big, c.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	n, err = readCopy(uc, buf, true)
	if n != 0 || !errors.Is(err, errUDPTruncated) {
		t.Fatalf("oversized datagram = %d, %v; want 0, %v", n, err, errUDPTruncated)
	}
}

func TestUDPReplyLargerThanCopyBufIsNotForwarded(t *testing.T) {
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 64<<10)
		_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(bytes.Repeat([]byte{'Z'}, udpCopyBuf+1), from)
	}()
	_, nep, logs := newProxy(t, wkp, loopDialer{pc.LocalAddr().String()}, nil)
	conn := dialUDP(t, newClient(t, nep), "[64:ff9b::808:808]:53")
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, udpCopyBuf+64)
	n, rerr := conn.Read(buf)
	if n != 0 {
		t.Fatalf("client read %d bytes (%v); an oversized reply must not be forwarded", n, rerr)
	}
	waitLog(t, logs, "msg=flow", "proto=udp", "bytes_up=1", "bytes_down=0", "result=error")
}

type loopDialer struct{ addr string }

func (d loopDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	if network != "udp4" {
		return nil, fmt.Errorf("loop dialer: %s", network)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "udp6", d.addr)
}

func TestEchoThroughPinger(t *testing.T) {
	fp := &fakePinger{}
	_, nep, logs := newProxy(t, wkp, newFakeDialer(t), fp)
	dst := netip.MustParseAddr("64:ff9b::808:808")
	payload := []byte("circle6 echo payload 0123456789")
	inject(nep, echoRequest(clientIP, dst, 0x1234, 7, payload))
	b := readOut(nep, 5*time.Second)
	if b == nil {
		t.Fatal("no echo reply")
	}
	ip := header.IPv6(b)
	if !ip.IsValid(len(b)) || ip.NextHeader() != uint8(header.ICMPv6ProtocolNumber) {
		t.Fatalf("not an ICMPv6 packet: %x", b)
	}
	if toAddr(ip.SourceAddress()) != dst || toAddr(ip.DestinationAddress()) != clientIP {
		t.Errorf("reply %s -> %s", ip.SourceAddress(), ip.DestinationAddress())
	}
	msg := header.ICMPv6(ip.Payload())
	if msg.Type() != header.ICMPv6EchoReply || msg.Ident() != 0x1234 || msg.Sequence() != 7 || !bytes.Equal(msg.Payload(), payload) {
		t.Errorf("reply type=%d id=%#x seq=%d payload=%q", msg.Type(), msg.Ident(), msg.Sequence(), msg.Payload())
	}
	if got := icmpv6Checksum(msg, ip.SourceAddress(), ip.DestinationAddress()); got != msg.Checksum() {
		t.Errorf("checksum %#x, want %#x", msg.Checksum(), got)
	}
	want := ping{netip.MustParseAddr("8.8.8.8"), 0x1234, 7, string(payload)}
	if calls := fp.Calls(); len(calls) != 1 || calls[0] != want {
		t.Errorf("pings = %+v, want %+v", calls, want)
	}
	waitLog(t, logs, "msg=flow", "proto=icmp", "dst=8.8.8.8", "result=ok")
}

// An echo request behind an extension header (here an atomic fragment, RFC 6946) must not reach
// the netstack, whose ICMPv6 layer would answer it without an IPv4 echo.
func TestExtensionHeaderDropped(t *testing.T) {
	fp := &fakePinger{}
	_, nep, _ := newProxy(t, wkp, newFakeDialer(t), fp)
	req := echoRequest(clientIP, netip.MustParseAddr("64:ff9b::808:808"), 1, 1, []byte("frag"))
	frag := make([]byte, 0, len(req)+header.IPv6FragmentHeaderSize)
	frag = append(frag, req[:header.IPv6MinimumSize]...)
	frag = append(frag, uint8(header.ICMPv6ProtocolNumber), 0, 0, 0, 0, 0, 0, 1) // offset 0, M=0, id 1
	frag = append(frag, req[header.IPv6MinimumSize:]...)
	ip := header.IPv6(frag)
	ip.SetNextHeader(uint8(header.IPv6FragmentHeader))
	ip.SetPayloadLength(ip.PayloadLength() + header.IPv6FragmentHeaderSize)
	inject(nep, frag)
	if b := readOut(nep, 300*time.Millisecond); b != nil {
		t.Errorf("answered an echo behind a fragment header: %x", b)
	}
	if calls := fp.Calls(); len(calls) != 0 {
		t.Errorf("pinged: %+v", calls)
	}
}

func TestEchoNotAnsweredWhenPingFails(t *testing.T) {
	fp := &fakePinger{err: errors.New("fake: timeout")}
	_, nep, logs := newProxy(t, wkp, newFakeDialer(t), fp)
	inject(nep, echoRequest(clientIP, netip.MustParseAddr("64:ff9b::808:808"), 1, 1, []byte("x")))
	if b := readOut(nep, 300*time.Millisecond); b != nil {
		t.Fatalf("reply sent for a failed ping: %x", b)
	}
	waitLog(t, logs, "proto=icmp", "dst=8.8.8.8", "result=error", "fake: timeout")
}

func TestNonGlobalTCPAndUDPRefusedWithoutDial(t *testing.T) {
	d := newFakeDialer(t)
	_, nep, logs := newProxy(t, wkp, d, nil)
	c := newClient(t, nep)
	for _, ng := range nonGlobal {
		_, err := dialTCP(t, c, "[64:ff9b::"+ng.suffix+"]:80", 5*time.Second)
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("tcp to %s: err = %v, want connection refused (RST)", ng.v4, err)
		}
		waitLog(t, logs, "proto=tcp", "dst="+ng.v4+":80", "result=refused")

		conn := dialUDP(t, c, "[64:ff9b::"+ng.suffix+"]:53")
		if _, err := conn.Write([]byte("q")); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		var ne net.Error
		if _, err := conn.Read(make([]byte, 10)); !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("udp to %s: read err = %v, want a timeout (dropped, no ICMP error)", ng.v4, err)
		}
		waitLog(t, logs, "proto=udp", "dst="+ng.v4+":53", "result=refused")
	}
	if calls := d.Calls(); len(calls) != 0 {
		t.Errorf("dialed non-global destinations: %q", calls)
	}
}

func TestNonGlobalEchoDroppedWithoutPing(t *testing.T) {
	fp := &fakePinger{}
	_, nep, logs := newProxy(t, wkp, newFakeDialer(t), fp)
	for _, ng := range nonGlobal {
		inject(nep, echoRequest(clientIP, netip.MustParseAddr("64:ff9b::"+ng.suffix), 1, 1, []byte("x")))
		if b := readOut(nep, 300*time.Millisecond); b != nil {
			t.Errorf("echo to %s answered: %x", ng.v4, b)
		}
		waitLog(t, logs, "proto=icmp", "dst="+ng.v4, "result=refused")
	}
	if calls := fp.Calls(); len(calls) != 0 {
		t.Errorf("pinged non-global destinations: %+v", calls)
	}
}

func TestOutsidePrefixDropped(t *testing.T) {
	d := newFakeDialer(t)
	fp := &fakePinger{}
	_, nep, _ := newProxy(t, wkp, d, fp)
	outside := netip.MustParseAddr("2001:db8:1::808:808")
	inject(nep, udpPacket(netip.AddrPortFrom(clientIP, 40000), netip.AddrPortFrom(outside, 53), []byte("q")))
	inject(nep, echoRequest(clientIP, outside, 1, 1, []byte("x")))
	if b := readOut(nep, 300*time.Millisecond); b != nil {
		t.Errorf("answered a packet outside the prefix: %x", b)
	}

	_, nep2, _ := newProxy(t, wkp, d, fp)
	c := newClient(t, nep2)
	_, err := dialTCP(t, c, "[2001:db8:1::808:808]:80", 500*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("tcp outside the prefix: err = %v, want no answer (deadline)", err)
	}
	if calls := d.Calls(); len(calls) != 0 {
		t.Errorf("dialed: %q", calls)
	}
	if calls := fp.Calls(); len(calls) != 0 {
		t.Errorf("pinged: %+v", calls)
	}
}

func TestDialFailureIsRST(t *testing.T) {
	d := newFakeDialer(t)
	d.fail["9.9.9.9:443"] = errors.New("fake: no route")
	_, nep, logs := newProxy(t, wkp, d, nil)
	c := newClient(t, nep)
	_, err := dialTCP(t, c, "[64:ff9b::909:909]:443", 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("err = %v, want connection refused (RST)", err)
	}
	if calls := d.Calls(); len(calls) != 1 || calls[0] != "tcp4 9.9.9.9:443" {
		t.Errorf("dials = %q", calls)
	}
	waitLog(t, logs, "proto=tcp", "dst=9.9.9.9:443", "result=dial_failed", "fake: no route")
}

func TestNetworkSpecificPrefix(t *testing.T) {
	d := newFakeDialer(t)
	_, nep, logs := newProxy(t, nsp, d, nil)
	c := newClient(t, nep)
	tcpEcho(t, c, "[2001:db8:64::808:808]:7", "nsp")
	if calls := d.Calls(); len(calls) != 1 || calls[0] != "tcp4 8.8.8.8:7" {
		t.Errorf("dials = %q", calls)
	}
	// Non-global is refused under a network-specific prefix too.
	if _, err := dialTCP(t, c, "[2001:db8:64::a00:1]:80", 5*time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("non-global under the NSP: err = %v, want refused", err)
	}
	waitLog(t, logs, "proto=tcp", "dst=10.0.0.1:80", "result=refused")
	// The well-known prefix is outside this proxy's prefix.
	if _, err := dialTCP(t, c, "[64:ff9b::808:808]:7", 500*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("WKP with an NSP proxy: err = %v, want no answer", err)
	}
	if calls := d.Calls(); len(calls) != 1 {
		t.Errorf("dials = %q, want only the first", calls)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	nep := channel.New(1, MTU, "")
	for _, cfg := range []Config{
		{Prefix: netip.MustParsePrefix("64:ff9b::/64"), Dialer: &net.Dialer{}},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Dialer: &net.Dialer{}},
		{Prefix: wkp},
	} {
		if p, err := New(nep, cfg); err == nil {
			p.Close()
			t.Errorf("accepted %+v", cfg)
		}
	}
}

// fakeTUN is a tun.Device over channels; Read and Write insist on the darwin utun headroom.
type fakeTUN struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
	batch  int
}

func newFakeTUN(batch int) *fakeTUN {
	return &fakeTUN{in: make(chan []byte, 8), out: make(chan []byte, 8), closed: make(chan struct{}), batch: batch}
}

func (f *fakeTUN) File() *os.File { return nil }

func (f *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < 4 {
		return 0, io.ErrShortBuffer
	}
	select {
	case b := <-f.in:
		sizes[0] = copy(bufs[0][offset:], b)
		return 1, nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

func (f *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	if offset < 4 {
		return 0, io.ErrShortBuffer
	}
	for _, b := range bufs {
		select {
		case f.out <- append([]byte(nil), b[offset:]...):
		case <-f.closed:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (f *fakeTUN) MTU() (int, error)        { return MTU, nil }
func (f *fakeTUN) Name() (string, error)    { return "faketun0", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) BatchSize() int           { return f.batch }
func (f *fakeTUN) Close() error             { f.once.Do(func() { close(f.closed) }); return nil }
func (f *fakeTUN) send(b []byte)            { f.in <- b }
func (f *fakeTUN) recv(wait time.Duration) []byte {
	select {
	case b := <-f.out:
		return b
	case <-time.After(wait):
		return nil
	}
}

func TestTUNLinkPumpsBothWays(t *testing.T) {
	dev := newFakeTUN(2)
	link := NewTUNLink(dev, slog.New(slog.DiscardHandler))
	fp := &fakePinger{}
	px, err := New(link.Endpoint(), Config{Prefix: wkp, Dialer: &fakeDialer{}, Pinger: fp})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- link.Run(ctx) }()

	dev.send([]byte{0x45, 0, 0, 20}) // IPv4: dropped by the link
	dst := netip.MustParseAddr("64:ff9b::101:101")
	dev.send(echoRequest(clientIP, dst, 9, 3, []byte("tun")))
	b := dev.recv(5 * time.Second)
	if b == nil {
		t.Fatal("no reply written to the device")
	}
	ip := header.IPv6(b)
	msg := header.ICMPv6(ip.Payload())
	if toAddr(ip.SourceAddress()) != dst || msg.Type() != header.ICMPv6EchoReply || msg.Ident() != 9 || msg.Sequence() != 3 {
		t.Errorf("reply %x", b)
	}

	cancel()
	px.Close()
	_ = dev.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil after close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after close")
	}
}
