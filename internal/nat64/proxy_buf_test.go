package nat64

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Issue #211 done-criterion 2: NewForwarder window 32 KiB and TCP buffer
// ranges min 4 KiB, default 32 KiB, max 64 KiB. rcvWnd 0 keeps gVisor's default.
func TestIssue211TCPWindow(t *testing.T) {
	px, _, _ := newProxy(t, wkp, &fakeDialer{}, nil)
	var recv tcpip.TCPReceiveBufferSizeRangeOption
	var send tcpip.TCPSendBufferSizeRangeOption
	if err := px.stack.TransportProtocolOption(tcp.ProtocolNumber, &recv); err != nil {
		t.Fatal(err)
	}
	if err := px.stack.TransportProtocolOption(tcp.ProtocolNumber, &send); err != nil {
		t.Fatal(err)
	}
	const wantMin, wantDef, wantMax = 4 << 10, 32 << 10, 64 << 10
	if recv.Min != wantMin || recv.Default != wantDef || recv.Max != wantMax ||
		send.Min != wantMin || send.Default != wantDef || send.Max != wantMax {
		t.Fatalf("TCP buffer range recv=%d/%d/%d send=%d/%d/%d, want %d/%d/%d",
			recv.Min, recv.Default, recv.Max, send.Min, send.Default, send.Max, wantMin, wantDef, wantMax)
	}
}

// newClientMTU is newClient with an explicit link MTU so a datagram can exceed udpCopyBuf.
func newClientMTU(t *testing.T, nep *channel.Endpoint, mtu uint32) *stack.Stack {
	t.Helper()
	cep := channel.New(256, mtu, "")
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

// A client datagram bigger than udpCopyBuf must fail the flow, not be written short.
// The link MTU here is above that buffer; production MTU is 1500.
func TestGonetUDPAboveCopyBuf(t *testing.T) {
	const link = 16 << 10
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	got := make(chan int, 1)
	go func() {
		buf := make([]byte, 64<<10)
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		if n, _, rerr := pc.ReadFrom(buf); rerr == nil {
			got <- n
		}
	}()
	logs := &syncBuf{}
	nep := channel.New(256, link, "")
	px, err := New(nep, Config{
		Prefix: wkp, Dialer: loopDialer{pc.LocalAddr().String()}, InterfaceAddrs: noOwnAddrs,
		Log: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(px.Close)
	conn := dialUDP(t, newClientMTU(t, nep, link), "[64:ff9b::808:808]:53")
	payload := bytes.Repeat([]byte{'A'}, udpCopyBuf+1)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	select {
	case n := <-got:
		t.Fatalf("egress got %d of %d; oversized client UDP was forwarded", n, len(payload))
	case <-time.After(1500 * time.Millisecond):
		if !strings.Contains(logs.String(), "result=error") {
			t.Fatalf("no short write and no result=error; log:\n%s", logs.String())
		}
	}
}
