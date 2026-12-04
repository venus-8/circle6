//go:build live

// Live checks through the real egress: a NAT64 proxy on an in-memory link with net.Dialer and
// the system pinger. Needs IPv4 internet, no root, no TUN. Run only when a brief spells it out:
// go test -tags live -race -count=1 -run '^TestLive' ./internal/nat64/

package nat64

import (
	"bufio"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func TestLiveTCP(t *testing.T) {
	_, nep, logs := newProxy(t, wkp, &net.Dialer{}, nil)
	c := newClient(t, nep)
	conn, err := dialTCP(t, c, "[64:ff9b::101:101]:80", 30*time.Second)
	if err != nil {
		t.Fatalf("dial [64:ff9b::101:101]:80: %v\n%s", err, logs.String())
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte("HEAD / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1") {
		t.Fatalf("status line %q, %v", line, err)
	}
	t.Logf("status line: %s", strings.TrimSpace(line))
}

func TestLivePing(t *testing.T) {
	sp, err := NewSystemPinger(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("icmp socket: %s", sp.Network())
	_, nep, logs := newProxy(t, wkp, &net.Dialer{}, sp)
	dst := netip.MustParseAddr("64:ff9b::101:101")
	inject(nep, echoRequest(clientIP, dst, 0x6464, 1, []byte("circle6 live ping")))
	b := readOut(nep, 10*time.Second)
	if b == nil {
		t.Fatalf("no echo reply from %s\n%s", dst, logs.String())
	}
	msg := header.ICMPv6(header.IPv6(b).Payload())
	if msg.Type() != header.ICMPv6EchoReply || msg.Sequence() != 1 {
		t.Fatalf("reply type=%d seq=%d", msg.Type(), msg.Sequence())
	}
	t.Logf("echo reply from %s", toAddr(header.IPv6(b).SourceAddress()))
}
