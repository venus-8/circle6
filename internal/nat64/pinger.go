package nat64

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// icmpProtoV4 is the IANA protocol number of ICMP, for icmp.ParseMessage.
const icmpProtoV4 = 1

// SystemPinger sends ICMPv4 echo from the host: an unprivileged ICMP datagram socket ("udp4";
// darwin, and linux within net.ipv4.ping_group_range) or, failing that, a raw socket
// ("ip4:icmp", root or CAP_NET_RAW). One socket per echo; the reply is matched by source address,
// sequence number and payload, and on a raw socket also by identifier (linux datagram sockets
// rewrite it, so there it is not compared).
type SystemPinger struct {
	network string
	mark    uint32
}

// NewSystemPinger picks the first socket kind that opens; the error names both failures. mark
// non-zero sets SO_MARK on every echo socket as NewDialer does; a socket whose mark cannot be set
// does not open.
func NewSystemPinger(mark uint32) (*SystemPinger, error) {
	sp := &SystemPinger{network: "udp4", mark: mark}
	c, err1 := sp.listen(context.Background())
	if err1 == nil {
		_ = c.Close()
		return sp, nil
	}
	sp.network = "ip4:icmp"
	c, err2 := sp.listen(context.Background())
	if err2 == nil {
		_ = c.Close()
		return sp, nil
	}
	return nil, fmt.Errorf("no ICMPv4 socket: udp4: %v; ip4:icmp: %v", err1, err2)
}

// Network is the socket kind in use: "udp4" or "ip4:icmp".
func (sp *SystemPinger) Network() string { return sp.network }

// listen opens one echo socket: icmp.ListenPacket without a mark, listenMarked with one.
func (sp *SystemPinger) listen(ctx context.Context) (net.PacketConn, error) {
	if sp.mark != 0 {
		return listenMarked(ctx, sp.network, sp.mark)
	}
	c, err := icmp.ListenPacket(sp.network, "")
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Ping implements Pinger.
func (sp *SystemPinger) Ping(ctx context.Context, dst netip.Addr, id, seq uint16, payload []byte) error {
	if !dst.Is4() {
		return fmt.Errorf("ping %s: not an IPv4 address", dst)
	}
	c, err := sp.listen(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()

	req, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: int(id), Seq: int(seq), Data: payload}}).Marshal(nil)
	if err != nil {
		return err
	}
	var to net.Addr = &net.UDPAddr{IP: dst.AsSlice()}
	if sp.network != "udp4" {
		to = &net.IPAddr{IP: dst.AsSlice()}
	}
	if _, err := c.WriteTo(req, to); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		if fromAddr(from) != dst {
			continue
		}
		m, err := icmp.ParseMessage(icmpProtoV4, buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && echoMatches(sp.network, e, id, seq, payload) {
			return nil
		}
	}
}

// echoMatches reports whether e answers the request sent. A raw socket ("ip4:icmp") sees every
// echo reply of the host and keeps the identifier, so it must match too; a datagram socket
// ("udp4") only sees its own replies and linux rewrites the identifier, so it is not compared.
func echoMatches(network string, e *icmp.Echo, id, seq uint16, payload []byte) bool {
	return e.Seq == int(seq) && bytes.Equal(e.Data, payload) && (network == "udp4" || e.ID == int(id))
}

func fromAddr(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}
