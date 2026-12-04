package nat64

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/nested"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// echoHopLimit is the hop limit of synthesized ICMPv6 echo replies.
const echoHopLimit = 64

// gate wraps the proxy's link endpoint and applies the policy to every inbound packet before the
// netstack sees it:
//   - not IPv6, destination outside the prefix, an extension header or a protocol other than
//     TCP, UDP, ICMPv6: dropped;
//   - embedded IPv4 not global (RFC 6052 section 3.1) or an address of this host: TCP passes
//     (handleTCP answers RST), everything else is dropped and logged as refused;
//   - ICMPv6 echo request: answered here through the Pinger (the netstack would otherwise answer
//     every address itself);
//   - ICMPv6 Packet Too Big with MTU at least 1280: goes to the netstack; every other ICMPv6
//     type, and a smaller MTU, is dropped;
//   - TCP and UDP go to the netstack.
type gate struct {
	nested.Endpoint
	p *Proxy
}

func newGate(child stack.LinkEndpoint, p *Proxy) *gate {
	g := &gate{p: p}
	g.Init(child, g)
	return g
}

// DeliverNetworkPacket implements stack.NetworkDispatcher for the child endpoint.
func (g *gate) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if proto != header.IPv6ProtocolNumber {
		return
	}
	h, ok := pkt.Data().PullUp(header.IPv6MinimumSize)
	if !ok {
		return
	}
	ip := header.IPv6(h)
	if header.IPVersion(h) != header.IPv6Version {
		return
	}
	src, dst := toAddr(ip.SourceAddress()), toAddr(ip.DestinationAddress())
	v4, in := g.p.target(dst)
	if !in {
		return
	}
	// Extension headers (fragments included) and other protocols are dropped, not parsed: past
	// the gate the netstack's ICMPv6 layer would answer an echo itself.
	next := tcpip.TransportProtocolNumber(ip.NextHeader())
	switch next {
	case header.TCPProtocolNumber, header.UDPProtocolNumber, header.ICMPv6ProtocolNumber:
	default:
		return
	}
	if reason := g.p.refuseReason(v4); reason != "" {
		if next == header.TCPProtocolNumber {
			g.Endpoint.DeliverNetworkPacket(proto, pkt)
			return
		}
		g.refused(pkt, next, src, v4, reason)
		return
	}
	if next == header.ICMPv6ProtocolNumber {
		// Only echo request and Packet Too Big (MTU at least the IPv6 minimum) are processed;
		// unsolicited errors and everything else from the WAN side never reach the netstack.
		const icmpHdr = header.IPv6MinimumSize + header.ICMPv6PacketTooBigMinimumSize
		b, ok := pkt.Data().PullUp(header.IPv6MinimumSize + 1)
		if !ok {
			return
		}
		switch header.ICMPv6Type(b[header.IPv6MinimumSize]) {
		case header.ICMPv6EchoRequest:
			v := pkt.ToView()
			g.p.echo(append([]byte(nil), v.AsSlice()...), v4)
			v.Release()
			return
		case header.ICMPv6PacketTooBig:
			b, ok := pkt.Data().PullUp(icmpHdr)
			if !ok || header.ICMPv6(b[header.IPv6MinimumSize:]).MTU() < header.IPv6MinimumMTU {
				return
			}
		default:
			return
		}
	}
	g.Endpoint.DeliverNetworkPacket(proto, pkt)
}

// refused counts and logs a dropped UDP or ICMPv6 packet to a refused IPv4 destination.
// The fast path (no error-window keys, no line) runs only while metrics are off and the
// flow line's level is disabled. Otherwise logFlow counts once and records the keys.
func (g *gate) refused(pkt *stack.PacketBuffer, next tcpip.TransportProtocolNumber, src, v4 netip.Addr, reason string) {
	if !g.p.ctr.enabled.Load() && !g.p.log.Enabled(context.Background(), g.p.flowLogLevel()) {
		g.p.count(&g.p.ctr.refused, 1, histRefused)
		return
	}
	proto, dst, client := "icmp", v4.String(), netip.AddrPortFrom(src, 0)
	if next == header.UDPProtocolNumber {
		proto = "udp"
		if b, ok := pkt.Data().PullUp(header.IPv6MinimumSize + header.UDPMinimumSize); ok {
			u := header.UDP(b[header.IPv6MinimumSize:])
			client = netip.AddrPortFrom(src, u.SourcePort())
			dst = netip.AddrPortFrom(v4, u.DestinationPort()).String()
		}
	}
	g.p.logFlow(proto, client, dst, 0, 0, time.Time{}, "refused", errors.New(reason))
}

// echo answers one ICMPv6 echo request (pkt: the whole IPv6 packet) after an IPv4 echo to v4.
// The reply keeps the request's identifier, sequence number and payload.
func (p *Proxy) echo(pkt []byte, v4 netip.Addr) {
	ip := header.IPv6(pkt)
	if !ip.IsValid(len(pkt)) {
		return
	}
	msg := header.ICMPv6(pkt[header.IPv6MinimumSize : header.IPv6MinimumSize+int(ip.PayloadLength())])
	if len(msg) < header.ICMPv6EchoMinimumSize || msg.Code() != 0 {
		return
	}
	src, dst := ip.SourceAddress(), ip.DestinationAddress()
	if icmpv6Checksum(msg, src, dst) != msg.Checksum() {
		return
	}
	if p.pinger == nil {
		return
	}
	select {
	case p.pingSem <- struct{}{}:
	default:
		return
	}
	if !p.track() {
		<-p.pingSem
		return
	}
	p.count(&p.ctr.pingsTotal, 1, histPing)
	id, seq := msg.Ident(), msg.Sequence()
	payload := append([]byte(nil), msg.Payload()...)
	client := netip.AddrPortFrom(toAddr(src), 0)
	p.noteEcho(client.Addr())
	go func() {
		defer func() { <-p.pingSem; p.wg.Done() }()
		start := time.Now()
		ctx, cancel := context.WithTimeout(p.ctx, pingTimeout)
		err := p.pinger.Ping(ctx, v4, id, seq, payload)
		cancel()
		if err != nil {
			p.count(&p.ctr.pingsFailed, 1, -1)
			p.logFlow("icmp", client, v4.String(), int64(len(payload)), 0, start, "error", err)
			return
		}
		p.gate.writeOut(echoReply(dst, src, id, seq, payload))
		p.logFlow("icmp", client, v4.String(), int64(len(payload)), int64(len(payload)), start, "ok", nil)
	}()
}

// echoReply builds an IPv6 packet carrying an ICMPv6 echo reply from src to dst.
func echoReply(src, dst tcpip.Address, id, seq uint16, payload []byte) []byte {
	b := make([]byte, header.IPv6MinimumSize+header.ICMPv6EchoMinimumSize+len(payload))
	header.IPv6(b).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.ICMPv6EchoMinimumSize + len(payload)),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          echoHopLimit,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	msg := header.ICMPv6(b[header.IPv6MinimumSize:])
	msg.SetType(header.ICMPv6EchoReply)
	msg.SetCode(0)
	msg.SetIdent(id)
	msg.SetSequence(seq)
	copy(msg[header.ICMPv6EchoMinimumSize:], payload)
	msg.SetChecksum(icmpv6Checksum(msg, src, dst))
	return b
}

func icmpv6Checksum(msg header.ICMPv6, src, dst tcpip.Address) uint16 {
	body := msg[header.ICMPv6EchoMinimumSize:]
	return header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      msg[:header.ICMPv6EchoMinimumSize],
		Src:         src,
		Dst:         dst,
		PayloadCsum: checksum.Checksum(body, 0),
		PayloadLen:  len(body),
	})
}

// writeOut sends a raw IPv6 packet out through the child endpoint, bypassing the netstack.
func (g *gate) writeOut(b []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
	var l stack.PacketBufferList
	l.PushBack(pkt)
	_, _ = g.WritePackets(l)
	l.DecRef()
}
