package nat64

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func testPrefix() netip.Prefix { return netip.MustParsePrefix("64:ff9b::/96") }

func testPool() netip.Addr { return netip.MustParseAddr("192.0.2.1") }

func testClient() netip.Addr { return netip.MustParseAddr("2001:db8::10") }

func testDst() netip.Addr { return netip.MustParseAddr("1.1.1.1") }

func testDst2() netip.Addr { return netip.MustParseAddr("8.8.8.8") }

func embedDst(v4 netip.Addr) netip.Addr {
	b := testPrefix().Addr().As16()
	v := v4.As4()
	copy(b[12:], v[:])
	return netip.AddrFrom16(b)
}

func newTR(t *testing.T, max int) *Translator {
	t.Helper()
	tr, err := NewTranslator(TranslateConfig{
		Prefix:   testPrefix(),
		PoolFrom: testPool(),
		PoolTo:   testPool(),
		MaxFlows: max,
		InterfaceAddrs: func() ([]net.Addr, error) {
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func do(t *testing.T, tr *Translator, pkt []byte) []byte {
	t.Helper()
	out := make([]byte, 2048)
	n := tr.translate(pkt, out)
	if n == 0 {
		return nil
	}
	return append([]byte(nil), out[:n]...)
}

func tcpPkt(src, dst netip.Addr, sport, dport uint16, flags header.TCPFlags, seq uint32, mss int) []byte {
	opt := 0
	if mss >= 0 {
		opt = 4
	}
	tlen := header.TCPMinimumSize + opt
	var pkt []byte
	var seg []byte
	if src.Is4() {
		pkt = make([]byte, header.IPv4MinimumSize+tlen)
		seg = pkt[header.IPv4MinimumSize:]
	} else {
		pkt = make([]byte, header.IPv6MinimumSize+tlen)
		seg = pkt[header.IPv6MinimumSize:]
	}
	tcp := header.TCP(seg)
	tcp.Encode(&header.TCPFields{
		SrcPort: sport, DstPort: dport, SeqNum: seq,
		DataOffset: uint8(tlen), Flags: flags, WindowSize: 65535,
	})
	if mss >= 0 {
		o := tcp.Options()
		o[0] = header.TCPOptionMSS
		o[1] = header.TCPOptionMSSLength
		binary.BigEndian.PutUint16(o[2:], uint16(mss))
	}
	if src.Is4() {
		transportSum(header.TCPProtocolNumber, tcpip.AddrFrom4(src.As4()), tcpip.AddrFrom4(dst.As4()), seg)
		finishV4(pkt, src, dst, xTCP, 64, 1, tlen)
		return pkt
	}
	transportSum(header.TCPProtocolNumber, tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16()), seg)
	finishV6(pkt, src, dst, xTCP, 64, tlen)
	return pkt
}

func udpPkt(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	tlen := header.UDPMinimumSize + len(payload)
	var pkt, seg []byte
	if src.Is4() {
		pkt = make([]byte, header.IPv4MinimumSize+tlen)
		seg = pkt[header.IPv4MinimumSize:]
	} else {
		pkt = make([]byte, header.IPv6MinimumSize+tlen)
		seg = pkt[header.IPv6MinimumSize:]
	}
	binary.BigEndian.PutUint16(seg[0:2], sport)
	binary.BigEndian.PutUint16(seg[2:4], dport)
	binary.BigEndian.PutUint16(seg[4:6], uint16(tlen))
	copy(seg[header.UDPMinimumSize:], payload)
	if src.Is4() {
		transportSum(header.UDPProtocolNumber, tcpip.AddrFrom4(src.As4()), tcpip.AddrFrom4(dst.As4()), seg)
		finishV4(pkt, src, dst, xUDP, 64, 1, tlen)
		return pkt
	}
	transportSum(header.UDPProtocolNumber, tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16()), seg)
	finishV6(pkt, src, dst, xUDP, 64, tlen)
	return pkt
}

func echoPkt(src, dst netip.Addr, typ byte, id, seq uint16, payload []byte) []byte {
	tlen := header.ICMPv6MinimumSize + len(payload)
	var pkt, seg []byte
	if src.Is4() {
		pkt = make([]byte, header.IPv4MinimumSize+tlen)
		seg = pkt[header.IPv4MinimumSize:]
	} else {
		pkt = make([]byte, header.IPv6MinimumSize+tlen)
		seg = pkt[header.IPv6MinimumSize:]
	}
	seg[0] = typ
	binary.BigEndian.PutUint16(seg[4:6], id)
	binary.BigEndian.PutUint16(seg[6:8], seq)
	copy(seg[8:], payload)
	if src.Is4() {
		icmp4Sum(seg)
		finishV4(pkt, src, dst, xICMP, 64, 1, tlen)
		return pkt
	}
	icmp6Sum(seg, src, dst)
	finishV6(pkt, src, dst, uint8(header.ICMPv6ProtocolNumber), 64, tlen)
	return pkt
}

func v4OK(t *testing.T, pkt []byte) header.IPv4 {
	t.Helper()
	if header.IPVersion(pkt) != header.IPv4Version {
		t.Fatalf("version %d, want 4", header.IPVersion(pkt))
	}
	ip := header.IPv4(pkt)
	if ip.CalculateChecksum() != 0xffff {
		t.Fatalf("ipv4 checksum %x", ip.CalculateChecksum())
	}
	return ip
}

func v6OK(t *testing.T, pkt []byte) header.IPv6 {
	t.Helper()
	if header.IPVersion(pkt) != header.IPv6Version {
		t.Fatalf("version %d, want 6", header.IPVersion(pkt))
	}
	return header.IPv6(pkt)
}

func tcpSumOK(t *testing.T, src, dst tcpip.Address, seg []byte) {
	t.Helper()
	tcp := header.TCP(seg)
	payload := tcp.Payload()
	if !tcp.IsChecksumValid(src, dst, checksum.Checksum(payload, 0), uint16(len(payload))) {
		t.Fatalf("tcp checksum invalid")
	}
}

func udpSumOK(t *testing.T, src, dst tcpip.Address, seg []byte) {
	t.Helper()
	got := binary.BigEndian.Uint16(seg[6:8])
	binary.BigEndian.PutUint16(seg[6:8], 0)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(len(seg)))
	want := ^checksum.Checksum(seg, xsum)
	if want == 0 {
		want = 0xffff
	}
	binary.BigEndian.PutUint16(seg[6:8], got)
	if got != want {
		t.Fatalf("udp checksum %x, want %x", got, want)
	}
}

func TestTranslateTCPSession(t *testing.T) {
	tr := newTR(t, 0)
	syn := tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1000, -1)
	out := do(t, tr, syn)
	if out == nil {
		t.Fatal("syn dropped")
	}
	ip := v4OK(t, out)
	if got := addrOf(ip.SourceAddress()); got != testPool() {
		t.Fatalf("pool source %v", got)
	}
	if got := addrOf(ip.DestinationAddress()); got != testDst() {
		t.Fatalf("dest %v", got)
	}
	if ip.Protocol() != xTCP {
		t.Fatalf("proto %d", ip.Protocol())
	}
	tcp := header.TCP(out[ip.HeaderLength():])
	if tcp.DestinationPort() != 80 || tcp.Flags()&header.TCPFlagSyn == 0 {
		t.Fatalf("tcp sport %d dport %d flags %x", tcp.SourcePort(), tcp.DestinationPort(), tcp.Flags())
	}
	poolPort := tcp.SourcePort()
	tcpSumOK(t, ip.SourceAddress(), ip.DestinationAddress(), tcp)
	if lf := tr.LiveFlows(); lf.TCPLive != 1 || lf.UDPLive != 0 || lf.Max != 0 {
		t.Fatalf("live %+v", lf)
	}

	reply := tcpPkt(testDst(), testPool(), 80, poolPort, header.TCPFlagSyn|header.TCPFlagAck, 50, -1)
	back := do(t, tr, reply)
	if back == nil {
		t.Fatal("reply dropped")
	}
	ip6 := v6OK(t, back)
	if got := addrOf(ip6.DestinationAddress()); got != testClient() {
		t.Fatalf("client %v", got)
	}
	if got := addrOf(ip6.SourceAddress()); got != embedDst(testDst()) {
		t.Fatalf("v6 source %v", got)
	}
	tcp6 := header.TCP(back[header.IPv6MinimumSize:])
	if tcp6.SourcePort() != 80 || tcp6.DestinationPort() != 40000 {
		t.Fatalf("ports %d -> %d", tcp6.SourcePort(), tcp6.DestinationPort())
	}
	tcpSumOK(t, ip6.SourceAddress(), ip6.DestinationAddress(), tcp6)
}

func TestTranslateUDPBindingReused(t *testing.T) {
	tr := newTR(t, 0)
	a := do(t, tr, udpPkt(testClient(), embedDst(testDst()), 5000, 53, []byte("a")))
	b := do(t, tr, udpPkt(testClient(), embedDst(testDst2()), 5000, 53, []byte("b")))
	if a == nil || b == nil {
		t.Fatal("udp dropped")
	}
	ipa, ipb := v4OK(t, a), v4OK(t, b)
	if addrOf(ipa.SourceAddress()) != testPool() || addrOf(ipb.SourceAddress()) != testPool() {
		t.Fatalf("sources %v %v", addrOf(ipa.SourceAddress()), addrOf(ipb.SourceAddress()))
	}
	if addrOf(ipa.DestinationAddress()) != testDst() || addrOf(ipb.DestinationAddress()) != testDst2() {
		t.Fatalf("dests %v %v", addrOf(ipa.DestinationAddress()), addrOf(ipb.DestinationAddress()))
	}
	pa := binary.BigEndian.Uint16(a[header.IPv4MinimumSize:])
	pb := binary.BigEndian.Uint16(b[header.IPv4MinimumSize:])
	if pa != pb {
		t.Fatalf("pool ports %d and %d", pa, pb)
	}
	udpSumOK(t, ipa.SourceAddress(), ipa.DestinationAddress(), a[header.IPv4MinimumSize:])
	udpSumOK(t, ipb.SourceAddress(), ipb.DestinationAddress(), b[header.IPv4MinimumSize:])
	if lf := tr.LiveFlows(); lf.UDPLive != 2 || lf.TCPLive != 0 {
		t.Fatalf("live %+v", lf)
	}
}

func TestTranslateICMPEcho(t *testing.T) {
	tr := newTR(t, 0)
	payload := []byte("ping-payload")
	const id, seq = 0x1234, 7
	req := do(t, tr, echoPkt(testClient(), embedDst(testDst()), 128, id, seq, payload))
	if req == nil {
		t.Fatal("echo dropped")
	}
	ip := v4OK(t, req)
	if addrOf(ip.SourceAddress()) != testPool() || addrOf(ip.DestinationAddress()) != testDst() || ip.Protocol() != xICMP {
		t.Fatalf("ipv4 %+v proto %d", ip, ip.Protocol())
	}
	icmp := req[header.IPv4MinimumSize:]
	if icmp[0] != 8 {
		t.Fatalf("type %d", icmp[0])
	}
	if got := binary.BigEndian.Uint16(icmp[4:6]); got != id {
		t.Fatalf("id %d", got)
	}
	if got := binary.BigEndian.Uint16(icmp[6:8]); got != seq {
		t.Fatalf("seq %d", got)
	}
	if string(icmp[8:]) != string(payload) {
		t.Fatalf("payload %q", icmp[8:])
	}
	if header.ICMPv4Checksum(icmp, 0) != 0xffff && header.ICMPv4(icmp).Checksum() == 0 {
		t.Fatal("icmp checksum")
	}
	// A valid ICMPv4 checksum sums with the field to 0xffff.
	if c := checksum.Checksum(icmp, 0); c != 0xffff {
		t.Fatalf("icmp checksum sum %x", c)
	}

	rep := do(t, tr, echoPkt(testDst(), testPool(), 0, id, seq, payload))
	if rep == nil {
		t.Fatal("reply dropped")
	}
	ip6 := v6OK(t, rep)
	if addrOf(ip6.DestinationAddress()) != testClient() || addrOf(ip6.SourceAddress()) != embedDst(testDst()) {
		t.Fatalf("reply %v -> %v", addrOf(ip6.SourceAddress()), addrOf(ip6.DestinationAddress()))
	}
	icmp6 := rep[header.IPv6MinimumSize:]
	if icmp6[0] != 129 {
		t.Fatalf("type %d", icmp6[0])
	}
	if got := binary.BigEndian.Uint16(icmp6[4:6]); got != id {
		t.Fatalf("id %d", got)
	}
	if string(icmp6[8:]) != string(payload) {
		t.Fatalf("payload %q", icmp6[8:])
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 0 || lf.UDPLive != 0 {
		t.Fatalf("icmp counted in gauges: %+v", lf)
	}
}

func TestTranslateICMPUnreachable(t *testing.T) {
	tr := newTR(t, 0)
	out := do(t, tr, udpPkt(testClient(), embedDst(testDst()), 5000, 53, []byte("q")))
	if out == nil {
		t.Fatal("udp dropped")
	}
	inner := append([]byte(nil), out...)
	// Flip a bit in a copy so the embedded 5-tuple does not match.
	miss := append([]byte(nil), inner...)
	binary.BigEndian.PutUint16(miss[header.IPv4MinimumSize+2:], 54)

	got := do(t, tr, icmpError4(testDst(), testPool(), 3, inner))
	if got == nil {
		t.Fatal("matching unreachable dropped")
	}
	ip6 := v6OK(t, got)
	if addrOf(ip6.DestinationAddress()) != testClient() {
		t.Fatalf("dest %v", addrOf(ip6.DestinationAddress()))
	}
	if ip6.NextHeader() != uint8(header.ICMPv6ProtocolNumber) {
		t.Fatalf("next %d", ip6.NextHeader())
	}
	icmp := got[header.IPv6MinimumSize:]
	if icmp[0] != 1 || icmp[1] != 4 {
		t.Fatalf("type %d code %d", icmp[0], icmp[1])
	}
	emb := header.IPv6(icmp[header.ICMPv6MinimumSize:])
	if addrOf(emb.SourceAddress()) != testClient() || addrOf(emb.DestinationAddress()) != embedDst(testDst()) {
		t.Fatalf("embedded %v -> %v", addrOf(emb.SourceAddress()), addrOf(emb.DestinationAddress()))
	}
	sport := binary.BigEndian.Uint16(icmp[header.ICMPv6MinimumSize+header.IPv6MinimumSize:])
	dport := binary.BigEndian.Uint16(icmp[header.ICMPv6MinimumSize+header.IPv6MinimumSize+2:])
	if sport != 5000 || dport != 53 {
		t.Fatalf("embedded ports %d -> %d", sport, dport)
	}
	udpSumOK(t, emb.SourceAddress(), emb.DestinationAddress(), icmp[header.ICMPv6MinimumSize+header.IPv6MinimumSize:])
	if do(t, tr, icmpError4(testDst(), testPool(), 3, miss)) != nil {
		t.Fatal("non-matching unreachable was forwarded")
	}
}

func TestTranslateUnknownReturnDropped(t *testing.T) {
	tr := newTR(t, 0)
	pkt := udpPkt(testDst(), testPool(), 53, 40000, []byte("x"))
	if do(t, tr, pkt) != nil {
		t.Fatal("unknown return forwarded")
	}
}

func TestTranslateFragmentDropped(t *testing.T) {
	tr := newTR(t, 0)
	v6 := udpPkt(testClient(), embedDst(testDst()), 5000, 53, []byte("q"))
	v6[6] = 44
	if do(t, tr, v6) != nil {
		t.Fatal("ipv6 fragment header forwarded")
	}
	out := do(t, tr, udpPkt(testClient(), embedDst(testDst()), 5000, 53, []byte("q")))
	if out == nil {
		t.Fatal("udp dropped")
	}
	poolPort := binary.BigEndian.Uint16(out[header.IPv4MinimumSize:])
	frag := udpPkt(testDst(), testPool(), 53, poolPort, []byte("r"))
	binary.BigEndian.PutUint16(frag[6:8], uint16(header.IPv4FlagMoreFragments)<<13)
	if do(t, tr, frag) != nil {
		t.Fatal("ipv4 fragment forwarded")
	}
	offset := udpPkt(testDst(), testPool(), 53, poolPort, []byte("r"))
	binary.BigEndian.PutUint16(offset[6:8], 1) // fragment offset, MF clear
	if do(t, tr, offset) != nil {
		t.Fatal("ipv4 non-zero offset forwarded")
	}
}

func TestTranslatePoolExhausted(t *testing.T) {
	tr := newTR(t, 0)
	tr.portLo, tr.portHi = 1024, 1024
	first := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1, -1))
	if first == nil {
		t.Fatal("first syn dropped")
	}
	ip := v4OK(t, first)
	if p := header.TCP(first[ip.HeaderLength():]).SourcePort(); p != 1024 {
		t.Fatalf("pool port %d", p)
	}
	rst := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40001, 80, header.TCPFlagSyn, 9, -1))
	if rst == nil {
		t.Fatal("exhausted syn dropped without rst")
	}
	ip6 := v6OK(t, rst)
	if addrOf(ip6.DestinationAddress()) != testClient() || addrOf(ip6.SourceAddress()) != embedDst(testDst()) {
		t.Fatalf("rst %v -> %v", addrOf(ip6.SourceAddress()), addrOf(ip6.DestinationAddress()))
	}
	tcp := header.TCP(rst[header.IPv6MinimumSize:])
	if tcp.Flags()&header.TCPFlagRst == 0 || tcp.SourcePort() != 80 || tcp.DestinationPort() != 40001 {
		t.Fatalf("rst flags %x ports %d -> %d", tcp.Flags(), tcp.SourcePort(), tcp.DestinationPort())
	}
	tcpSumOK(t, ip6.SourceAddress(), ip6.DestinationAddress(), tcp)
	if do(t, tr, udpPkt(testClient(), embedDst(testDst()), 5000, 53, []byte("u"))) != nil {
		t.Fatal("udp allocated a port")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 || lf.UDPLive != 0 {
		t.Fatalf("live %+v", lf)
	}
}

func TestTranslateMSSClamped(t *testing.T) {
	tr := newTR(t, 0)
	high := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1, 1460))
	low := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40001, 80, header.TCPFlagSyn, 1, 1200))
	none := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40002, 80, header.TCPFlagSyn, 1, -1))
	if high == nil || low == nil || none == nil {
		t.Fatal("syn dropped")
	}
	if got, ok := mssValue(t, high); !ok || got != translateMSS {
		t.Fatalf("high mss %d ok %v", got, ok)
	}
	if got, ok := mssValue(t, low); !ok || got != 1200 {
		t.Fatalf("low mss %d ok %v", got, ok)
	}
	if _, ok := mssValue(t, none); ok {
		t.Fatal("mss option added")
	}
	for _, pkt := range [][]byte{high, low, none} {
		ip := v4OK(t, pkt)
		tcpSumOK(t, ip.SourceAddress(), ip.DestinationAddress(), pkt[ip.HeaderLength():])
	}
}

func TestTranslateFINKeepsSession(t *testing.T) {
	tr := newTR(t, 0)
	syn := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1, -1))
	if syn == nil {
		t.Fatal("syn dropped")
	}
	poolPort := header.TCP(syn[header.IPv4MinimumSize:]).SourcePort()
	fin := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagFin|header.TCPFlagAck, 2, -1))
	if fin == nil {
		t.Fatal("client fin dropped")
	}
	ip := v4OK(t, fin)
	if header.TCP(fin[ip.HeaderLength():]).Flags()&header.TCPFlagFin == 0 {
		t.Fatal("client fin flag lost")
	}
	back := do(t, tr, tcpPkt(testDst(), testPool(), 80, poolPort, header.TCPFlagFin|header.TCPFlagAck, 9, -1))
	if back == nil {
		t.Fatal("server fin dropped")
	}
	ip6 := v6OK(t, back)
	if header.TCP(back[header.IPv6MinimumSize:]).Flags()&header.TCPFlagFin == 0 || addrOf(ip6.DestinationAddress()) != testClient() {
		t.Fatal("server fin was not translated to the client")
	}
	ack := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagAck, 3, -1))
	if ack == nil {
		t.Fatal("packet after both fins dropped")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("fin freed the session: %+v", lf)
	}
}

func TestTranslateRSTFreesSession(t *testing.T) {
	tr := newTR(t, 0)
	syn := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1, -1))
	if syn == nil {
		t.Fatal("syn dropped")
	}
	poolPort := header.TCP(syn[header.IPv4MinimumSize:]).SourcePort()
	rst := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagRst, 2, -1))
	if rst == nil {
		t.Fatal("rst dropped")
	}
	if header.TCP(rst[header.IPv4MinimumSize:]).Flags()&header.TCPFlagRst == 0 {
		t.Fatal("rst flag lost")
	}
	if do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagAck, 3, -1)) != nil {
		t.Fatal("packet after rst was forwarded")
	}
	if do(t, tr, tcpPkt(testDst(), testPool(), 80, poolPort, header.TCPFlagAck, 4, -1)) != nil {
		t.Fatal("return after rst was forwarded")
	}
	again := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 5, -1))
	if again == nil {
		t.Fatal("new syn after rst dropped")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("live %+v", lf)
	}
}

func TestTranslateHopLimit(t *testing.T) {
	tr := newTR(t, 0)
	pkt := udpPkt(testClient(), embedDst(testDst()), 5000, 53, []byte("q"))
	pkt[7] = 5
	out := do(t, tr, pkt)
	if out == nil {
		t.Fatal("hop 5 dropped")
	}
	if ttl := v4OK(t, out).TTL(); ttl != 4 {
		t.Fatalf("ttl %d", ttl)
	}
	low := udpPkt(testClient(), embedDst(testDst()), 5001, 53, []byte("q"))
	low[7] = 1
	if do(t, tr, low) != nil {
		t.Fatal("hop 1 forwarded")
	}
	if lf := tr.LiveFlows(); lf.UDPLive != 1 {
		t.Fatalf("hop 1 created a session: %+v", lf)
	}
	echo := echoPkt(testClient(), embedDst(testDst()), 128, 9, 1, []byte("p"))
	echo[7] = 5
	eout := do(t, tr, echo)
	if eout == nil {
		t.Fatal("echo hop 5 dropped")
	}
	if ttl := v4OK(t, eout).TTL(); ttl != 4 {
		t.Fatalf("echo ttl %d", ttl)
	}
	echo1 := echoPkt(testClient(), embedDst(testDst()), 128, 10, 1, []byte("p"))
	echo1[7] = 1
	if do(t, tr, echo1) != nil {
		t.Fatal("echo hop 1 forwarded")
	}

	poolPort := binary.BigEndian.Uint16(out[header.IPv4MinimumSize:])
	back := udpPkt(testDst(), testPool(), 53, poolPort, []byte("r"))
	back[8] = 5
	got := do(t, tr, back)
	if got == nil {
		t.Fatal("return ttl 5 dropped")
	}
	if hop := v6OK(t, got).HopLimit(); hop != 4 {
		t.Fatalf("return hop %d", hop)
	}
	dead := udpPkt(testDst(), testPool(), 53, poolPort, []byte("r"))
	dead[8] = 1
	if do(t, tr, dead) != nil {
		t.Fatal("return ttl 1 forwarded")
	}
}

func TestTranslateMarkRejected(t *testing.T) {
	cfg := TranslateConfig{
		Prefix:   testPrefix(),
		PoolFrom: testPool(),
		PoolTo:   testPool(),
		Mark:     1,
		InterfaceAddrs: func() ([]net.Addr, error) {
			return nil, nil
		},
	}
	if _, err := NewTranslator(cfg); err == nil {
		t.Fatal("non-zero mark accepted")
	}
	cfg.Mark = 0
	if _, err := NewTranslator(cfg); err != nil {
		t.Fatal(err)
	}
}

func mssValue(t *testing.T, pkt []byte) (uint16, bool) {
	t.Helper()
	ip := header.IPv4(pkt)
	tcp := header.TCP(pkt[ip.HeaderLength():])
	opts := tcp.Options()
	for i := 0; i < len(opts); {
		if opts[i] == header.TCPOptionEOL {
			break
		}
		if opts[i] == header.TCPOptionNOP {
			i++
			continue
		}
		if i+1 >= len(opts) || int(opts[i+1]) < 2 || i+int(opts[i+1]) > len(opts) {
			break
		}
		if opts[i] == header.TCPOptionMSS && opts[i+1] == header.TCPOptionMSSLength {
			return binary.BigEndian.Uint16(opts[i+2:]), true
		}
		i += int(opts[i+1])
	}
	return 0, false
}

func icmpError4(src, dst netip.Addr, code uint8, inner []byte) []byte {
	tlen := header.ICMPv4MinimumSize + len(inner)
	pkt := make([]byte, header.IPv4MinimumSize+tlen)
	seg := pkt[header.IPv4MinimumSize:]
	seg[0] = 3
	seg[1] = code
	copy(seg[header.ICMPv4MinimumSize:], inner)
	icmp4Sum(seg)
	finishV4(pkt, src, dst, xICMP, 64, 1, tlen)
	return pkt
}
