package nat64

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Hand-built packets and checksums for the translate ICMP and MTU tests: nothing
// here calls the translator's own checksum or header helpers, so a wrong helper
// cannot make a wrong packet look right.

func hbSum(b []byte, sum uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func hbFold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

func hbPseudo6(src, dst netip.Addr, next uint8, n int) uint32 {
	s, d := src.As16(), dst.As16()
	sum := hbSum(s[:], 0)
	sum = hbSum(d[:], sum)
	sum += uint32(n>>16) + uint32(n&0xffff)
	sum += uint32(next)
	return sum
}

func hbPseudo4(src, dst netip.Addr, proto uint8, n int) uint32 {
	s, d := src.As4(), dst.As4()
	sum := hbSum(s[:], 0)
	sum = hbSum(d[:], sum)
	sum += uint32(proto) + uint32(n)
	return sum
}

// hbFix writes the checksum into seg[off:off+2] given the pseudo-header sum.
func hbFix(seg []byte, off int, pseudo uint32) {
	seg[off], seg[off+1] = 0, 0
	binary.BigEndian.PutUint16(seg[off:], ^hbFold(hbSum(seg, pseudo)))
}

func hbValid(seg []byte, pseudo uint32) bool { return hbFold(hbSum(seg, pseudo)) == 0xffff }

func hbV6(src, dst netip.Addr, next, hop uint8, seg []byte) []byte {
	p := make([]byte, 40+len(seg))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(seg)))
	p[6], p[7] = next, hop
	s, d := src.As16(), dst.As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	copy(p[40:], seg)
	return p
}

// hbV4 builds a packet with the DF bit set.
func hbV4(src, dst netip.Addr, proto, ttl uint8, seg []byte) []byte {
	return hbV4Flags(src, dst, proto, ttl, 0x4000, seg)
}

func hbV4Flags(src, dst netip.Addr, proto, ttl uint8, frag uint16, seg []byte) []byte {
	p := make([]byte, 20+len(seg))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:], 7)
	binary.BigEndian.PutUint16(p[6:], frag)
	p[8], p[9] = ttl, proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	hbFix(p[:20], 10, 0)
	copy(p[20:], seg)
	return p
}

// hbICMP6 returns a complete IPv6 packet carrying ICMPv6 type/code, 4 bytes of
// rest-of-header and body, with a correct checksum.
func hbICMP6(src, dst netip.Addr, typ, code uint8, rest uint32, body []byte) []byte {
	seg := make([]byte, 8+len(body))
	seg[0], seg[1] = typ, code
	binary.BigEndian.PutUint32(seg[4:], rest)
	copy(seg[8:], body)
	hbFix(seg, 2, hbPseudo6(src, dst, 58, len(seg)))
	return hbV6(src, dst, 58, 64, seg)
}

func hbICMP4(src, dst netip.Addr, typ, code uint8, rest uint32, body []byte) []byte {
	seg := make([]byte, 8+len(body))
	seg[0], seg[1] = typ, code
	binary.BigEndian.PutUint32(seg[4:], rest)
	copy(seg[8:], body)
	hbFix(seg, 2, 0)
	return hbV4(src, dst, 1, 64, seg)
}

func hbTCP6(src, dst netip.Addr, sport, dport uint16, flags byte, payload []byte) []byte {
	seg := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(seg[0:], sport)
	binary.BigEndian.PutUint16(seg[2:], dport)
	binary.BigEndian.PutUint32(seg[4:], 1000)
	seg[12] = 5 << 4
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:], 65535)
	copy(seg[20:], payload)
	hbFix(seg, 16, hbPseudo6(src, dst, 6, len(seg)))
	return hbV6(src, dst, 6, 64, seg)
}

func hbUDP6(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	seg := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(seg[0:], sport)
	binary.BigEndian.PutUint16(seg[2:], dport)
	binary.BigEndian.PutUint16(seg[4:], uint16(len(seg)))
	copy(seg[8:], payload)
	hbFix(seg, 6, hbPseudo6(src, dst, 17, len(seg)))
	return hbV6(src, dst, 17, 64, seg)
}

func hbUDP4Flags(src, dst netip.Addr, sport, dport uint16, frag uint16, payload []byte) []byte {
	seg := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(seg[0:], sport)
	binary.BigEndian.PutUint16(seg[2:], dport)
	binary.BigEndian.PutUint16(seg[4:], uint16(len(seg)))
	copy(seg[8:], payload)
	hbFix(seg, 6, hbPseudo4(src, dst, 17, len(seg)))
	return hbV4Flags(src, dst, 17, 64, frag, seg)
}

func hbUDP4(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	return hbUDP4Flags(src, dst, sport, dport, 0x4000, payload)
}

func hbPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*13 + 5)
	}
	return b
}

func hbTR(t *testing.T, max int, now func() time.Time) *Translator {
	t.Helper()
	tr, err := NewTranslator(TranslateConfig{
		Prefix: testPrefix(), PoolFrom: testPool(), PoolTo: testPool(), MaxFlows: max, Now: now,
		InterfaceAddrs: func() ([]net.Addr, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func hbCheckV4Hdr(t *testing.T, p []byte) {
	t.Helper()
	if len(p) < 20 || p[0] != 0x45 || !hbValid(p[:20], 0) {
		t.Fatalf("bad ipv4 header % x", p[:min(len(p), 20)])
	}
	if int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		t.Fatalf("ipv4 total length %d, packet %d", binary.BigEndian.Uint16(p[2:]), len(p))
	}
}

func hbCheckV6ICMP(t *testing.T, p []byte) []byte {
	t.Helper()
	if len(p) < 48 || p[0]>>4 != 6 || p[6] != 58 {
		t.Fatalf("not an icmpv6 packet % x", p[:min(len(p), 48)])
	}
	if int(binary.BigEndian.Uint16(p[4:])) != len(p)-40 {
		t.Fatalf("payload length %d, have %d", binary.BigEndian.Uint16(p[4:]), len(p)-40)
	}
	src, _ := netip.AddrFromSlice(p[8:24])
	dst, _ := netip.AddrFromSlice(p[24:40])
	if !hbValid(p[40:], hbPseudo6(src, dst, 58, len(p)-40)) {
		t.Fatalf("icmpv6 checksum invalid: % x", p[40:min(len(p), 80)])
	}
	return p[40:]
}

func hbCheckV4ICMP(t *testing.T, p []byte) []byte {
	t.Helper()
	hbCheckV4Hdr(t, p)
	if p[9] != 1 {
		t.Fatalf("proto %d", p[9])
	}
	if !hbValid(p[20:], 0) {
		t.Fatalf("icmpv4 checksum invalid: % x", p[20:min(len(p), 60)])
	}
	return p[20:]
}

type hbMap struct{ typ, code int } // typ < 0: dropped

// hbUDPFlow opens a client UDP flow and returns the client packet, the v4 packet
// written for the server, and the pool port.
func hbUDPFlow(t *testing.T, tr *Translator, payload []byte) (orig, out []byte, pport uint16) {
	t.Helper()
	orig = hbUDP6(testClient(), embedDst(testDst()), 5000, 53, payload)
	out = do(t, tr, orig)
	if out == nil {
		t.Fatal("udp dropped")
	}
	return orig, out, binary.BigEndian.Uint16(out[20:])
}

// hbReplyFlow opens a UDP flow and returns the server's v4 reply and the v6 packet
// the client gets.
func hbReplyFlow(t *testing.T, tr *Translator) (srv, rep []byte) {
	t.Helper()
	_, _, pport := hbUDPFlow(t, tr, []byte("q"))
	srv = hbUDP4(testDst(), testPool(), 53, pport, hbPayload(20))
	rep = do(t, tr, srv)
	if rep == nil {
		t.Fatal("server reply dropped")
	}
	return srv, rep
}

// RFC 7915 section 4.2: destination unreachable codes, ICMPv4 to ICMPv6.
func TestTranslateErr4CodeMap(t *testing.T) {
	tr := hbTR(t, 0, nil)
	_, out, _ := hbUDPFlow(t, tr, []byte("q"))
	want := map[uint8]hbMap{
		0: {1, 0}, 1: {1, 0}, 2: {4, 1}, 3: {1, 4}, 4: {2, 0}, 5: {1, 0}, 6: {1, 0}, 7: {1, 0}, 8: {1, 0},
		9: {1, 1}, 10: {1, 1}, 11: {1, 0}, 12: {1, 0}, 13: {1, 1}, 14: {-1, 0}, 15: {1, 1}, 16: {-1, 0}, 200: {-1, 0},
	}
	for _, code := range []uint8{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 200} {
		w := want[code]
		got := do(t, tr, hbICMP4(testDst(), testPool(), 3, code, 1400, out))
		if w.typ < 0 {
			if got != nil {
				t.Errorf("code %d: forwarded as %d/%d, RFC 7915 says drop", code, got[40], got[41])
			}
			continue
		}
		if got == nil {
			t.Errorf("code %d: dropped, want %d/%d", code, w.typ, w.code)
			continue
		}
		ic := hbCheckV6ICMP(t, got)
		if got[7] != 63 {
			t.Errorf("code %d: hop limit %d", code, got[7])
		}
		if int(ic[0]) != w.typ || int(ic[1]) != w.code {
			t.Errorf("code %d: got type %d code %d, RFC 7915 wants %d/%d", code, ic[0], ic[1], w.typ, w.code)
		}
		if code == 2 && binary.BigEndian.Uint32(ic[4:]) != 6 {
			t.Errorf("protocol unreachable: pointer %d, want 6 (IPv6 Next Header)", binary.BigEndian.Uint32(ic[4:]))
		}
	}
}

// v4 time exceeded, parameter problem and other types never reach the client.
func TestTranslateErr4OtherTypesDropped(t *testing.T) {
	tr := hbTR(t, 0, nil)
	_, out, _ := hbUDPFlow(t, tr, []byte("q"))
	for _, typ := range []uint8{4, 5, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18} {
		if got := do(t, tr, hbICMP4(testDst(), testPool(), typ, 0, 0, out)); got != nil {
			t.Errorf("type %d forwarded", typ)
		}
	}
}

// RFC 7915 section 4.3: the inner packet keeps its TTL (it is not replaced).
func TestTranslateErr4InnerHopLimit(t *testing.T) {
	tr := hbTR(t, 0, nil)
	_, out, _ := hbUDPFlow(t, tr, []byte("q"))
	quote := append([]byte(nil), out...)
	quote[8] = 3 // as the packet looked at the router that sent the error
	got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, quote))
	if got == nil {
		t.Fatal("dropped")
	}
	if inner := got[48:]; inner[7] != 3 {
		t.Fatalf("inner hop limit %d, want the quoted TTL 3", inner[7])
	}
}

// The quoted packet must look like the packet the client sent: with ports and
// addresses restored its transport checksum is the client's original one, also
// when the quote is cut short.
func TestTranslateErr4InnerChecksum(t *testing.T) {
	c, d := testClient(), embedDst(testDst())
	t.Run("udp-full", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		orig, out, _ := hbUDPFlow(t, tr, hbPayload(20))
		got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[88:], orig[40:]) {
			t.Fatalf("inner udp % x, want % x", got[88:], orig[40:])
		}
	})
	t.Run("udp-quote-ip+8", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		orig, out, _ := hbUDPFlow(t, tr, hbPayload(20))
		got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out[:28]))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[88:], orig[40:48]) {
			t.Fatalf("inner udp header % x, client sent % x", got[88:], orig[40:48])
		}
		// The inner IPv6 header still claims the length of the whole datagram.
		if g, w := binary.BigEndian.Uint16(got[48+4:]), uint16(8+20); g != w {
			t.Fatalf("inner payload length %d, want %d", g, w)
		}
	})
	t.Run("tcp-full", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		if do(t, tr, hbTCP6(c, d, 6000, 80, 0x02, nil)) == nil {
			t.Fatal("syn dropped")
		}
		orig := hbTCP6(c, d, 6000, 80, 0x18, hbPayload(30))
		out := do(t, tr, orig)
		got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[88:], orig[40:]) {
			t.Fatalf("inner tcp % x, client sent % x", got[88:], orig[40:])
		}
	})
	t.Run("tcp-quote-cut-in-payload", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		if do(t, tr, hbTCP6(c, d, 6000, 80, 0x02, nil)) == nil {
			t.Fatal("syn dropped")
		}
		orig := hbTCP6(c, d, 6000, 80, 0x18, hbPayload(30))
		out := do(t, tr, orig)
		if out == nil {
			t.Fatal("data dropped")
		}
		got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out[:48]))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[88:], orig[40:68]) {
			t.Fatalf("inner tcp header % x, client sent % x", got[88:], orig[40:68])
		}
	})
	t.Run("echo-full", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		orig := hbICMP6(c, d, 128, 0, 0x2222<<16|5, hbPayload(10))
		out := do(t, tr, orig)
		got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[88:], orig[40:]) {
			t.Fatalf("inner echo % x, want % x (type must be 128, not the v4 type)", got[88:], orig[40:])
		}
	})
	t.Run("echo-quote-ip+8", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		orig := hbICMP6(c, d, 128, 0, 0x2222<<16|5, hbPayload(10))
		out := do(t, tr, orig)
		got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out[:28]))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[88:96], orig[40:48]) {
			t.Fatalf("inner echo header % x, client sent % x", got[88:96], orig[40:48])
		}
	})
}

// RFC 7915 section 5.2: unreachable codes, ICMPv6 from the client to ICMPv4.
func TestTranslateErr6CodeMap(t *testing.T) {
	tr := hbTR(t, 0, nil)
	_, rep := hbReplyFlow(t, tr)
	c, d := testClient(), embedDst(testDst())
	for _, code := range []uint8{0, 1, 2, 3, 4, 5, 6, 7} {
		w := map[uint8]hbMap{0: {3, 1}, 1: {3, 10}, 2: {3, 1}, 3: {3, 1}, 4: {3, 3}, 5: {-1, 0}, 6: {-1, 0}, 7: {-1, 0}}[code]
		got := do(t, tr, hbICMP6(c, d, 1, code, 0, rep))
		if w.typ < 0 {
			if got != nil {
				t.Errorf("DU code %d: forwarded as %d/%d, RFC 7915 says drop", code, got[20], got[21])
			}
			continue
		}
		if got == nil {
			t.Errorf("DU code %d: dropped", code)
			continue
		}
		ic := hbCheckV4ICMP(t, got)
		if got[8] != 63 {
			t.Errorf("DU code %d: ttl %d", code, got[8])
		}
		if int(ic[0]) != w.typ || int(ic[1]) != w.code {
			t.Errorf("DU code %d: got %d/%d, RFC 7915 wants %d/%d", code, ic[0], ic[1], w.typ, w.code)
		}
	}
}

// Time exceeded and parameter problem from the client, and other ICMPv6 types,
// are dropped (out of scope of #244).
func TestTranslateErr6OtherTypesDropped(t *testing.T) {
	tr := hbTR(t, 0, nil)
	_, rep := hbReplyFlow(t, tr)
	c, d := testClient(), embedDst(testDst())
	for _, tc := range [][2]uint8{{3, 0}, {3, 1}, {4, 0}, {4, 1}, {4, 2}} {
		if got := do(t, tr, hbICMP6(c, d, tc[0], tc[1], 6, rep)); got != nil {
			t.Errorf("type %d code %d forwarded", tc[0], tc[1])
		}
	}
	for _, typ := range []uint8{129, 130, 131, 133, 134, 135, 136, 137} {
		if got := do(t, tr, hbICMP6(c, d, typ, 0, 0, rep)); got != nil {
			t.Errorf("type %d forwarded", typ)
		}
	}
}

// The inner packet of an error from the client.
func TestTranslateErr6Inner(t *testing.T) {
	c, d := testClient(), embedDst(testDst())
	t.Run("hop-limit", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		_, rep := hbReplyFlow(t, tr)
		quote := append([]byte(nil), rep...)
		quote[7] = 9
		got := do(t, tr, hbICMP6(c, d, 1, 4, 0, quote))
		if got == nil {
			t.Fatal("dropped")
		}
		if got[28+8] != 9 {
			t.Fatalf("inner ttl %d, quoted hop limit 9", got[28+8])
		}
	})
	t.Run("udp-quote-hdr+8", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		srv, rep := hbReplyFlow(t, tr)
		got := do(t, tr, hbICMP6(c, d, 1, 4, 0, rep[:48]))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[48:56], srv[20:28]) {
			t.Fatalf("inner udp header % x, server sent % x", got[48:56], srv[20:28])
		}
		if g, w := binary.BigEndian.Uint16(got[28+2:]), uint16(20+8+20); g != w {
			t.Fatalf("inner total length %d, want %d", g, w)
		}
	})
	t.Run("udp-full", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		srv, rep := hbReplyFlow(t, tr)
		got := do(t, tr, hbICMP6(c, d, 1, 4, 0, rep))
		if got == nil {
			t.Fatal("dropped")
		}
		if !bytes.Equal(got[48:], srv[20:]) {
			t.Fatalf("inner udp % x, server sent % x", got[48:], srv[20:])
		}
	})
	t.Run("echo-reply-quoted", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		req := do(t, tr, hbICMP6(c, d, 128, 0, 0x3333<<16|1, []byte("abcd")))
		pid := binary.BigEndian.Uint16(req[24:])
		srv := hbICMP4(testDst(), testPool(), 0, 0, uint32(pid)<<16|1, []byte("abcd"))
		rep := do(t, tr, srv)
		if rep == nil {
			t.Fatal("reply dropped")
		}
		got := do(t, tr, hbICMP6(c, d, 1, 3, 0, rep))
		if got == nil {
			t.Fatal("unreachable quoting our echo reply dropped, no session match")
		}
		if !bytes.Equal(got[48:], srv[20:]) {
			t.Fatalf("inner echo reply % x, server sent % x", got[48:], srv[20:])
		}
		got = do(t, tr, hbICMP6(c, d, 1, 3, 0, rep[:48]))
		if got == nil {
			t.Fatal("truncated quote dropped")
		}
		if !bytes.Equal(got[48:56], srv[20:28]) {
			t.Fatalf("inner echo reply header % x, server sent % x", got[48:56], srv[20:28])
		}
	})
	t.Run("echo-request-quoted-is-not-ours", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		req := hbICMP6(c, d, 128, 0, 0x3333<<16|1, []byte("abcd"))
		if do(t, tr, req) == nil {
			t.Fatal("request dropped")
		}
		// An error quoting an echo request (a packet we never sent to the client).
		if do(t, tr, hbICMP6(c, d, 1, 3, 0, req)) != nil {
			t.Fatal("error quoting an echo request forwarded")
		}
	})
}

func hbMTU6(t *testing.T, tr *Translator, out []byte, mtu uint16, total uint16) uint32 {
	t.Helper()
	q := append([]byte(nil), out...)
	if total != 0 {
		binary.BigEndian.PutUint16(q[2:], total)
	}
	got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 4, uint32(mtu), q[:28]))
	if got == nil {
		t.Fatalf("frag needed mtu %d dropped", mtu)
	}
	ic := hbCheckV6ICMP(t, got)
	if ic[0] != 2 || ic[1] != 0 {
		t.Fatalf("type %d code %d", ic[0], ic[1])
	}
	return binary.BigEndian.Uint32(ic[4:])
}

// RFC 7915 section 4.2 code 4 and section 5.2 packet too big.
func TestTranslateMTU(t *testing.T) {
	t.Run("v4-to-v6-arithmetic", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		_, out, _ := hbUDPFlow(t, tr, []byte("q"))
		for _, tc := range [][2]uint32{{1400, 1420}, {1480, 1500}, {1260, 1280}, {576, 1280}, {68, 1280}, {1000, 1280}} {
			if g := hbMTU6(t, tr, out, uint16(tc[0]), 0); g != tc[1] {
				t.Errorf("v4 mtu %d: v6 mtu %d, want %d", tc[0], g, tc[1])
			}
		}
	})
	t.Run("v4-to-v6-clamped-to-tun-mtu", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		_, out, _ := hbUDPFlow(t, tr, []byte("q"))
		for _, m := range []uint16{1500, 9000, 65535} {
			if g := hbMTU6(t, tr, out, m, 0); g != MTU {
				t.Errorf("v4 mtu %d gives v6 mtu %d, want the TUN MTU %d", m, g, MTU)
			}
		}
	})
	t.Run("v4-mtu-zero-plateau", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		_, out, _ := hbUDPFlow(t, tr, []byte("q"))
		// RFC 1191 plateau below the quoted total length, at least 1280.
		for _, tc := range [][2]uint16{{1500, 1492}, {1493, 1492}, {1492, 1280}, {1300, 1280}, {576, 1280}, {2003, 1500}, {9000, 1500}} {
			if g := hbMTU6(t, tr, out, 0, tc[0]); g != uint32(tc[1]) {
				t.Errorf("mtu field 0, quoted total length %d: v6 mtu %d, plateau rule wants %d", tc[0], g, tc[1])
			}
		}
	})
	t.Run("v6-to-v4", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		_, rep := hbReplyFlow(t, tr)
		c, d := testClient(), embedDst(testDst())
		for _, tc := range [][2]uint32{{1280, 1260}, {1500, 1480}, {1000, 980}, {80, 68}, {1501, 1480}, {100000, 1480}} {
			got := do(t, tr, hbICMP6(c, d, 2, 0, tc[0], rep))
			if got == nil {
				t.Errorf("ptb %d dropped", tc[0])
				continue
			}
			ic := hbCheckV4ICMP(t, got)
			if ic[0] != 3 || ic[1] != 4 {
				t.Errorf("ptb %d: type %d code %d", tc[0], ic[0], ic[1])
			}
			if g := uint32(binary.BigEndian.Uint16(ic[6:])); g != tc[1] {
				t.Errorf("v6 mtu %d: v4 mtu %d, want %d", tc[0], g, tc[1])
			}
		}
	})
}

// Errors whose quote matches no session are dropped.
func TestTranslateErrNoSessionDropped(t *testing.T) {
	tr := hbTR(t, 0, nil)
	_, out, _ := hbUDPFlow(t, tr, []byte("q"))
	other := append([]byte(nil), out...)
	other[17]++ // another server address in the quote
	if do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, other)) != nil {
		t.Error("v4 error quoting another server forwarded")
	}
	echo := hbV4(testPool(), testDst(), 1, 64, append([]byte{8, 0, 0, 0, 0x55, 0x55, 0, 1}, 'x'))
	if do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, echo)) != nil {
		t.Error("v4 error quoting an unknown echo forwarded")
	}
	if do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out[:19])) != nil {
		t.Error("v4 error with a quote cut inside the IP header forwarded")
	}
	if do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out[:22])) != nil {
		t.Error("v4 error with a quote cut inside the ports forwarded")
	}
	_, rep := hbReplyFlow(t, hbTR(t, 0, nil))
	binary.BigEndian.PutUint16(rep[42:], 5999) // a client port nobody has a session for
	if do(t, tr, hbICMP6(testClient(), embedDst(testDst()), 1, 4, 0, rep)) != nil {
		t.Error("v6 error quoting an unknown flow forwarded")
	}
}

// An ICMP error never refreshes a session, whoever sends it (#244 item 7). After
// the session's last real packet at T0, errors that arrive while the session is
// live (T0+idle/2 and just before it expires) are processed (the quote matches a
// live session) and must not move its expiry: the session is gone at T0+idle+2s.
func TestTranslateErrorDoesNotRefreshSession(t *testing.T) {
	idle := UDPIdleTimeout
	t0 := time.Unix(1_700_000_000, 0)
	times := []time.Duration{idle / 2, idle - 5*time.Second}
	for _, src := range []struct {
		name string
		ip   netip.Addr
	}{{"icmpv4-off-path", netip.MustParseAddr("9.9.9.9")}, {"icmpv4-session-server", testDst()}} {
		t.Run(src.name, func(t *testing.T) {
			now := t0
			tr := hbTR(t, 0, func() time.Time { return now })
			_, out, pport := hbUDPFlow(t, tr, []byte("q"))
			for _, d := range times {
				now = t0.Add(d)
				if do(t, tr, hbICMP4(src.ip, testPool(), 3, 3, 0, out)) == nil {
					t.Fatalf("error at +%v dropped: the session was not live", d)
				}
			}
			now = t0.Add(idle + 2*time.Second)
			if got := do(t, tr, hbUDP4(testDst(), testPool(), 53, pport, nil)); got != nil {
				t.Fatal("UDP session kept alive by ICMP errors that quote it")
			}
		})
	}
	t.Run("icmpv6", func(t *testing.T) {
		now := t0
		tr := hbTR(t, 0, func() time.Time { return now })
		_, _, pport := hbUDPFlow(t, tr, []byte("q"))
		rep := do(t, tr, hbUDP4(testDst(), testPool(), 53, pport, hbPayload(8)))
		if rep == nil {
			t.Fatal("reply dropped")
		}
		for _, d := range times {
			now = t0.Add(d)
			if do(t, tr, hbICMP6(testClient(), embedDst(testDst()), 1, 4, 0, rep)) == nil {
				t.Fatalf("error at +%v dropped: the session was not live", d)
			}
		}
		now = t0.Add(idle + 2*time.Second)
		if got := do(t, tr, hbUDP4(testDst(), testPool(), 53, pport, nil)); got != nil {
			t.Fatal("UDP session kept alive by ICMPv6 errors that quote it")
		}
	})
}

// RFC 4884: an ICMPv4 error may pad the quote to 128 bytes and append an
// extension structure after it. The quoted header's total length says where the
// original packet ends: nothing after it is passed on as transport bytes.
func TestTranslateErr4QuotePaddingAndExtension(t *testing.T) {
	c, d := testClient(), embedDst(testDst())
	tr := hbTR(t, 0, nil)
	orig := hbICMP6(c, d, 128, 0, 0x2222<<16|5, []byte{1, 2, 3, 4})
	out := do(t, tr, orig)
	if out == nil || len(out) != 32 {
		t.Fatalf("setup: %d-byte echo request", len(out))
	}
	quote := make([]byte, 128+8)
	copy(quote, out)
	for i := 32; i < 128; i++ {
		quote[i] = 0 // padding
	}
	copy(quote[128:], []byte{0x20, 0, 0xab, 0xcd, 0, 8, 0xee, 0xee}) // an extension header and object
	got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0x00200000, quote))
	if got == nil {
		t.Fatal("dropped")
	}
	ic := hbCheckV6ICMP(t, got)
	if len(got) != 40+8+40+12 {
		t.Fatalf("error is %d bytes, want %d (quote cut to the original packet)", len(got), 40+8+40+12)
	}
	if g := binary.BigEndian.Uint16(ic[8+4:]); g != 12 {
		t.Fatalf("inner payload length %d, want 12", g)
	}
	if !bytes.Equal(ic[8+40:], orig[40:]) {
		t.Fatalf("inner echo % x, client sent % x", ic[8+40:], orig[40:])
	}
}

// The same for an ICMPv6 error: the quoted header's payload length bounds the quote.
func TestTranslateErr6QuoteLongerThanPacket(t *testing.T) {
	tr := hbTR(t, 0, nil)
	srv, rep := hbReplyFlow(t, tr)
	quote := append(append([]byte(nil), rep...), make([]byte, 12)...)
	quote[len(quote)-1] = 0xee
	got := do(t, tr, hbICMP6(testClient(), embedDst(testDst()), 1, 4, 0, quote))
	if got == nil {
		t.Fatal("dropped")
	}
	if len(got) != 20+8+len(srv) {
		t.Fatalf("error is %d bytes, want %d (quote cut to the original packet)", len(got), 20+8+len(srv))
	}
	if !bytes.Equal(got[48:], srv[20:]) {
		t.Fatalf("inner transport % x, server sent % x", got[48:], srv[20:])
	}
}
