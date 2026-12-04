package nat64

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// hbPoolPort opens a UDP flow and returns the pool port of its session.
func hbPoolPort(t *testing.T, tr *Translator) uint16 {
	t.Helper()
	_, _, pport := hbUDPFlow(t, tr, []byte("x"))
	return pport
}

// hbCheckFragNeeded checks an ICMPv4 Frag Needed answer to the IPv4 packet in:
// addresses, valid checksums, MTU field, quote.
func hbCheckFragNeeded(t *testing.T, got, in []byte) {
	t.Helper()
	if got == nil {
		t.Fatal("no ICMP Frag Needed: the oversize packet was dropped silently")
	}
	if len(got) > MTU {
		t.Fatalf("answer is %d bytes, above the TUN MTU", len(got))
	}
	ic := hbCheckV4ICMP(t, got)
	if ic[0] != 3 || ic[1] != 4 {
		t.Fatalf("answer is icmp %d/%d, want 3/4 (frag needed)", ic[0], ic[1])
	}
	if g := binary.BigEndian.Uint16(ic[6:]); g != MTU-20 {
		t.Fatalf("next-hop mtu %d, want TUN MTU - 20 = %d", g, MTU-20)
	}
	if binary.BigEndian.Uint16(ic[4:]) != 0 {
		t.Fatalf("unused field % x", ic[4:6])
	}
	if netip.AddrFrom4([4]byte(got[12:16])) != testPool() || netip.AddrFrom4([4]byte(got[16:20])) != testDst() {
		t.Fatalf("answer addresses %v -> %v, want the pool address to the original sender", got[12:16], got[16:20])
	}
	if got[8] == 0 {
		t.Fatal("ttl 0")
	}
	// RFC 792/1812: the original IP header and at least 8 bytes of its payload,
	// the whole answer within 576 bytes.
	q := ic[8:]
	want := in[:min(len(in), 576-20-8)]
	if !bytes.Equal(q, want) {
		t.Fatalf("quote (%d bytes) is not the original header and leading payload (%d bytes)", len(q), len(want))
	}
}

// An IPv4 packet that becomes larger than the TUN MTU is never written as IPv6:
// ICMPv4 Frag Needed with MTU = TUN MTU - 20 goes to the sender. DF set or clear
// gives the same answer (fragmentation is not implemented; documented in goal.md).
func TestTranslateOversizeV4ToV6(t *testing.T) {
	d4 := testDst()
	t.Run("udp-df", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		pport := hbPoolPort(t, tr)
		in := hbUDP4Flags(d4, testPool(), 53, pport, 0x4000, bytes.Repeat([]byte{1}, 1500-20-8))
		if len(in) != MTU {
			t.Fatalf("setup: %d", len(in))
		}
		hbCheckFragNeeded(t, do(t, tr, in), in)
	})
	t.Run("udp-df-clear", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		pport := hbPoolPort(t, tr)
		in := hbUDP4Flags(d4, testPool(), 53, pport, 0, bytes.Repeat([]byte{2}, 1500-20-8))
		hbCheckFragNeeded(t, do(t, tr, in), in)
	})
	t.Run("udp-limit", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		pport := hbPoolPort(t, tr)
		// 1480 bytes of IPv4 become exactly 1500 bytes of IPv6: translated.
		fits := hbUDP4(d4, testPool(), 53, pport, bytes.Repeat([]byte{3}, MTU-20-20-8))
		got := do(t, tr, fits)
		if got == nil || len(got) != MTU || got[0]>>4 != 6 {
			t.Fatalf("1480-byte v4 packet: got %d bytes", len(got))
		}
		// One byte more does not fit.
		over := hbUDP4(d4, testPool(), 53, pport, bytes.Repeat([]byte{3}, MTU-20-20-8+1))
		hbCheckFragNeeded(t, do(t, tr, over), over)
	})
	t.Run("echo-reply", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		req := do(t, tr, hbICMP6(testClient(), embedDst(d4), 128, 0, 0x4444<<16|1, []byte("x")))
		pid := binary.BigEndian.Uint16(req[24:])
		in := hbICMP4(d4, testPool(), 0, 0, uint32(pid)<<16|1, bytes.Repeat([]byte{4}, 1500-20-8))
		hbCheckFragNeeded(t, do(t, tr, in), in)
	})
	t.Run("tcp", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		c, d6 := testClient(), embedDst(d4)
		out := do(t, tr, hbTCP6(c, d6, 6000, 80, 0x02, nil))
		pport := binary.BigEndian.Uint16(out[20:])
		seg := make([]byte, 20+1460)
		binary.BigEndian.PutUint16(seg[0:], 80)
		binary.BigEndian.PutUint16(seg[2:], pport)
		seg[12] = 5 << 4
		seg[13] = 0x10
		hbFix(seg, 16, hbPseudo4(d4, testPool(), 6, len(seg)))
		in := hbV4(d4, testPool(), 6, 64, seg)
		hbCheckFragNeeded(t, do(t, tr, in), in)
	})
	t.Run("no-session-no-answer", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		hbPoolPort(t, tr)
		// Wrong pool port, and a server the client never talked to: dropped, no ICMP
		// (an error to an arbitrary source would be a reflector).
		if do(t, tr, hbUDP4(d4, testPool(), 53, 9, bytes.Repeat([]byte{5}, 1472))) != nil {
			t.Fatal("oversize packet without a session answered")
		}
		if do(t, tr, hbUDP4(testDst2(), testPool(), 53, 1024, bytes.Repeat([]byte{5}, 1472))) != nil {
			t.Fatal("oversize packet from an unknown server answered")
		}
	})
	t.Run("not-counted", func(t *testing.T) {
		tr := hbTR(t, 0, nil)
		pport := hbPoolPort(t, tr)
		in := hbUDP4(d4, testPool(), 53, pport, bytes.Repeat([]byte{6}, 1472))
		do(t, tr, in)
		for _, f := range tr.Flows().Flows {
			if f.BytesFromIPv4 != 0 {
				t.Fatalf("bytes from IPv4 %d for a packet that was not delivered", f.BytesFromIPv4)
			}
		}
	})
}

// A big ICMPv4 error quote is cut so the ICMPv6 error is no larger than 1280
// bytes (RFC 4443 section 2.4): never above the TUN MTU.
func TestTranslateErr4LargeQuoteTruncated(t *testing.T) {
	tr := hbTR(t, 0, nil)
	orig, out, _ := hbUDPFlow(t, tr, hbPayload(1300))
	got := do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out))
	if got == nil {
		t.Fatal("dropped")
	}
	if len(got) != 1280 {
		t.Fatalf("error is %d bytes, want 1280", len(got))
	}
	ic := hbCheckV6ICMP(t, got)
	// The quote is a prefix of the packet the client sent, claiming its full length.
	if !bytes.Equal(ic[8+40:], orig[40:40+len(ic)-8-40]) {
		t.Fatal("quoted transport bytes differ from the client's packet")
	}
	if g, w := binary.BigEndian.Uint16(ic[8+4:]), uint16(8+1300); g != w {
		t.Fatalf("inner payload length %d, want %d", g, w)
	}
}

// v6 to v4 only shrinks: a TUN-MTU sized IPv6 packet leaves as 1480 bytes.
func TestTranslateV6ToV4NotLarger(t *testing.T) {
	tr := hbTR(t, 0, nil)
	in := hbUDP6(testClient(), embedDst(testDst()), 5000, 53, bytes.Repeat([]byte{7}, MTU-40-8))
	if len(in) != MTU {
		t.Fatalf("setup: %d", len(in))
	}
	got := do(t, tr, in)
	if got == nil {
		t.Fatal("dropped")
	}
	if len(got) != MTU-20 || len(got) > MTU {
		t.Fatalf("v4 packet is %d bytes, want %d", len(got), MTU-20)
	}
	hbCheckV4Hdr(t, got)
}
