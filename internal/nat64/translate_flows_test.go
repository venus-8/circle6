package nat64

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// /v1/flows under translate (#247): idle_s is the time since the last payload
// byte (before the first one, since admission) and bytes_* are payload bytes, as
// api-endpoints-nat64.md says for both modes. Session expiry keeps its own clock.

func flowOf(t *testing.T, tr *Translator, proto string) FlowEntry {
	t.Helper()
	for _, f := range tr.Flows().Flows {
		if f.Proto == proto {
			return f
		}
	}
	t.Fatalf("no %s flow in %+v", proto, tr.Flows())
	return FlowEntry{}
}

func TestTranslateFlowsIdleFollowsPayload(t *testing.T) {
	now, advance := fakeClock(time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC))
	tr := hbTR(t, 0, now)
	c, d6 := testClient(), embedDst(testDst())
	syn := do(t, tr, hbTCP6(c, d6, 40000, 443, 0x02, nil))
	if syn == nil {
		t.Fatal("SYN dropped")
	}
	pp := binary.BigEndian.Uint16(syn[20:])
	advance(30 * time.Second)
	if do(t, tr, hbTCP6(c, d6, 40000, 443, 0x10, nil)) == nil {
		t.Fatal("ACK dropped")
	}
	if e := flowOf(t, tr, "tcp"); e.IdleS != 30 || e.BytesToIPv4 != 0 || e.BytesFromIPv4 != 0 {
		t.Fatalf("SYN and a bare ACK: %+v, want idle_s=30 and no payload bytes", e)
	}

	// Payload to the server refreshes idle_s and counts payload bytes only.
	if do(t, tr, hbTCP6(c, d6, 40000, 443, 0x18, hbPayload(100))) == nil {
		t.Fatal("data dropped")
	}
	advance(10 * time.Second)
	if e := flowOf(t, tr, "tcp"); e.IdleS != 10 || e.BytesToIPv4 != 100 {
		t.Fatalf("after 100 payload bytes and 10 s: %+v", e)
	}

	// A bare ACK from the server does not refresh idle_s; its payload does and counts as from.
	if do(t, tr, tcp4(testDst(), testPool(), 443, pp, 0x10, nil)) == nil {
		t.Fatal("server ACK dropped")
	}
	if e := flowOf(t, tr, "tcp"); e.IdleS != 10 || e.BytesFromIPv4 != 0 {
		t.Fatalf("after a bare server ACK: %+v", e)
	}
	if do(t, tr, tcp4(testDst(), testPool(), 443, pp, 0x18, hbPayload(7))) == nil {
		t.Fatal("server data dropped")
	}
	if e := flowOf(t, tr, "tcp"); e.IdleS != 0 || e.BytesFromIPv4 != 7 || e.BytesToIPv4 != 100 {
		t.Fatalf("after 7 payload bytes from the server: %+v", e)
	}
}

// tcp4 is a server TCP segment to the pool with a payload (the shared helpers build
// an IPv4 TCP packet without one).
func tcp4(src, dst netip.Addr, sport, dport uint16, flags byte, payload []byte) []byte {
	seg := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(seg[0:], sport)
	binary.BigEndian.PutUint16(seg[2:], dport)
	seg[12] = 5 << 4
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:], 65535)
	copy(seg[20:], payload)
	hbFix(seg, 16, hbPseudo4(src, dst, 6, len(seg)))
	return hbV4(src, dst, 6, 64, seg)
}

func TestTranslateFlowsCountPayloadBytes(t *testing.T) {
	tr := hbTR(t, 0, nil)
	if do(t, tr, hbUDP6(testClient(), embedDst(testDst()), 5000, 53, []byte("0123456789"))) == nil {
		t.Fatal("udp dropped")
	}
	if e := flowOf(t, tr, "udp"); e.BytesToIPv4 != 10 {
		t.Fatalf("udp with 10 payload bytes: bytes_to_ipv4=%d", e.BytesToIPv4)
	}
	if do(t, tr, hbUDP6(testClient(), embedDst(testDst()), 5000, 53, nil)) == nil {
		t.Fatal("empty udp dropped")
	}
	if e := flowOf(t, tr, "udp"); e.BytesToIPv4 != 10 {
		t.Fatalf("an empty datagram changed bytes_to_ipv4: %d", e.BytesToIPv4)
	}
}

// Expiry runs on its own clock: a TCP session kept alive by bare ACKs survives
// while idle_s, which counts payload only, runs past the idle timeout.
func TestTranslateExpiryKeepsOwnClock(t *testing.T) {
	now, advance := fakeClock(time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC))
	tr := hbTR(t, 0, now)
	c, d6 := testClient(), embedDst(testDst())
	if do(t, tr, hbTCP6(c, d6, 40000, 443, 0x02, nil)) == nil {
		t.Fatal("SYN dropped")
	}
	advance(2 * time.Hour)
	if do(t, tr, hbTCP6(c, d6, 40000, 443, 0x10, nil)) == nil {
		t.Fatal("ACK dropped")
	}
	advance(time.Hour) // 3 h since the SYN, 1 h since the ACK: past the idle clock only
	if lf := tr.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("session expired %v after its last packet: %+v", time.Hour, lf)
	}
	if e := flowOf(t, tr, "tcp"); e.IdleS != 3*3600 {
		t.Fatalf("idle_s=%d, want %d", e.IdleS, 3*3600)
	}
	advance(TCPIdleTimeout)
	do(t, tr, hbUDP6(c, d6, 5000, 53, nil)) // any packet runs the sweep
	if lf := tr.LiveFlows(); lf.TCPLive != 0 {
		t.Fatalf("session kept past its idle timeout: %+v", lf)
	}
}

// An ICMP error carries no session payload: it adds to neither byte counter
// (the v6 to v4 direction used to add to bytes_from_ipv4).
func TestTranslateICMPErrorBytesNotCounted(t *testing.T) {
	tr := hbTR(t, 0, nil)
	_, out, pport := hbUDPFlow(t, tr, []byte("q"))
	rep := do(t, tr, hbUDP4(testDst(), testPool(), 53, pport, hbPayload(20)))
	if rep == nil {
		t.Fatal("reply dropped")
	}
	if e := flowOf(t, tr, "udp"); e.BytesToIPv4 != 1 || e.BytesFromIPv4 != 20 {
		t.Fatalf("before the errors: %+v", e)
	}
	// ICMPv4 destination unreachable from a router, quoting what we sent.
	if do(t, tr, hbICMP4(testDst(), testPool(), 3, 3, 0, out)) == nil {
		t.Fatal("v4 error dropped")
	}
	// ICMPv6 destination unreachable from the client, quoting what the client got.
	if do(t, tr, hbICMP6(testClient(), embedDst(testDst()), 1, 4, 0, rep)) == nil {
		t.Fatal("v6 error dropped")
	}
	if e := flowOf(t, tr, "udp"); e.BytesToIPv4 != 1 || e.BytesFromIPv4 != 20 {
		t.Fatalf("after one error each way: %+v, want to=1 from=20 unchanged", e)
	}
}
