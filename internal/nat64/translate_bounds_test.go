package nat64

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// Resource bounds of the translate session table (#246): echo sessions count
// against the cap, allocation at a full pool does not scan, and sources that are
// not unicast clients get no session.

func echoReq(client, dst4 netip.Addr, id uint32) []byte {
	return hbICMP6(client, embedDst(dst4), 128, 0, id<<16, nil)
}

func fakeClock(start time.Time) (now func() time.Time, advance func(time.Duration)) {
	cur := start
	return func() time.Time { return cur }, func(d time.Duration) { cur = cur.Add(d) }
}

func isV6(p []byte) bool { return len(p) > 0 && p[0]>>4 == 6 }

func TestTranslateEchoCountsAgainstCap(t *testing.T) {
	c := testClient()

	// 500 echo ids against MaxFlows=2: exactly two sessions.
	tr := hbTR(t, 2, nil)
	ok := 0
	for id := uint32(1); id <= 500; id++ {
		if do(t, tr, echoReq(c, testDst(), id)) != nil {
			ok++
		}
	}
	if ok != 2 || len(tr.sessions) != 2 {
		t.Fatalf("MaxFlows=2: %d of 500 echo sessions created, %d in the table", ok, len(tr.sessions))
	}
	if lf := tr.LiveFlows(); lf.PingsInFlight != 2 || lf.Max != 2 || lf.TCPLive != 0 || lf.UDPLive != 0 {
		t.Fatalf("gauge %+v", lf)
	}

	// One client, one id, 3000 servers: one session per server counts.
	tr = hbTR(t, 1, nil)
	ok = 0
	for i := 0; i < 3000; i++ {
		dst := netip.AddrFrom4([4]byte{20, byte(i >> 16), byte(i >> 8), byte(i)})
		if do(t, tr, echoReq(c, dst, 0x0101)) != nil {
			ok++
		}
	}
	if ok != 1 || len(tr.sessions) != 1 {
		t.Fatalf("MaxFlows=1: %d of 3000 echo sessions created, %d in the table", ok, len(tr.sessions))
	}

	// A table full of echo sessions refuses TCP (RST) and UDP (drop) as at any cap.
	if rst := do(t, tr, hbTCP6(c, embedDst(testDst()), 40000, 80, 0x02, nil)); !isV6(rst) || rst[40+13]&0x04 == 0 {
		t.Fatalf("SYN at a cap full of echo: % x", rst)
	}
	if do(t, tr, hbUDP6(c, embedDst(testDst()), 5000, 53, []byte("q"))) != nil {
		t.Fatal("UDP admitted at a cap full of echo")
	}
	// And the other way round: TCP/UDP at the cap refuse echo.
	tr = hbTR(t, 1, nil)
	hbUDPFlow(t, tr, []byte("q"))
	if do(t, tr, echoReq(c, testDst(), 7)) != nil {
		t.Fatal("echo admitted over a cap full of UDP")
	}
}

func TestTranslateEchoFreesCapSlot(t *testing.T) {
	now, advance := fakeClock(time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC))
	tr := hbTR(t, 1, now)
	c := testClient()
	if do(t, tr, echoReq(c, testDst(), 1)) == nil {
		t.Fatal("first echo dropped")
	}
	if do(t, tr, echoReq(c, testDst(), 2)) != nil {
		t.Fatal("second echo admitted at the cap")
	}
	advance(icmpQueryIdle + time.Second)
	if do(t, tr, echoReq(c, testDst(), 2)) == nil {
		t.Fatal("echo dropped after the first expired")
	}
	if lf := tr.LiveFlows(); lf.PingsInFlight != 1 {
		t.Fatalf("gauge after expiry and reuse %+v", lf)
	}
	advance(icmpQueryIdle + time.Second)
	if do(t, tr, hbUDP6(c, embedDst(testDst()), 5000, 53, []byte("q"))) == nil {
		t.Fatal("udp dropped after the echo expired")
	}
	if lf := tr.LiveFlows(); lf.PingsInFlight != 0 || lf.UDPLive != 1 {
		t.Fatalf("gauge %+v", lf)
	}
}

// SYNs at a pool with no free port must not walk the session table or the port
// range. The old code did both for every SYN (a full expire scan plus a walk of
// every address x port): about 32 ms each at 64512 sessions. Wall-clock bound
// with a wide margin: 200 refused SYNs take a few ms on the fixed code, even
// under -race, and seconds on the old code; the bound is 250 ms.
func TestTranslateExhaustionCost(t *testing.T) {
	now, _ := fakeClock(time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC))
	tr := hbTR(t, 0, now)
	c := testClient()
	for p := portFirst; p <= portLast; p++ {
		if do(t, tr, hbTCP6(c, embedDst(testDst()), uint16(p), 80, 0x02, nil)) == nil {
			t.Fatalf("fill: port %d dropped", p)
		}
	}
	if len(tr.sessions) != portLast-portFirst+1 {
		t.Fatalf("sessions %d", len(tr.sessions))
	}
	c2 := netip.MustParseAddr("2001:db8::2")
	const n = 200
	start := time.Now()
	for i := 0; i < n; i++ {
		out := do(t, tr, hbTCP6(c2, embedDst(testDst()), uint16(1024+i), 80, 0x02, nil))
		if !isV6(out) {
			t.Fatalf("SYN %d at a full pool: want RST, got % x", i, out)
		}
	}
	el := time.Since(start)
	t.Logf("%d refused SYNs at a full pool took %v", n, el)
	if el > 250*time.Millisecond {
		t.Fatalf("%d SYNs at a full pool took %v (%v each): allocation scans", n, el, el/n)
	}
}

// Freed slots are found again by the free list, in a window where echo ids take
// pool ports by preference.
func TestTranslateFreedPortsReused(t *testing.T) {
	now, advance := fakeClock(time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC))
	tr, err := NewTranslator(TranslateConfig{
		Prefix: testPrefix(), PoolFrom: netip.MustParseAddr("192.0.2.1"), PoolTo: netip.MustParseAddr("192.0.2.2"), Now: now,
		InterfaceAddrs: func() ([]net.Addr, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	tr.portLo, tr.portHi = 2000, 2002 // 2 addresses x 3 ports = 6 slots
	c := testClient()
	flows := func(base uint16, want int) map[netip.AddrPort]bool {
		t.Helper()
		got := map[netip.AddrPort]bool{}
		for i := 0; i < 8; i++ {
			out := do(t, tr, hbUDP6(c, embedDst(testDst()), base+uint16(i), 53, []byte("q")))
			if out == nil {
				continue
			}
			src, _ := netip.AddrFromSlice(out[12:16])
			ap := netip.AddrPortFrom(src, uint16(out[20])<<8|uint16(out[21]))
			if got[ap] {
				t.Fatalf("pool %v handed out twice", ap)
			}
			got[ap] = true
		}
		if len(got) != want {
			t.Fatalf("got %d slots %v, want %d", len(got), got, want)
		}
		return got
	}
	flows(5000, 6)
	advance(UDPIdleTimeout + 2*time.Second)
	flows(6000, 6) // every freed slot is found again, none twice
	advance(UDPIdleTimeout + 2*time.Second)

	// An echo id inside the window takes that slot by preference; the other five stay allocatable.
	if do(t, tr, echoReq(c, testDst(), 2001)) == nil {
		t.Fatal("echo dropped")
	}
	flows(7000, 5)
	advance(icmpQueryIdle + time.Second) // echo expires; the UDP flows are younger than their timeout
	flows(8000, 1)                       // the freed echo slot is found
	// A slot freed and taken again by echo several times does not pile up in the free list.
	advance(UDPIdleTimeout + 2*time.Second)
	for i := 0; i < 50; i++ {
		if do(t, tr, echoReq(c, testDst(), 2001)) == nil {
			t.Fatal("echo dropped")
		}
		advance(icmpQueryIdle + time.Second) // the next packet's sweep frees it
	}
	flows(9000, 6)
}

func TestTranslateDropsBadIPv6Sources(t *testing.T) {
	tr := hbTR(t, 0, nil)
	d6 := embedDst(testDst())
	for _, src := range []string{"ff02::1", "ff0e::1234", "::1", "::", "64:ff9b::808:808", "64:ff9b::1"} {
		s := netip.MustParseAddr(src)
		pkts := map[string][]byte{
			"tcp":  hbTCP6(s, d6, 40000, 80, 0x02, nil),
			"udp":  hbUDP6(s, d6, 5000, 53, []byte("q")),
			"echo": hbICMP6(s, d6, 128, 0, 1<<16, nil),
		}
		for name, p := range pkts {
			if out := do(t, tr, p); out != nil {
				t.Errorf("%s from %s translated: % x", name, src, out)
			}
		}
	}
	if len(tr.sessions) != 0 || len(tr.bibs) != 0 {
		t.Fatalf("sessions %d, bindings %d for dropped sources", len(tr.sessions), len(tr.bibs))
	}
	// An ordinary client still works.
	if do(t, tr, hbUDP6(testClient(), d6, 5000, 53, []byte("q"))) == nil {
		t.Fatal("client dropped")
	}
}
