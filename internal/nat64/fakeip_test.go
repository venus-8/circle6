package nat64

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/venus-8/circle6/internal/nat64/api"
	"github.com/venus-8/circle6/internal/nat64/api/apitest"
)

func fakePrefix() netip.Prefix { return netip.MustParsePrefix("2001:db8:f::/64") }

func fakeSrc() netip.Addr { return netip.MustParseAddr("2001:db8:1::1") }

func fakeReal() netip.Addr { return netip.MustParseAddr("2001:db8:2::1") }

func fakeDst() netip.Addr { return netip.MustParseAddr("2001:db8:f::10") }

func newFakeTR(t *testing.T, max int, ttl time.Duration, entries int, now func() time.Time, ifaces func() ([]net.Addr, error)) *Translator {
	t.Helper()
	return newFakeRange(t, fakeSrc(), fakeSrc(), max, ttl, entries, now, ifaces)
}

func newFakeRange(t *testing.T, from, to netip.Addr, max int, ttl time.Duration, entries int, now func() time.Time, ifaces func() ([]net.Addr, error)) *Translator {
	t.Helper()
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	if entries == 0 {
		entries = 64
	}
	if ifaces == nil {
		ifaces = func() ([]net.Addr, error) { return nil, nil }
	}
	tr, err := NewTranslator(TranslateConfig{
		Prefix:         testPrefix(),
		PoolFrom:       testPool(),
		PoolTo:         testPool(),
		MaxFlows:       max,
		Now:            now,
		InterfaceAddrs: ifaces,
		FakeIP: &FakeIPConfig{
			Prefix:     fakePrefix(),
			SourceFrom: from,
			SourceTo:   to,
			TTL:        ttl,
			MaxEntries: entries,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func putFake(t *testing.T, tr *Translator, fake, real string, ttl int) FakeIPEntry {
	t.Helper()
	code, body, msg := tr.FakeIPPut(fake, real, ttl)
	if code != fakeOK {
		t.Fatalf("put %s: %d %s", fake, code, msg)
	}
	e, ok := body.(FakeIPEntry)
	if !ok {
		t.Fatalf("put body %T", body)
	}
	return e
}

func wantPut(t *testing.T, tr *Translator, fake, real string, ttl int, code int, msg string) {
	t.Helper()
	got, _, errMsg := tr.FakeIPPut(fake, real, ttl)
	if got != code || !strings.Contains(errMsg, msg) {
		t.Fatalf("put %s %s ttl %d: %d %q, want %d %q", fake, real, ttl, got, errMsg, code, msg)
	}
}

func tcpData(src, dst netip.Addr, sport, dport uint16, flags header.TCPFlags, seq uint32, payload []byte) []byte {
	tlen := header.TCPMinimumSize + len(payload)
	pkt := make([]byte, header.IPv6MinimumSize+tlen)
	seg := pkt[header.IPv6MinimumSize:]
	tcp := header.TCP(seg)
	tcp.Encode(&header.TCPFields{
		SrcPort: sport, DstPort: dport, SeqNum: seq,
		DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 65535,
	})
	copy(tcp.Payload(), payload)
	transportSum(header.TCPProtocolNumber, tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16()), seg)
	finishV6(pkt, src, dst, xTCP, 64, tlen)
	return pkt
}

func icmpErr6(src, dst netip.Addr, typ, code byte, rest uint32, quote []byte) []byte {
	tlen := header.ICMPv6MinimumSize + len(quote)
	pkt := make([]byte, header.IPv6MinimumSize+tlen)
	seg := pkt[header.IPv6MinimumSize:]
	seg[0], seg[1] = typ, code
	binary.BigEndian.PutUint32(seg[4:], rest)
	copy(seg[header.ICMPv6MinimumSize:], quote)
	icmp6Sum(seg, src, dst)
	finishV6(pkt, src, dst, uint8(header.ICMPv6ProtocolNumber), 64, tlen)
	return pkt
}

func icmp6SumOK(t *testing.T, src, dst netip.Addr, seg []byte) {
	t.Helper()
	if len(seg) < 4 {
		t.Fatal("icmp short")
	}
	got := binary.BigEndian.Uint16(seg[2:4])
	buf := append([]byte(nil), seg...)
	binary.BigEndian.PutUint16(buf[2:4], 0)
	want := header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: buf,
		Src:    tcpip.AddrFrom16(src.As16()),
		Dst:    tcpip.AddrFrom16(dst.As16()),
	})
	if got != want {
		t.Fatalf("icmp6 checksum %x, want %x", got, want)
	}
}

func v6TCP(t *testing.T, pkt []byte) (header.IPv6, header.TCP) {
	t.Helper()
	ip := v6OK(t, pkt)
	if ip.NextHeader() != xTCP || ip.HopLimit() != 63 {
		t.Fatalf("next %d hop %d", ip.NextHeader(), ip.HopLimit())
	}
	tcp := header.TCP(pkt[header.IPv6MinimumSize:])
	tcpSumOK(t, ip.SourceAddress(), ip.DestinationAddress(), tcp)
	return ip, tcp
}

func TestFakeIPTCP(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 0, nil, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	syn := tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1000, -1)
	out := do(t, tr, syn)
	ip, tcp := v6TCP(t, out)
	if addrOf(ip.SourceAddress()) != fakeSrc() || addrOf(ip.DestinationAddress()) != fakeReal() {
		t.Fatalf("syn %v -> %v", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()))
	}
	if tcp.SourcePort() != 1024 || tcp.DestinationPort() != 80 || tcp.Flags()&header.TCPFlagSyn == 0 {
		t.Fatalf("syn ports %d -> %d flags %x", tcp.SourcePort(), tcp.DestinationPort(), tcp.Flags())
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 || lf.UDPLive != 0 || lf.PingsInFlight != 0 {
		t.Fatalf("live %+v", lf)
	}
	if flows := tr.Flows(); len(flows.Flows) != 0 || flows.TCPLive != 1 {
		t.Fatalf("flows list %+v", flows)
	}

	up := tcpData(testClient(), fakeDst(), 40000, 80, header.TCPFlagAck, 1001, []byte("ping"))
	out = do(t, tr, up)
	ip, tcp = v6TCP(t, out)
	if addrOf(ip.DestinationAddress()) != fakeReal() || tcp.SourcePort() != 1024 || string(tcp.Payload()) != "ping" {
		t.Fatalf("data out")
	}

	down := tcpData(fakeReal(), fakeSrc(), 80, 1024, header.TCPFlagAck, 50, []byte("pong"))
	back := do(t, tr, down)
	ip, tcp = v6TCP(t, back)
	if addrOf(ip.SourceAddress()) != fakeDst() || addrOf(ip.DestinationAddress()) != testClient() {
		t.Fatalf("data back %v -> %v", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()))
	}
	if tcp.SourcePort() != 80 || tcp.DestinationPort() != 40000 || string(tcp.Payload()) != "pong" {
		t.Fatalf("data back ports %d -> %d %q", tcp.SourcePort(), tcp.DestinationPort(), tcp.Payload())
	}

	rst := tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagRst|header.TCPFlagAck, 1005, -1)
	if do(t, tr, rst) == nil {
		t.Fatal("rst dropped")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 0 {
		t.Fatalf("rst left %+v", lf)
	}
	if do(t, tr, up) != nil {
		t.Fatal("data after rst forwarded")
	}
	st, on := tr.FakeIPStatus()
	if !on || st.NoSession != 1 || st.NoFakeIPMapping != 0 || st.Entries != 1 {
		t.Fatalf("status %+v on %v", st, on)
	}
}

func TestFakeIPUDP(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 0, nil, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	// A reply before any session is a counted miss, not a mapping miss.
	stray := udpPkt(fakeReal(), fakeSrc(), 53, 1024, []byte("z"))
	if do(t, tr, stray) != nil {
		t.Fatal("stray reply forwarded")
	}
	out := do(t, tr, udpPkt(testClient(), fakeDst(), 5000, 53, []byte("hi")))
	ip := v6OK(t, out)
	if ip.HopLimit() != 63 || addrOf(ip.SourceAddress()) != fakeSrc() || addrOf(ip.DestinationAddress()) != fakeReal() {
		t.Fatalf("udp %v -> %v hop %d", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), ip.HopLimit())
	}
	seg := out[header.IPv6MinimumSize:]
	udpSumOK(t, ip.SourceAddress(), ip.DestinationAddress(), seg)
	if binary.BigEndian.Uint16(seg[0:2]) != 1024 || binary.BigEndian.Uint16(seg[2:4]) != 53 || string(seg[8:]) != "hi" {
		t.Fatalf("udp out %d -> %d %q", binary.BigEndian.Uint16(seg[0:2]), binary.BigEndian.Uint16(seg[2:4]), seg[8:])
	}
	back := do(t, tr, udpPkt(fakeReal(), fakeSrc(), 53, 1024, []byte("yo")))
	ip = v6OK(t, back)
	seg = back[header.IPv6MinimumSize:]
	udpSumOK(t, ip.SourceAddress(), ip.DestinationAddress(), seg)
	if addrOf(ip.SourceAddress()) != fakeDst() || addrOf(ip.DestinationAddress()) != testClient() {
		t.Fatalf("udp back %v -> %v", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()))
	}
	if binary.BigEndian.Uint16(seg[0:2]) != 53 || binary.BigEndian.Uint16(seg[2:4]) != 5000 || string(seg[8:]) != "yo" {
		t.Fatalf("udp back ports")
	}
	if lf := tr.LiveFlows(); lf.UDPLive != 1 {
		t.Fatalf("live %+v", lf)
	}
	st, _ := tr.FakeIPStatus()
	if st.NoSession != 1 {
		t.Fatalf("status %+v", st)
	}
}

func TestFakeIPEcho(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 0, nil, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	out := do(t, tr, echoPkt(testClient(), fakeDst(), 128, 7, 1, []byte("e")))
	ip := v6OK(t, out)
	seg := out[header.IPv6MinimumSize:]
	icmp6SumOK(t, addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), seg)
	if addrOf(ip.SourceAddress()) != fakeSrc() || addrOf(ip.DestinationAddress()) != fakeReal() || ip.HopLimit() != 63 {
		t.Fatalf("echo %v -> %v hop %d", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), ip.HopLimit())
	}
	if seg[0] != 128 || binary.BigEndian.Uint16(seg[4:6]) != 7 || string(seg[8:]) != "e" {
		t.Fatalf("echo out type %d id %d", seg[0], binary.BigEndian.Uint16(seg[4:6]))
	}
	back := do(t, tr, echoPkt(fakeReal(), fakeSrc(), 129, 7, 1, []byte("e")))
	ip = v6OK(t, back)
	seg = back[header.IPv6MinimumSize:]
	icmp6SumOK(t, addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), seg)
	if addrOf(ip.SourceAddress()) != fakeDst() || addrOf(ip.DestinationAddress()) != testClient() || seg[0] != 129 {
		t.Fatalf("echo back %v -> %v type %d", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), seg[0])
	}
	if binary.BigEndian.Uint16(seg[4:6]) != 7 {
		t.Fatalf("echo id %d", binary.BigEndian.Uint16(seg[4:6]))
	}
	if lf := tr.LiveFlows(); lf.PingsInFlight != 1 || lf.TCPLive != 0 {
		t.Fatalf("live %+v", lf)
	}
	// The preferred echo id is outside the port window, so a TCP session still gets 1024.
	syn := do(t, tr, tcpPkt(testClient(), fakeDst(), 40001, 80, header.TCPFlagSyn, 1, -1))
	_, tcp := v6TCP(t, syn)
	if tcp.SourcePort() != 1024 {
		t.Fatalf("tcp port %d after echo id 7", tcp.SourcePort())
	}
}

func TestFakeIPICMPError(t *testing.T) {
	now, advance := fakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC))
	tr := newFakeTR(t, 0, 0, 0, now, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 600)
	out := do(t, tr, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1000, -1))
	if out == nil {
		t.Fatal("syn dropped")
	}

	// Network quotes the packet we sent. The quote comes back to the client.
	got := do(t, tr, icmpErr6(fakeReal(), fakeSrc(), 1, 4, 0, out))
	ip := v6OK(t, got)
	if addrOf(ip.SourceAddress()) != fakeDst() || addrOf(ip.DestinationAddress()) != testClient() || ip.HopLimit() != 63 {
		t.Fatalf("unreach outer %v -> %v hop %d", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), ip.HopLimit())
	}
	icmp := got[header.IPv6MinimumSize:]
	icmp6SumOK(t, addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), icmp)
	if icmp[0] != 1 || icmp[1] != 4 {
		t.Fatalf("unreach type %d code %d", icmp[0], icmp[1])
	}
	emb := header.IPv6(icmp[header.ICMPv6MinimumSize:])
	if addrOf(emb.SourceAddress()) != testClient() || addrOf(emb.DestinationAddress()) != fakeDst() {
		t.Fatalf("unreach quote %v -> %v", addrOf(emb.SourceAddress()), addrOf(emb.DestinationAddress()))
	}
	qseg := icmp[header.ICMPv6MinimumSize+header.IPv6MinimumSize:]
	if binary.BigEndian.Uint16(qseg[0:2]) != 40000 || binary.BigEndian.Uint16(qseg[2:4]) != 80 {
		t.Fatalf("unreach ports %d -> %d", binary.BigEndian.Uint16(qseg[0:2]), binary.BigEndian.Uint16(qseg[2:4]))
	}
	tcpSumOK(t, emb.SourceAddress(), emb.DestinationAddress(), qseg)

	// Client quotes the packet it would have seen. The quote goes on to real.
	seen := tcpPkt(fakeDst(), testClient(), 80, 40000, header.TCPFlagSyn|header.TCPFlagAck, 50, -1)
	got = do(t, tr, icmpErr6(testClient(), fakeDst(), 2, 0, 1280, seen))
	ip = v6OK(t, got)
	if addrOf(ip.SourceAddress()) != fakeSrc() || addrOf(ip.DestinationAddress()) != fakeReal() {
		t.Fatalf("ptb outer %v -> %v", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()))
	}
	icmp = got[header.IPv6MinimumSize:]
	icmp6SumOK(t, addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()), icmp)
	if icmp[0] != 2 || binary.BigEndian.Uint32(icmp[4:8]) != 1280 {
		t.Fatalf("ptb type %d mtu %d", icmp[0], binary.BigEndian.Uint32(icmp[4:8]))
	}
	emb = header.IPv6(icmp[header.ICMPv6MinimumSize:])
	if addrOf(emb.SourceAddress()) != fakeReal() || addrOf(emb.DestinationAddress()) != fakeSrc() {
		t.Fatalf("ptb quote %v -> %v", addrOf(emb.SourceAddress()), addrOf(emb.DestinationAddress()))
	}
	qseg = icmp[header.ICMPv6MinimumSize+header.IPv6MinimumSize:]
	if binary.BigEndian.Uint16(qseg[0:2]) != 80 || binary.BigEndian.Uint16(qseg[2:4]) != 1024 {
		t.Fatalf("ptb ports %d -> %d", binary.BigEndian.Uint16(qseg[0:2]), binary.BigEndian.Uint16(qseg[2:4]))
	}
	tcpSumOK(t, emb.SourceAddress(), emb.DestinationAddress(), qseg)

	// A quote cut to the IPv6 header plus 8 transport bytes still rewrites the port.
	short := append([]byte(nil), out[:header.IPv6MinimumSize+8]...)
	got = do(t, tr, icmpErr6(fakeReal(), fakeSrc(), 1, 4, 0, short))
	if got == nil {
		t.Fatal("truncated quote dropped")
	}
	icmp = got[header.IPv6MinimumSize:]
	qseg = icmp[header.ICMPv6MinimumSize+header.IPv6MinimumSize:]
	if binary.BigEndian.Uint16(qseg[0:2]) != 40000 {
		t.Fatalf("truncated sport %d", binary.BigEndian.Uint16(qseg[0:2]))
	}

	// The error does not refresh the session: it still idles out from the SYN.
	advance(TCPIdleTimeout - time.Second)
	if do(t, tr, icmpErr6(fakeReal(), fakeSrc(), 1, 4, 0, out)) == nil {
		t.Fatal("error near idle dropped")
	}
	advance(2 * time.Second)
	ack := tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagAck, 1001, -1)
	if do(t, tr, ack) != nil {
		t.Fatal("session refreshed by icmp error")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 0 {
		t.Fatalf("session still live %+v", lf)
	}
}

func TestFakeIPMappingExpiry(t *testing.T) {
	now, advance := fakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC))
	tr := newFakeTR(t, 0, 10*time.Minute, 0, now, nil)
	e := putFake(t, tr, fakeDst().String(), fakeReal().String(), 30)
	if e.ExpiresInS != 30 || e.Real != fakeReal().String() {
		t.Fatalf("entry %+v", e)
	}
	capped := putFake(t, tr, "2001:db8:f::11", fakeReal().String(), 10000)
	if capped.ExpiresInS != int64((10*time.Minute)/time.Second) {
		t.Fatalf("capped ttl %d", capped.ExpiresInS)
	}
	out := do(t, tr, udpPkt(testClient(), fakeDst(), 5000, 53, []byte("ab")))
	if out == nil {
		t.Fatal("udp dropped")
	}
	sport := binary.BigEndian.Uint16(out[header.IPv6MinimumSize:])
	advance(31 * time.Second)
	again := do(t, tr, udpPkt(testClient(), fakeDst(), 5000, 53, []byte("ab")))
	if again == nil {
		t.Fatal("live session dropped after mapping expiry")
	}
	ip := v6OK(t, again)
	if addrOf(ip.DestinationAddress()) != fakeReal() || binary.BigEndian.Uint16(again[header.IPv6MinimumSize:]) != sport {
		t.Fatalf("after expiry %v port %d, want %v %d", addrOf(ip.DestinationAddress()), binary.BigEndian.Uint16(again[header.IPv6MinimumSize:]), fakeReal(), sport)
	}
	code, body, msg := tr.FakeIPGet()
	view, _ := body.(FakeIPView)
	if code != fakeOK || view.Count != 1 || len(view.Entries) != 1 || view.Entries[0].Fake != "2001:db8:f::11" {
		t.Fatalf("get after expiry %d %q %+v", code, msg, view)
	}
	if do(t, tr, udpPkt(testClient(), fakeDst(), 5001, 53, []byte("cd"))) != nil {
		t.Fatal("new sport forwarded without a mapping")
	}
	st, _ := tr.FakeIPStatus()
	if st.NoFakeIPMapping != 1 || st.Entries != 1 {
		t.Fatalf("status %+v", st)
	}
	if code, _, msg = tr.FakeIPDelete(fakeDst().String()); code != fakeMissing || msg != "not found" {
		t.Fatalf("delete expired %d %s", code, msg)
	}
}

func TestFakeIPTableFull(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 1, nil, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	code, _, msg := tr.FakeIPPut("2001:db8:f::11", fakeReal().String(), 60)
	if code != fakeFull || msg != "fakeip table full" {
		t.Fatalf("second %d %s", code, msg)
	}
	e := putFake(t, tr, fakeDst().String(), "2001:db8:2::2", 60)
	if e.Real != "2001:db8:2::2" {
		t.Fatalf("upsert %+v", e)
	}
	_, body, _ := tr.FakeIPGet()
	view := body.(FakeIPView)
	if view.Count != 1 || view.Entries[0].Real != "2001:db8:2::2" {
		t.Fatalf("view %+v", view)
	}
	st, on := tr.FakeIPStatus()
	if !on || st.Entries != 1 {
		t.Fatalf("status %+v", st)
	}
}

func TestFakeIPPutValidation(t *testing.T) {
	own := netip.MustParseAddr("2001:db8:9::1")
	var addrs []net.Addr
	tr := newFakeTR(t, 0, 0, 0, nil, func() ([]net.Addr, error) { return addrs, nil })
	wantPut(t, tr, "nope", fakeReal().String(), 60, fakeBad, "fake is not an IPv6 address")
	wantPut(t, tr, "192.0.2.1", fakeReal().String(), 60, fakeBad, "fake is not an IPv6 address")
	wantPut(t, tr, "2001:db8:f::1%eth0", fakeReal().String(), 60, fakeBad, "fake is not an IPv6 address")
	wantPut(t, tr, "::ffff:192.0.2.1", fakeReal().String(), 60, fakeBad, "fake is not an IPv6 address")
	wantPut(t, tr, "2001:db8:1::9", fakeReal().String(), 60, fakeBad, "fake is outside nat64.fakeip.prefix")
	wantPut(t, tr, fakeDst().String(), "nope", 60, fakeBad, "real is not a global unicast IPv6 address")
	// Go's IsGlobalUnicast is true for a ULA: it is a routable unicast, and a
	// home network's real address often is one. Link-local is not.
	if e := putFake(t, tr, "2001:db8:f::ee", "fd00::1", 60); e.Real != "fd00::1" {
		t.Fatalf("ula real %+v", e)
	}
	if c, _, m := tr.FakeIPDelete("2001:db8:f::ee"); c != fakeNoContent {
		t.Fatalf("delete ula %d %s", c, m)
	}
	wantPut(t, tr, fakeDst().String(), "fe80::1", 60, fakeBad, "real is not a global unicast IPv6 address")
	wantPut(t, tr, fakeDst().String(), "::1", 60, fakeBad, "real is not a global unicast IPv6 address")
	wantPut(t, tr, fakeDst().String(), "192.0.2.1", 60, fakeBad, "real is not a global unicast IPv6 address")
	wantPut(t, tr, fakeDst().String(), "ff02::1", 60, fakeBad, "real is not a global unicast IPv6 address")
	wantPut(t, tr, fakeDst().String(), "64:ff9b::1", 60, fakeBad, "real is inside the NAT64 prefix")
	wantPut(t, tr, fakeDst().String(), "2001:db8:f::20", 60, fakeBad, "real is inside nat64.fakeip.prefix")
	wantPut(t, tr, fakeDst().String(), fakeSrc().String(), 60, fakeBad, "real is inside nat64.fakeip.source")
	wantPut(t, tr, fakeDst().String(), fakeReal().String(), 0, fakeBad, "ttl_s must be positive")
	wantPut(t, tr, fakeDst().String(), fakeReal().String(), -1, fakeBad, "ttl_s must be positive")
	addrs = []net.Addr{&net.IPNet{IP: net.IP(own.AsSlice()), Mask: net.CIDRMask(128, 128)}}
	wantPut(t, tr, fakeDst().String(), own.String(), 60, fakeBad, "real is an own address of the host")

	off := newTR(t, 0)
	if c, _, m := off.FakeIPGet(); c != fakeMissing || m != "not found" {
		t.Fatalf("off get %d %s", c, m)
	}
	if c, _, m := off.FakeIPPut(fakeDst().String(), fakeReal().String(), 60); c != fakeMissing || m != "not found" {
		t.Fatalf("off put %d %s", c, m)
	}
	if c, _, m := off.FakeIPDelete(fakeDst().String()); c != fakeMissing || m != "not found" {
		t.Fatalf("off delete %d %s", c, m)
	}
	if _, on := off.FakeIPStatus(); on {
		t.Fatal("status object while off")
	}

	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	if c, _, m := tr.FakeIPDelete(fakeDst().String()); c != fakeNoContent || m != "" {
		t.Fatalf("delete %d %s", c, m)
	}
	if c, _, m := tr.FakeIPDelete(fakeDst().String()); c != fakeMissing || m != "not found" {
		t.Fatalf("delete again %d %s", c, m)
	}
	if c, _, m := tr.FakeIPDelete("not-an-ip"); c != fakeMissing {
		t.Fatalf("delete bad %d %s", c, m)
	}

	putFake(t, tr, "2001:db8:f::2", fakeReal().String(), 60)
	putFake(t, tr, "2001:db8:f::1", "2001:db8:2::9", 60)
	_, body, _ := tr.FakeIPGet()
	view := body.(FakeIPView)
	if view.Prefix != fakePrefix().String() || view.Source != fakeSrc().String() || view.Count != 2 {
		t.Fatalf("view %+v", view)
	}
	if view.Entries[0].Fake != "2001:db8:f::1" || view.Entries[1].Fake != "2001:db8:f::2" {
		t.Fatalf("sort %+v", view.Entries)
	}

	// An upsert that changes real does not move a session already open on the old real.
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	syn := do(t, tr, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1, -1))
	if syn == nil || addrOf(v6OK(t, syn).DestinationAddress()) != fakeReal() {
		t.Fatal("first syn")
	}
	putFake(t, tr, fakeDst().String(), "2001:db8:2::8", 60)
	data := do(t, tr, tcpData(testClient(), fakeDst(), 40000, 80, header.TCPFlagAck, 2, []byte("a")))
	if data == nil || addrOf(v6OK(t, data).DestinationAddress()) != fakeReal() {
		t.Fatal("old session moved")
	}
	syn2 := do(t, tr, tcpPkt(testClient(), fakeDst(), 40001, 80, header.TCPFlagSyn, 1, -1))
	if syn2 == nil || addrOf(v6OK(t, syn2).DestinationAddress()) != netip.MustParseAddr("2001:db8:2::8") {
		t.Fatal("new sport did not take the new real")
	}
}

func TestFakeIPOffUnchanged(t *testing.T) {
	a := newTR(t, 0)
	b := newTR(t, 0)
	pkt := tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1000, -1)
	if !bytes.Equal(do(t, a, pkt), do(t, b, pkt)) {
		t.Fatal("two off translators diverged")
	}
	toFake := tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1000, -1)
	if do(t, a, toFake) != nil || do(t, b, toFake) != nil {
		t.Fatal("packet to a fake prefix forwarded while the feature is off")
	}
	if lf := a.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("off live %+v", lf)
	}
}

func TestFakeIPLeavesIPv4Path(t *testing.T) {
	off := newTR(t, 0)
	on := newFakeTR(t, 0, 0, 0, nil, nil)
	pkt := tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1000, -1)
	a, b := do(t, off, pkt), do(t, on, pkt)
	if a == nil || !bytes.Equal(a, b) {
		t.Fatal("ipv4 translate changed while fakeip is on")
	}
	ip := v4OK(t, a)
	if binary.BigEndian.Uint16(a[4:6]) != 1 {
		t.Fatalf("ip id %d", binary.BigEndian.Uint16(a[4:6]))
	}
	tcp := header.TCP(a[ip.HeaderLength():])
	if tcp.SourcePort() != 1024 {
		t.Fatalf("pool port %d", tcp.SourcePort())
	}
	if do(t, on, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1, -1)) != nil {
		t.Fatal("unmapped fake forwarded")
	}
	st, onFlag := on.FakeIPStatus()
	if !onFlag || st.NoFakeIPMapping != 1 || st.Entries != 0 {
		t.Fatalf("status %+v", st)
	}
	if lf := on.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("fake drop created no ipv4 session, live %+v", lf)
	}
}

func TestFakeIPCap(t *testing.T) {
	tr := newFakeTR(t, 1, 0, 0, nil, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	if do(t, tr, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1, -1)) == nil {
		t.Fatal("fake syn dropped under the cap")
	}
	rst := do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40001, 80, header.TCPFlagSyn, 1, -1))
	if rst == nil || header.IPVersion(rst) != header.IPv6Version {
		t.Fatal("ipv4 syn at cap was not refused")
	}
	if header.TCP(rst[header.IPv6MinimumSize:]).Flags()&header.TCPFlagRst == 0 {
		t.Fatal("cap refusal is not rst")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("live %+v", lf)
	}

	tr = newFakeTR(t, 1, 0, 0, nil, nil)
	if do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1, -1)) == nil {
		t.Fatal("ipv4 syn dropped")
	}
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	rst = do(t, tr, tcpPkt(testClient(), fakeDst(), 40001, 80, header.TCPFlagSyn, 1, -1))
	ip := v6OK(t, rst)
	if addrOf(ip.SourceAddress()) != fakeDst() || header.TCP(rst[header.IPv6MinimumSize:]).Flags()&header.TCPFlagRst == 0 {
		t.Fatal("fake syn at cap was not rst from the fake address")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("live %+v", lf)
	}

	tr = newFakeTR(t, 1, 0, 0, nil, nil)
	if do(t, tr, tcpPkt(testClient(), embedDst(testDst()), 40000, 80, header.TCPFlagSyn, 1, -1)) == nil {
		t.Fatal("ipv4 syn dropped")
	}
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	if do(t, tr, udpPkt(testClient(), fakeDst(), 5000, 53, []byte("x"))) != nil {
		t.Fatal("udp at cap forwarded")
	}
	st, _ := tr.FakeIPStatus()
	if st.NoFakeIPMapping != 0 || st.NoSession != 0 {
		t.Fatalf("cap drop counted %+v", st)
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 || lf.UDPLive != 0 {
		t.Fatalf("live %+v", lf)
	}
}

func TestFakeIPFragment(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 0, nil, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	frag := udpPkt(testClient(), fakeDst(), 5000, 53, []byte("q"))
	frag[6] = 44
	if do(t, tr, frag) != nil {
		t.Fatal("fragment forwarded")
	}
	low := udpPkt(testClient(), fakeDst(), 5000, 53, []byte("q"))
	low[7] = 1
	if do(t, tr, low) != nil {
		t.Fatal("hop 1 forwarded")
	}
	st, _ := tr.FakeIPStatus()
	if st.NoFakeIPMapping != 0 || st.NoSession != 0 {
		t.Fatalf("bad packet counted %+v", st)
	}
	if do(t, tr, udpPkt(testClient(), fakeDst(), 5000, 53, []byte("q"))) == nil {
		t.Fatal("good udp dropped")
	}
}

func TestFakeIPFlowLog(t *testing.T) {
	var buf bytes.Buffer
	debug := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	now, advance := fakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC))
	tr := newFakeTR(t, 0, 0, 0, now, nil)
	tr.log = debug
	// ttl stays above UDPIdleTimeout (the config cap is 10m) so the second
	// datagram is a new session, not a mapping miss.
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 600)
	if do(t, tr, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1, -1)) == nil {
		t.Fatal("syn")
	}
	if do(t, tr, tcpData(testClient(), fakeDst(), 40000, 80, header.TCPFlagAck, 2, []byte("ping"))) == nil {
		t.Fatal("up")
	}
	if do(t, tr, tcpData(fakeReal(), fakeSrc(), 80, 1024, header.TCPFlagAck, 9, []byte("pong"))) == nil {
		t.Fatal("down")
	}
	if do(t, tr, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagRst, 3, -1)) == nil {
		t.Fatal("rst")
	}
	line := buf.String()
	if !strings.Contains(line, "msg=flow") || !strings.Contains(line, "result=rst") || !strings.Contains(line, "bytes_up=4") || !strings.Contains(line, "bytes_down=4") {
		t.Fatalf("rst flow line %q", line)
	}
	if !strings.Contains(line, "proto=tcp") || !strings.Contains(line, "[2001:db8::10]:40000") || !strings.Contains(line, "[2001:db8:2::1]:80") {
		t.Fatalf("rst flow addrs %q", line)
	}

	buf.Reset()
	if do(t, tr, udpPkt(testClient(), fakeDst(), 5000, 53, []byte("z"))) == nil {
		t.Fatal("udp")
	}
	advance(UDPIdleTimeout)
	if do(t, tr, udpPkt(testClient(), fakeDst(), 5001, 53, []byte("z"))) == nil {
		t.Fatal("udp after idle")
	}
	if !strings.Contains(buf.String(), "result=idle") || !strings.Contains(buf.String(), "proto=udp") {
		t.Fatalf("idle flow line %q", buf.String())
	}

	buf.Reset()
	tr.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if do(t, tr, tcpPkt(testClient(), fakeDst(), 40002, 80, header.TCPFlagSyn, 1, -1)) == nil {
		t.Fatal("syn info")
	}
	if do(t, tr, tcpPkt(testClient(), fakeDst(), 40002, 80, header.TCPFlagRst, 2, -1)) == nil {
		t.Fatal("rst info")
	}
	if strings.Contains(buf.String(), "msg=flow") {
		t.Fatalf("info logged a flow: %q", buf.String())
	}
}

func TestFakeIPULAClient(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 0, nil, nil)
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	ula := netip.MustParseAddr("fd00::10")
	out := do(t, tr, udpPkt(ula, fakeDst(), 5000, 53, []byte("u")))
	ip := v6OK(t, out)
	if addrOf(ip.DestinationAddress()) != fakeReal() || addrOf(ip.SourceAddress()) != fakeSrc() {
		t.Fatalf("ula %v -> %v", addrOf(ip.SourceAddress()), addrOf(ip.DestinationAddress()))
	}
	back := do(t, tr, udpPkt(fakeReal(), fakeSrc(), 53, 1024, []byte("u")))
	ip = v6OK(t, back)
	if addrOf(ip.DestinationAddress()) != ula {
		t.Fatalf("ula back %v", addrOf(ip.DestinationAddress()))
	}
}

func TestFakeIPSourceRange(t *testing.T) {
	from := netip.MustParseAddr("2001:db8:1::1")
	to := netip.MustParseAddr("2001:db8:1::2")
	tr := newFakeRange(t, from, to, 0, 0, 0, nil, nil)
	tr.fake.portLo = 1024
	tr.fake.portHi = 1024
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	first := do(t, tr, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1, -1))
	ip, tcp := v6TCP(t, first)
	if addrOf(ip.SourceAddress()) != from || tcp.SourcePort() != 1024 {
		t.Fatalf("first %v:%d", addrOf(ip.SourceAddress()), tcp.SourcePort())
	}
	second := do(t, tr, tcpPkt(testClient(), fakeDst(), 40001, 80, header.TCPFlagSyn, 1, -1))
	ip, tcp = v6TCP(t, second)
	if addrOf(ip.SourceAddress()) != to || tcp.SourcePort() != 1024 {
		t.Fatalf("second %v:%d", addrOf(ip.SourceAddress()), tcp.SourcePort())
	}
	third := do(t, tr, tcpPkt(testClient(), fakeDst(), 40002, 80, header.TCPFlagSyn, 1, -1))
	ip = v6OK(t, third)
	if addrOf(ip.SourceAddress()) != fakeDst() || header.TCP(third[header.IPv6MinimumSize:]).Flags()&header.TCPFlagRst == 0 {
		t.Fatal("third session was not refused")
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 2 {
		t.Fatalf("live %+v", lf)
	}
}

func TestFakeIPAlias(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 0, nil, nil)
	other := netip.MustParseAddr("2001:db8:f::11")
	putFake(t, tr, fakeDst().String(), fakeReal().String(), 60)
	putFake(t, tr, other.String(), fakeReal().String(), 60)
	a := do(t, tr, tcpPkt(testClient(), fakeDst(), 40000, 80, header.TCPFlagSyn, 1, -1))
	_, tcp := v6TCP(t, a)
	if tcp.SourcePort() != 1024 {
		t.Fatalf("port %d", tcp.SourcePort())
	}
	b := do(t, tr, tcpPkt(testClient(), other, 40000, 80, header.TCPFlagSyn, 1, -1))
	ip, tcp := v6TCP(t, b)
	if tcp.SourcePort() != 1024 || addrOf(ip.DestinationAddress()) != fakeReal() {
		t.Fatalf("alias %v port %d", addrOf(ip.DestinationAddress()), tcp.SourcePort())
	}
	if lf := tr.LiveFlows(); lf.TCPLive != 1 {
		t.Fatalf("live %+v", lf)
	}
	back := do(t, tr, tcpPkt(fakeReal(), fakeSrc(), 80, 1024, header.TCPFlagSyn|header.TCPFlagAck, 9, -1))
	ip, _ = v6TCP(t, back)
	if addrOf(ip.SourceAddress()) != fakeDst() {
		t.Fatalf("reply restored %v", addrOf(ip.SourceAddress()))
	}
}

func TestFakeIPHTTP(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 0, nil, nil)
	dir := t.TempDir()
	files := apitest.Write(t, dir)
	srv, err := api.New(api.Options{
		Service: "circle6-test",
		Listen:  netip.MustParseAddrPort("[::1]:0"),
		TLSCert: files.TLSCert, TLSKey: files.TLSKey, JWTKey: files.JWTKey,
		Config:  func() any { return map[string]any{} },
		Status:  func() any { return map[string]any{} },
		Started: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Handle(api.FakeIPName, api.FakeIP(tr))
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	tok, err := api.Mint(files.Key, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client := apitest.Client()
	call := func(method, path, body string, auth bool) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, "https://"+srv.Addr().String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}
	if code, _ := call(http.MethodPut, "/v1/fakeip", `{"fake":"2001:db8:f::10","real":"2001:db8:2::1","ttl_s":30}`, false); code != http.StatusUnauthorized {
		t.Fatalf("no token %d", code)
	}
	code, body := call(http.MethodPut, "/v1/fakeip", `{"fake":"2001:db8:f::10","real":"2001:db8:2::1","ttl_s":30}`, true)
	if code != http.StatusOK || !strings.Contains(string(body), `"fake":"2001:db8:f::10"`) || !strings.Contains(string(body), `"expires_in_s":`) {
		t.Fatalf("put %d %s", code, body)
	}
	code, body = call(http.MethodGet, "/v1/fakeip", "", true)
	var view FakeIPView
	if err := json.Unmarshal(body, &view); err != nil || code != http.StatusOK || view.Count != 1 || view.Entries[0].Real != "2001:db8:2::1" {
		t.Fatalf("get %d %s %v", code, body, err)
	}
	if view.Prefix != "2001:db8:f::/64" || view.Source != "2001:db8:1::1" {
		t.Fatalf("view %+v", view)
	}
	code, body = call(http.MethodDelete, "/v1/fakeip/2001:db8:f::10", "", true)
	if code != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("delete %d %q", code, body)
	}
	code, body = call(http.MethodDelete, "/v1/fakeip/2001:db8:f::10", "", true)
	if code != http.StatusNotFound || !strings.Contains(string(body), "not found") {
		t.Fatalf("delete again %d %s", code, body)
	}
	code, body = call(http.MethodPut, "/v1/fakeip", `{"fake":"2001:db8::1","real":"2001:db8:2::1","ttl_s":30}`, true)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "outside nat64.fakeip.prefix") {
		t.Fatalf("bad fake %d %s", code, body)
	}
}

func TestFakeIPConcurrentPut(t *testing.T) {
	tr := newFakeTR(t, 0, 0, 200, nil, nil)
	var wg sync.WaitGroup
	for i := 1; i <= 100; i++ {
		wg.Add(2)
		n := i
		go func() {
			defer wg.Done()
			fake := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, byte(n >> 8), byte(n)}).String()
			_, _, _ = tr.FakeIPPut(fake, fakeReal().String(), 60)
		}()
		go func() {
			defer wg.Done()
			fake := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0x0f, 0, 0, 0, 0, 0, 0, 0, 0, byte(n >> 8), byte(n)})
			pkt := udpPkt(testClient(), fake, uint16(20000+n), 53, []byte("x"))
			out := make([]byte, 2048)
			_ = tr.translate(pkt, out)
		}()
	}
	wg.Wait()
	if _, body, msg := tr.FakeIPGet(); body == nil {
		t.Fatal(msg)
	}
}
