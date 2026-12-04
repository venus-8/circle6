package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api/apitest"
	"github.com/venus-8/circle6/internal/cache"
	"github.com/venus-8/circle6/internal/dns64"
	"github.com/venus-8/circle6/internal/stats"
	"github.com/venus-8/circle6/internal/testnet"
	"github.com/venus-8/circle6/internal/upstream"
)

func TestMain(m *testing.M) { testnet.Main(m) }

// TestListenPairPortZeroCollision: with port 0 the TCP socket must take the UDP port the kernel
// picked, which another TCP listener may hold; the pair is retried instead of failing the bind.
func TestListenPairPortZeroCollision(t *testing.T) {
	var held []net.Listener
	t.Cleanup(func() {
		for _, l := range held {
			_ = l.Close()
		}
	})
	for range 200 {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, l)
	}
	for i := range 3000 {
		pc, ln, bound, err := listenPair(netip.MustParseAddrPort("[::1]:0"))
		if err != nil {
			t.Fatalf("listenPair #%d: %v", i, err)
		}
		if bound.Port() == 0 || ln.Addr().(*net.TCPAddr).AddrPort() != bound {
			t.Fatalf("listenPair #%d: udp %v, tcp %v", i, bound, ln.Addr())
		}
		_ = pc.Close()
		_ = ln.Close()
	}
}

type fakeUp func(q *dns.Msg) (*dns.Msg, error)

func (f fakeUp) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) { return f(q) }

func rr(name string, t uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: ttl}
}

// v4OnlyUp is an upstream whose names have no AAAA and one A record; "many.test" has 60 A records.
func v4OnlyUp(q *dns.Msg) (*dns.Msg, error) {
	r := new(dns.Msg)
	r.SetReply(q)
	name := q.Question[0].Name
	switch q.Question[0].Qtype {
	case dns.TypeA:
		n := 1
		if name == "many.test." {
			n = 60
		}
		for i := 0; i < n; i++ {
			r.Answer = append(r.Answer, &dns.A{Hdr: rr(name, dns.TypeA, 300), A: net.IPv4(93, 184, 216, byte(i+1))})
		}
	default:
		r.Ns = []dns.RR{&dns.SOA{Hdr: rr("test.", dns.TypeSOA, 60), Ns: "ns.test.", Mbox: "h.test.", Minttl: 5}}
	}
	return r, nil
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func start(t *testing.T, up fakeUp, logQueries bool, logOut io.Writer) netip.AddrPort {
	t.Helper()
	return startEx(t, up, logQueries, logOut, slog.LevelDebug)
}

func startEx(t *testing.T, up upstream.Exchanger, logQueries bool, logOut io.Writer, level slog.Level) netip.AddrPort {
	t.Helper()
	return startCounted(t, up, logQueries, logOut, level, nil)
}

func startCounted(t *testing.T, up upstream.Exchanger, logQueries bool, logOut io.Writer, level slog.Level, counters *stats.Counters) netip.AddrPort {
	t.Helper()
	return startPrefix(t, up, dns64.WellKnownPrefix, logQueries, logOut, level, counters)
}

// startPrefix is startCounted with the listener's DNS64 prefix chosen (zero: DNS64 off).
func startPrefix(t *testing.T, up upstream.Exchanger, prefix netip.Prefix, logQueries bool, logOut io.Writer, level slog.Level, counters *stats.Counters) netip.AddrPort {
	t.Helper()
	log := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: level}))
	res := dns64.New(up, prefix)
	s, err := Listen([]Bind{{Addr: netip.MustParseAddrPort("[::1]:0"), Res: res}}, logQueries, log)
	if err != nil {
		t.Fatal(err)
	}
	if counters != nil {
		s.SetStats(counters)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return s.Addrs()[0]
}

func ask(t *testing.T, network string, addr netip.AddrPort, q *dns.Msg) *dns.Msg {
	t.Helper()
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	r, _, err := c.Exchange(q, addr.String())
	if err != nil {
		t.Fatalf("%s query: %v", network, err)
	}
	return r
}

func question(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.RecursionDesired = true
	return q
}

func TestSynthesizedAAAAReachesClient(t *testing.T) {
	addr := start(t, v4OnlyUp, false, io.Discard)
	for _, network := range []string{"udp6", "tcp6"} {
		q := question("v4only.test.", dns.TypeAAAA)
		r := ask(t, network, addr, q)
		if r.Id != q.Id {
			t.Errorf("%s: client ID not restored: %d != %d", network, r.Id, q.Id)
		}
		if !r.RecursionAvailable || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("%s: RA=%v rcode=%d answer=%v", network, r.RecursionAvailable, r.Rcode, r.Answer)
		}
		aaaa, ok := r.Answer[0].(*dns.AAAA)
		if !ok || aaaa.AAAA.String() != "64:ff9b::5db8:d801" || aaaa.Hdr.Ttl != 60 {
			t.Errorf("%s: answer = %v", network, r.Answer[0])
		}
	}
}

func TestIPv4OnlyArpaServedLocally(t *testing.T) {
	addr := start(t, func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("must not be asked") }, false, io.Discard)
	r := ask(t, "udp6", addr, question("ipv4only.arpa.", dns.TypeAAAA))
	if len(r.Answer) != 2 {
		t.Errorf("answer = %v", r.Answer)
	}
}

func TestUDPTruncation(t *testing.T) {
	addr := start(t, v4OnlyUp, false, io.Discard)

	r := ask(t, "udp6", addr, question("many.test.", dns.TypeA))
	if !r.Truncated {
		t.Error("TC not set for an answer over 512 bytes without EDNS")
	}
	r.Compress = true // the wire form was compressed; Len measures what Compress says
	if n := r.Len(); n > 512 || len(r.Answer) >= 60 {
		t.Errorf("UDP answer is %d bytes, over 512", n)
	}

	r = ask(t, "tcp6", addr, question("many.test.", dns.TypeA))
	if r.Truncated || len(r.Answer) != 60 {
		t.Errorf("TCP: truncated=%v answers=%d, want all 60", r.Truncated, len(r.Answer))
	}

	q := question("many.test.", dns.TypeA)
	q.SetEdns0(4096, false)
	r = ask(t, "udp6", addr, q)
	if r.Truncated || len(r.Answer) != 60 {
		t.Errorf("UDP with EDNS 4096: truncated=%v answers=%d", r.Truncated, len(r.Answer))
	}
	if r.IsEdns0() == nil {
		t.Error("EDNS client got no OPT back")
	}
}

// TestUDPReplyCap: over UDP the reply limit is min(client EDNS, advertisedUDPSize), never
// below udpSizeNoEDNS; a larger answer is TC. TCP stays at dns.MaxMsgSize.
func TestUDPReplyCap(t *testing.T) {
	const answers = 100 // compressed A RRset is above advertisedUDPSize and below 4096
	addr := start(t, func(q *dns.Msg) (*dns.Msg, error) {
		r := new(dns.Msg)
		r.SetReply(q)
		name := q.Question[0].Name
		for i := range answers {
			r.Answer = append(r.Answer, &dns.A{Hdr: rr(name, dns.TypeA, 300), A: net.IPv4(192, 0, 2, byte(i+1))})
		}
		return r, nil
	}, false, io.Discard)

	packed := func(r *dns.Msg) int {
		r.Compress = true // the wire form was compressed; Len measures what Compress says
		return r.Len()
	}

	q := question("wide.test.", dns.TypeA)
	q.SetEdns0(4096, false)
	r := ask(t, "udp6", addr, q)
	n := packed(r)
	if !r.Truncated || n > advertisedUDPSize || len(r.Answer) >= answers {
		t.Errorf("UDP EDNS 4096: truncated=%v bytes=%d answers=%d, want TC and <= %d", r.Truncated, n, len(r.Answer), advertisedUDPSize)
	}

	q = question("wide.test.", dns.TypeA)
	q.SetEdns0(4096, false)
	r = ask(t, "tcp6", addr, q)
	if r.Truncated || len(r.Answer) != answers {
		t.Errorf("TCP EDNS 4096: truncated=%v answers=%d, want %d and TC clear", r.Truncated, len(r.Answer), answers)
	}

	q = question("wide.test.", dns.TypeA)
	q.SetEdns0(1000, false)
	r = ask(t, "udp6", addr, q)
	n = packed(r)
	if !r.Truncated || n > 1000 || n <= udpSizeNoEDNS {
		t.Errorf("UDP EDNS 1000: truncated=%v bytes=%d, want TC and %d < size <= 1000", r.Truncated, n, udpSizeNoEDNS)
	}

	q = question("wide.test.", dns.TypeA)
	q.SetEdns0(300, false)
	r = ask(t, "udp6", addr, q)
	n = packed(r)
	if !r.Truncated || n > udpSizeNoEDNS {
		t.Errorf("UDP EDNS 300: truncated=%v bytes=%d, want TC and <= %d", r.Truncated, n, udpSizeNoEDNS)
	}

	r = ask(t, "udp6", addr, question("wide.test.", dns.TypeA))
	n = packed(r)
	if !r.Truncated || n > udpSizeNoEDNS {
		t.Errorf("UDP no EDNS: truncated=%v bytes=%d, want TC and <= %d", r.Truncated, n, udpSizeNoEDNS)
	}
}

func TestTotalUpstreamFailureIsServfail(t *testing.T) {
	addr := start(t, func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("down") }, false, io.Discard)
	q := question("any.test.", dns.TypeA)
	r := ask(t, "udp6", addr, q)
	if r.Rcode != dns.RcodeServerFailure || r.Id != q.Id || !r.RecursionAvailable {
		t.Errorf("rcode=%d id ok=%v RA=%v", r.Rcode, r.Id == q.Id, r.RecursionAvailable)
	}
}

func TestMalformedQueries(t *testing.T) {
	addr := start(t, v4OnlyUp, false, io.Discard)
	q := new(dns.Msg)
	q.Id = dns.Id()
	if r := ask(t, "udp6", addr, q); r.Rcode != dns.RcodeFormatError {
		t.Errorf("no question: rcode=%d, want FORMERR", r.Rcode)
	}
	q = question("a.test.", dns.TypeA)
	q.Opcode = dns.OpcodeNotify
	if r := ask(t, "udp6", addr, q); r.Rcode != dns.RcodeNotImplemented {
		t.Errorf("NOTIFY: rcode=%d, want NOTIMP", r.Rcode)
	}
}

// queryLines waits for n msg=query lines: the handler logs after it writes the response, so the
// line may trail the client's read.
func queryLines(out *lockedBuf, n int) []string {
	var lines []string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		lines = lines[:0]
		for _, l := range strings.Split(out.String(), "\n") {
			if strings.Contains(l, "msg=query") {
				lines = append(lines, l)
			}
		}
		if len(lines) >= n {
			break
		}
	}
	return lines
}

func TestQueryLog(t *testing.T) {
	var out lockedBuf
	addr := start(t, v4OnlyUp, true, &out)
	ask(t, "udp6", addr, question("v4only.test.", dns.TypeAAAA))
	line := ""
	if lines := queryLines(&out, 1); len(lines) > 0 {
		line = lines[0]
	}
	for _, want := range []string{"level=INFO", "qname=v4only.test.", "qtype=AAAA", "rcode=NOERROR", "synthesized=true", "duration="} {
		if !strings.Contains(line, want) {
			t.Errorf("query log line %q lacks %q", line, want)
		}
	}
}

// TestQueryLogClientAndListener: the query line names the client IP (no port) and the address
// the query arrived on, as bound, for every transport the server listens on.
func TestQueryLogClientAndListener(t *testing.T) {
	assertQueryLine := func(t *testing.T, line string, listener netip.AddrPort) {
		t.Helper()
		for _, want := range []string{"client=::1", "listener=" + listener.String()} {
			if !strings.Contains(line, want) {
				t.Errorf("query log line %q lacks %q", line, want)
			}
		}
	}
	t.Run("udp", func(t *testing.T) {
		var out lockedBuf
		addr := start(t, v4OnlyUp, true, &out)
		ask(t, "udp6", addr, question("v4only.test.", dns.TypeA))
		lines := queryLines(&out, 1)
		if len(lines) != 1 {
			t.Fatalf("%d query lines: %s", len(lines), out.String())
		}
		assertQueryLine(t, lines[0], addr)
	})
	t.Run("tcp", func(t *testing.T) {
		var out lockedBuf
		addr := start(t, v4OnlyUp, true, &out)
		ask(t, "tcp6", addr, question("v4only.test.", dns.TypeA))
		lines := queryLines(&out, 1)
		if len(lines) != 1 {
			t.Fatalf("%d query lines: %s", len(lines), out.String())
		}
		assertQueryLine(t, lines[0], addr)
	})
	t.Run("dot", func(t *testing.T) {
		f := apitest.Write(t, t.TempDir())
		pair, err := tls.LoadX509KeyPair(f.TLSCert, f.TLSKey)
		if err != nil {
			t.Fatal(err)
		}
		var out lockedBuf
		log := slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelInfo}))
		res := dns64.New(fakeUp(v4OnlyUp), dns64.WellKnownPrefix)
		s, err := Listen([]Bind{{
			Addr: netip.MustParseAddrPort("[::1]:0"),
			Res:  res,
			TLS:  &tls.Config{Certificates: []tls.Certificate{pair}},
		}}, true, log)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- s.Serve() }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := s.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
			if err := <-done; err != nil {
				t.Errorf("Serve: %v", err)
			}
		})
		addr := s.Addrs()[0]
		c := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second,
			TLSConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}}} //nolint:gosec // generated in-test cert
		if _, _, err := c.Exchange(question("v4.test.", dns.TypeAAAA), addr.String()); err != nil {
			t.Fatalf("DoT query: %v", err)
		}
		lines := queryLines(&out, 1)
		if len(lines) != 1 {
			t.Fatalf("%d query lines: %s", len(lines), out.String())
		}
		assertQueryLine(t, lines[0], addr)
	})
}

// routedUp answers like v4OnlyUp and records itself as the upstream that answered.
type routedUp struct{ name string }

func (r routedUp) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	upstream.SetRoute(ctx, upstream.SourceUpstream, r.name)
	return v4OnlyUp(q)
}

func TestQueryLogSource(t *testing.T) {
	for _, tt := range []struct {
		level        slog.Level
		wantUpstream bool
	}{{slog.LevelDebug, true}, {slog.LevelInfo, false}} {
		t.Run(tt.level.String(), func(t *testing.T) {
			var out lockedBuf
			up := cache.New(routedUp{name: "tls://[2001:db8::53]:853#dns.test"}, 1<<20, nil)
			addr := startEx(t, up, true, &out, tt.level)
			ask(t, "udp6", addr, question("a.test.", dns.TypeA))
			queryLines(&out, 1) // the first line is logged before the second query goes out
			ask(t, "udp6", addr, question("a.test.", dns.TypeA))
			lines := queryLines(&out, 2)
			if len(lines) != 2 {
				t.Fatalf("%d query lines: %s", len(lines), out.String())
			}
			miss, hit := lines[0], lines[1]
			if !strings.Contains(miss, "source=upstream") || strings.Contains(miss, "source=cache") {
				t.Errorf("miss line %q: want source=upstream", miss)
			}
			if got := strings.Contains(miss, "upstream=tls://[2001:db8::53]:853#dns.test"); got != tt.wantUpstream {
				t.Errorf("miss line %q: upstream= present=%v, want %v", miss, got, tt.wantUpstream)
			}
			if !strings.Contains(hit, "source=cache") || strings.Contains(hit, "upstream=") {
				t.Errorf("hit line %q: want source=cache and no upstream=", hit)
			}
		})
	}
}

// failingFor fails with a transport error for the names in fail and delegates the rest.
type failingFor struct {
	next upstream.Exchanger
	fail string
}

func (f failingFor) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if q.Question[0].Name == f.fail {
		return nil, errors.New("boom")
	}
	return f.next.Exchange(ctx, q)
}

func TestStatsCountersFromServer(t *testing.T) {
	counters := stats.New()
	up := cache.New(failingFor{next: routedUp{name: "udp://[2001:db8::53]:53"}, fail: "fail.test."}, 1<<20, nil)
	addr := startCounted(t, up, false, io.Discard, slog.LevelInfo, counters)
	ask(t, "udp6", addr, question("a.test.", dns.TypeA))           // upstream
	ask(t, "udp6", addr, question("a.test.", dns.TypeA))           // cache
	ask(t, "tcp6", addr, question("ipv4only.arpa.", dns.TypeAAAA)) // local
	r := ask(t, "udp6", addr, question("fail.test.", dns.TypeA))   // SERVFAIL, no route
	if r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", r.Rcode)
	}
	var got stats.Window
	deadline := time.Now().Add(3 * time.Second)
	for got.Queries < 4 && time.Now().Before(deadline) {
		w := counters.Take()
		got.Queries += w.Queries
		got.Upstream += w.Upstream
		got.Cache += w.Cache
		got.Local += w.Local
		got.Servfail += w.Servfail
		if w.Clients > got.Clients {
			got.Clients = w.Clients
		}
		time.Sleep(10 * time.Millisecond)
	}
	want := stats.Window{Queries: 4, Clients: 1, Upstream: 1, Cache: 1, Local: 2, Servfail: 1}
	if got != want {
		t.Errorf("window = %+v, want %+v (one client IP over udp and tcp; servfail has no route so it counts as local)", got, want)
	}
}

// aaaaUp serves names by their label: native.test has a real AAAA, v4.test only an A record,
// nodata.test has neither (NODATA for both types), nx.test is NXDOMAIN, wk.test has a real AAAA
// inside 64:ff9b::/96.
func aaaaUp(q *dns.Msg) (*dns.Msg, error) {
	name, qtype := q.Question[0].Name, q.Question[0].Qtype
	r := new(dns.Msg)
	r.SetReply(q)
	soa := &dns.SOA{Hdr: rr("test.", dns.TypeSOA, 60), Ns: "ns.test.", Mbox: "h.test.", Minttl: 5}
	switch {
	case name == "nx.test.":
		r.Rcode = dns.RcodeNameError
		r.Ns = []dns.RR{soa}
	case name == "native.test." && qtype == dns.TypeAAAA:
		r.Answer = []dns.RR{&dns.AAAA{Hdr: rr(name, dns.TypeAAAA, 300), AAAA: net.ParseIP("2001:db8::1")}}
	case name == "wk.test." && qtype == dns.TypeAAAA:
		r.Answer = []dns.RR{&dns.AAAA{Hdr: rr(name, dns.TypeAAAA, 300), AAAA: net.ParseIP("64:ff9b::5db8:d801")}}
	case name == "v4.test." && qtype == dns.TypeA:
		r.Answer = []dns.RR{&dns.A{Hdr: rr(name, dns.TypeA, 300), A: net.IPv4(93, 184, 216, 1)}}
	default:
		r.Ns = []dns.RR{soa}
	}
	return r, nil
}

// waitQueries polls the cumulative counters until n queries are recorded (the response reaches the
// client before the server records it).
func waitQueries(t *testing.T, c *stats.Counters, n int64) stats.Totals {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for c.Totals().Queries < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := c.Totals()
	if got.Queries != n {
		t.Fatalf("queries = %d, want %d", got.Queries, n)
	}
	return got
}

func TestAAAAClassification(t *testing.T) {
	counters := stats.New()
	addr := startCounted(t, fakeUp(aaaaUp), false, io.Discard, slog.LevelInfo, counters)
	ask(t, "udp6", addr, question("native.test.", dns.TypeAAAA))  // native
	ask(t, "udp6", addr, question("native.test.", dns.TypeAAAA))  // native
	ask(t, "udp6", addr, question("v4.test.", dns.TypeAAAA))      // synthesized
	ask(t, "tcp6", addr, question("nodata.test.", dns.TypeAAAA))  // empty (NODATA)
	r := ask(t, "udp6", addr, question("nx.test.", dns.TypeAAAA)) // empty (NXDOMAIN)
	if r.Rcode != dns.RcodeNameError {
		t.Fatalf("nx.test rcode = %d, want NXDOMAIN", r.Rcode)
	}
	ask(t, "udp6", addr, question("native.test.", dns.TypeA)) // not an AAAA query: counted in no AAAA class
	ask(t, "udp6", addr, question("v4.test.", dns.TypeA))
	got := waitQueries(t, counters, 7)
	if got.AAAANative != 2 || got.AAAASynthesized != 1 || got.AAAAEmpty != 2 {
		t.Errorf("aaaa native/synthesized/empty = %d/%d/%d, want 2/1/2 (totals %+v)", got.AAAANative, got.AAAASynthesized, got.AAAAEmpty, got)
	}
}

func TestSubQueryCacheHitDoesNotOverwriteUpstream(t *testing.T) {
	counters := stats.New()
	up := cache.New(routedUp{name: "udp://[2001:db8::53]:53"}, 1<<20, nil)
	addr := startCounted(t, up, false, io.Discard, slog.LevelInfo, counters)
	ask(t, "udp6", addr, question("a.test.", dns.TypeA))    // warms the A entry: upstream
	ask(t, "udp6", addr, question("a.test.", dns.TypeAAAA)) // AAAA from upstream, then the A sub-query from the cache: upstream
	ask(t, "udp6", addr, question("a.test.", dns.TypeAAAA)) // both from the cache: cache
	got := waitQueries(t, counters, 3)
	if got.Upstream != 2 || got.Cache != 1 || got.Local != 0 {
		t.Errorf("upstream/cache/local = %d/%d/%d, want 2/1/0", got.Upstream, got.Cache, got.Local)
	}
}

func TestAAAAClassificationServfailIsEmpty(t *testing.T) {
	counters := stats.New()
	addr := startCounted(t, failingFor{next: fakeUp(aaaaUp), fail: "fail.test."}, false, io.Discard, slog.LevelInfo, counters)
	ask(t, "udp6", addr, question("fail.test.", dns.TypeAAAA))
	got := waitQueries(t, counters, 1)
	if got.Servfail != 1 || got.AAAAEmpty != 1 {
		t.Errorf("totals = %+v, want servfail 1 and aaaa_empty 1", got)
	}
}

// A real upstream AAAA that happens to lie inside 64:ff9b::/96 is native whatever the listener's
// DNS64 mode: the class follows the resolver's synthesized flag, not the address.
func TestAAAAClassificationNativeInsidePrefix(t *testing.T) {
	for _, tt := range []struct {
		name   string
		prefix netip.Prefix
	}{{"dns64-on", dns64.WellKnownPrefix}, {"dns64-off", netip.Prefix{}}} {
		t.Run(tt.name, func(t *testing.T) {
			counters := stats.New()
			addr := startPrefix(t, fakeUp(aaaaUp), tt.prefix, false, io.Discard, slog.LevelInfo, counters)
			ask(t, "udp6", addr, question("wk.test.", dns.TypeAAAA))
			got := waitQueries(t, counters, 1)
			if got.AAAANative != 1 || got.AAAASynthesized != 0 || got.AAAAEmpty != 0 {
				t.Errorf("native/synthesized/empty = %d/%d/%d, want 1/0/0", got.AAAANative, got.AAAASynthesized, got.AAAAEmpty)
			}
		})
	}
}

func TestQueryLogSourceLocal(t *testing.T) {
	var out lockedBuf
	addr := start(t, func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("must not be asked") }, true, &out)
	ask(t, "udp6", addr, question("ipv4only.arpa.", dns.TypeAAAA))
	lines := queryLines(&out, 1)
	if len(lines) != 1 || !strings.Contains(lines[0], "source=local") {
		t.Errorf("query lines %q: want source=local for an answer built without an exchange", lines)
	}
}

func TestNoQueryLogByDefault(t *testing.T) {
	var out lockedBuf
	addr := start(t, v4OnlyUp, false, &out)
	ask(t, "udp6", addr, question("v4only.test.", dns.TypeAAAA))
	time.Sleep(100 * time.Millisecond)
	if strings.Contains(out.String(), "msg=query") {
		t.Errorf("query logged with log_queries off: %s", out.String())
	}
}

func TestBindFailureNamesAddress(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	res := dns64.New(fakeUp(v4OnlyUp), dns64.WellKnownPrefix)
	s, err := Listen([]Bind{{Addr: netip.MustParseAddrPort("[::1]:0"), Res: res}}, false, log)
	if err != nil {
		t.Fatal(err)
	}
	taken := s.Addrs()[0]
	t.Cleanup(func() { _ = s.Close() })
	_, err = Listen([]Bind{{Addr: taken, Res: res}}, false, log)
	if err == nil {
		t.Fatal("second bind on the same address succeeded")
	}
	if !strings.Contains(err.Error(), taken.String()) || !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("error %q lacks the address or the cause", err)
	}
	if !strings.Contains(fmt.Sprint(err), "listen") {
		t.Errorf("error %q", err)
	}
}

func TestListenersAnswerWithTheirOwnResolver(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	custom := netip.MustParsePrefix("2001:db8:64::/96")
	s, err := Listen([]Bind{
		{Addr: netip.MustParseAddrPort("[::1]:0"), Res: dns64.New(fakeUp(v4OnlyUp), dns64.WellKnownPrefix)},
		{Addr: netip.MustParseAddrPort("[::1]:0"), Res: dns64.New(fakeUp(v4OnlyUp), custom)},
		{Addr: netip.MustParseAddrPort("[::1]:0"), Res: dns64.New(fakeUp(v4OnlyUp), netip.Prefix{})},
	}, false, log)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	addrs := s.Addrs()
	if len(addrs) != 3 {
		t.Fatalf("addrs = %v", addrs)
	}
	v4only := func(a netip.AddrPort) *dns.Msg {
		return ask(t, "udp6", a, question("ipv4only.arpa.", dns.TypeAAAA))
	}
	for i, prefix := range []netip.Prefix{dns64.WellKnownPrefix, custom} {
		r := v4only(addrs[i])
		if len(r.Answer) != 2 {
			t.Fatalf("listener %d: answer = %v", i, r.Answer)
		}
		for _, a := range r.Answer {
			if aaaa, ok := a.(*dns.AAAA); !ok || !prefix.Contains(netip.MustParseAddr(aaaa.AAAA.String())) {
				t.Errorf("listener %d: %v is not under %v", i, a, prefix)
			}
		}
	}
	if r := v4only(addrs[2]); len(r.Answer) != 0 {
		t.Errorf("dns64 off listener synthesized: %v", r.Answer)
	}
}

func TestClientsFromServer(t *testing.T) {
	counters := stats.New()
	counters.EnableClients()
	addr := startCounted(t, fakeUp(aaaaUp), false, io.Discard, slog.LevelInfo, counters)
	ask(t, "udp6", addr, question("v4.test.", dns.TypeAAAA))
	ask(t, "udp6", addr, question("_DNS.resolver.arpa.", dns.TypeSVCB))
	ask(t, "tcp6", addr, question("v4.test.", dns.TypeA))
	waitQueries(t, counters, 3)
	s := counters.Clients().Snapshot()
	if len(s.Clients) != 1 || s.Clients[0].Address != "::1" {
		t.Fatalf("clients = %+v, want only ::1", s.Clients)
	}
	e := s.Clients[0]
	var got string
	for _, tc := range e.Transports {
		got += fmt.Sprintf("%s=%d,", tc.Name, tc.Count)
	}
	if got != "tcp=1,udp=2," || e.Total != 3 || e.DDR != 1 {
		t.Errorf("::1 transports %q total %d ddr %d, want tcp=1,udp=2, total 3 ddr 1", got, e.Total, e.DDR)
	}
}

func TestClientsOffWithoutEnable(t *testing.T) {
	counters := stats.New()
	addr := startCounted(t, fakeUp(aaaaUp), false, io.Discard, slog.LevelInfo, counters)
	ask(t, "udp6", addr, question("v4.test.", dns.TypeA))
	waitQueries(t, counters, 1)
	if counters.Clients() != nil {
		t.Error("per-client table exists without EnableClients")
	}
}

func TestTopFromServer(t *testing.T) {
	counters := stats.New()
	addr := startCounted(t, fakeUp(aaaaUp), false, io.Discard, slog.LevelInfo, counters)
	ask(t, "udp6", addr, question("v4.test.", dns.TypeAAAA))     // synthesized
	ask(t, "udp6", addr, question("native.test.", dns.TypeAAAA)) // native
	ask(t, "tcp6", addr, question("v4.test.", dns.TypeA))        // not AAAA
	waitQueries(t, counters, 3)
	r := counters.Top().Query(2, 10) // 2: the queries may straddle a minute boundary
	keyList := func(items []stats.TopItem) string {
		var s string
		for _, it := range items {
			s += fmt.Sprintf("%s=%d,", it.Key, it.Count)
		}
		return s
	}
	if got, want := keyList(r[0].Items), "v4.test.=2,native.test.=1,"; got != want {
		t.Errorf("domains = %q, want %q (lowercase FQDN, every query)", got, want)
	}
	if got, want := keyList(r[1].Items), "v4.test.=1,"; got != want || r[1].Total != 1 {
		t.Errorf("synthesized = %q total %d, want %q total 1 (only the synthesized AAAA)", got, r[1].Total, want)
	}
	if got, want := keyList(r[2].Items), "::1=3,"; got != want {
		t.Errorf("clients = %q, want %q (no port, no zone)", got, want)
	}
}

func TestQueryErrorRecordsServfailAndRefusedOnce(t *testing.T) {
	up := fakeUp(func(q *dns.Msg) (*dns.Msg, error) {
		r := new(dns.Msg)
		r.SetReply(q)
		switch q.Question[0].Name {
		case "fail.test.":
			r.Rcode = dns.RcodeServerFailure
		case "refuse.test.":
			r.Rcode = dns.RcodeRefused
		default:
			r.Rcode = dns.RcodeSuccess
		}
		return r, nil
	})
	counters := stats.New()
	addr := startCounted(t, up, false, io.Discard, slog.LevelInfo, counters)
	if r := ask(t, "udp6", addr, question("fail.test.", dns.TypeA)); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("fail.test rcode = %d, want SERVFAIL", r.Rcode)
	}
	if r := ask(t, "udp6", addr, question("refuse.test.", dns.TypeA)); r.Rcode != dns.RcodeRefused {
		t.Fatalf("refuse.test rcode = %d, want REFUSED", r.Rcode)
	}
	if r := ask(t, "udp6", addr, question("ok.test.", dns.TypeA)); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("ok.test rcode = %d, want NOERROR", r.Rcode)
	}
	waitQueries(t, counters, 3)
	s := counters.ErrorSnapshot()
	got := map[string]int64{}
	for _, it := range s.Domains {
		got[it.Key] = it.Count
	}
	if s.DomainsTotal != 2 || s.DomainsOther != 0 || got["fail.test."] != 1 || got["refuse.test."] != 1 || len(got) != 2 {
		t.Fatalf("domains = %v total %d other %d, want fail.test. and refuse.test. once each", got, s.DomainsTotal, s.DomainsOther)
	}
}
