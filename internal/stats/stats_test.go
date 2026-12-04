package stats

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/testnet"
	"github.com/venus-8/circle6/internal/upstream"
)

func TestMain(m *testing.M) { testnet.Main(m) }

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

func TestCountersWindowAndReset(t *testing.T) {
	c := New()
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	c.Record(a, TransportUDP, "x.test.", upstream.SourceUpstream, false, AAAANone)
	c.Record(a, TransportUDP, "x.test.", upstream.SourceCache, false, AAAANone)
	c.Record(b, TransportUDP, "x.test.", "", false, AAAANone)
	c.Record(b, TransportUDP, "x.test.", upstream.SourceUpstream, true, AAAANone)
	got := c.Take()
	want := Window{Queries: 4, Clients: 2, Upstream: 2, Cache: 1, Local: 1, Servfail: 1}
	if got != want {
		t.Fatalf("window = %+v, want %+v", got, want)
	}
	if got := c.Take(); got != (Window{}) {
		t.Fatalf("after reset = %+v", got)
	}
	c.Record(a, TransportUDP, "x.test.", upstream.SourceCache, false, AAAANone)
	if got := c.Take(); got.Clients != 1 || got.Queries != 1 {
		t.Fatalf("new window = %+v", got)
	}
}

// TestWindowClientsBounded: with no Take running, the distinct-client set stops at WindowClientCap and
// Take reports the cap, then the next window starts empty.
func TestWindowClientsBounded(t *testing.T) {
	c := New()
	base := netip.MustParseAddr("2001:db8::").As16()
	for i := range WindowClientCap + 100 {
		b := base
		b[12], b[13], b[14], b[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		c.Record(netip.AddrFrom16(b), TransportUDP, "x.test.", upstream.SourceUpstream, false, AAAANone)
	}
	c.mu.Lock()
	n := len(c.clients)
	c.mu.Unlock()
	if n != WindowClientCap {
		t.Fatalf("remembered clients = %d, want %d", n, WindowClientCap)
	}
	if w := c.Take(); w.Clients != WindowClientCap || w.Queries != WindowClientCap+100 {
		t.Fatalf("window = %+v", w)
	}
	c.Record(netip.MustParseAddr("2001:db8::ffff"), TransportUDP, "x.test.", upstream.SourceUpstream, false, AAAANone)
	if w := c.Take(); w.Clients != 1 {
		t.Fatalf("next window clients = %d, want 1", w.Clients)
	}
}

func TestClientIPIgnoresPortAndMapping(t *testing.T) {
	ip := net.ParseIP("2001:db8::7")
	u := ClientIP(&net.UDPAddr{IP: ip, Port: 1000})
	tc := ClientIP(&net.TCPAddr{IP: ip, Port: 2000, Zone: "en0"})
	if u != tc || u.String() != "2001:db8::7" {
		t.Fatalf("udp %v tcp %v", u, tc)
	}
	if got := ClientIP(&net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1")}); got.String() != "192.0.2.1" {
		t.Fatalf("mapped = %v", got)
	}
	if ClientIP(nil).IsValid() {
		t.Fatal("nil addr must give an invalid Addr")
	}
}

func TestRunLogsStatsAndStopsOnCancel(t *testing.T) {
	c := New()
	c.Record(netip.MustParseAddr("2001:db8::1"), TransportUDP, "x.test.", upstream.SourceUpstream, false, AAAANone)
	var out lockedBuf
	log := slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tick := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(ctx, tick, c, log, func() []any { return []any{"cache_entries", 3} })
	}()
	tick <- time.Time{}
	tick <- time.Time{} // returns only after the first line is written
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("run did not stop on cancel")
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %q", lines)
	}
	t.Log(lines[0])
	for _, w := range []string{"msg=stats", "queries=1", "clients=1", "upstream=1", "cache=0", "local=0", "servfail=0", "cache_entries=3"} {
		if !strings.Contains(lines[0], w) {
			t.Errorf("first line lacks %q: %s", w, lines[0])
		}
	}
	if !strings.Contains(lines[1], "queries=0") || !strings.Contains(lines[1], "clients=0") {
		t.Errorf("second line not reset: %s", lines[1])
	}
}

func TestNoStatsLineAtInfoLevel(t *testing.T) {
	var out lockedBuf
	log := slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelInfo}))
	tick := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(ctx, tick, New(), log, nil)
	}()
	tick <- time.Time{}
	cancel()
	<-done
	if out.String() != "" {
		t.Fatalf("info logger got output: %s", out.String())
	}
}

func TestTotalsAreCumulativeAndTakeReportsDeltas(t *testing.T) {
	c := New()
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	c.Record(a, TransportUDP, "x.test.", upstream.SourceUpstream, false, AAAANative)
	c.Record(a, TransportUDP, "x.test.", upstream.SourceCache, false, AAAASynthesized)
	c.Record(b, TransportUDP, "x.test.", "", true, AAAAEmpty)
	c.Record(b, TransportUDP, "x.test.", upstream.SourceCache, false, AAAANone)
	want1 := Totals{Queries: 4, Upstream: 1, Cache: 2, Local: 1, Servfail: 1, AAAANative: 1, AAAASynthesized: 1, AAAAEmpty: 1}
	if got := c.Totals(); got != want1 {
		t.Fatalf("totals = %+v, want %+v", got, want1)
	}
	if got, want := c.Take(), (Window{Queries: 4, Clients: 2, Upstream: 1, Cache: 2, Local: 1, Servfail: 1}); got != want {
		t.Fatalf("first window = %+v, want %+v", got, want)
	}
	c.Record(a, TransportUDP, "x.test.", upstream.SourceUpstream, false, AAAANative)
	c.Record(a, TransportUDP, "x.test.", upstream.SourceUpstream, false, AAAANone)
	if got, want := c.Take(), (Window{Queries: 2, Clients: 1, Upstream: 2}); got != want {
		t.Fatalf("second window = %+v, want %+v", got, want)
	}
	want2 := Totals{Queries: 6, Upstream: 3, Cache: 2, Local: 1, Servfail: 1, AAAANative: 2, AAAASynthesized: 1, AAAAEmpty: 1}
	if got := c.Totals(); got != want2 {
		t.Fatalf("totals after two takes = %+v, want %+v (Take must not reset them)", got, want2)
	}
	if got := c.Take(); got != (Window{}) {
		t.Fatalf("empty window = %+v", got)
	}
}
