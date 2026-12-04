package server

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/dns64"
	"github.com/venus-8/circle6/internal/stats"
)

// TestQueryLogAndStatsSwitchWhileServing: SetLogQueries and SetStats take effect on the next query
// without a restart; SetStats(nil) stops counting and a new Counters starts from zero.
func TestQueryLogAndStatsSwitchWhileServing(t *testing.T) {
	var out lockedBuf
	log := slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelInfo}))
	s, err := Listen([]Bind{{Addr: netip.MustParseAddrPort("[::1]:0"), Res: dns64.New(fakeUp(v4OnlyUp), dns64.WellKnownPrefix)}}, false, log)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.Shutdown(ctx)
		<-done
	})
	addr := s.Addrs()[0]
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timeout: %s; log=%q", what, out.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	queryLines := func() int { return strings.Count(out.String(), "msg=query") }

	ask(t, "udp6", addr, question("a.test.", dns.TypeA))
	time.Sleep(50 * time.Millisecond)
	if n := queryLines(); n != 0 || s.LogQueries() {
		t.Fatalf("query log off: lines=%d LogQueries=%v", n, s.LogQueries())
	}
	s.SetLogQueries(true)
	ask(t, "udp6", addr, question("b.test.", dns.TypeA))
	waitFor("query line after SetLogQueries(true)", func() bool { return queryLines() == 1 })
	s.SetLogQueries(false)
	ask(t, "udp6", addr, question("c.test.", dns.TypeA))
	time.Sleep(50 * time.Millisecond)
	if n := queryLines(); n != 1 {
		t.Fatalf("query lines after SetLogQueries(false) = %d, want 1", n)
	}

	first := stats.New()
	s.SetStats(first)
	ask(t, "udp6", addr, question("d.test.", dns.TypeA))
	waitFor("first counters", func() bool { return first.Totals().Queries == 1 })
	s.SetStats(nil)
	ask(t, "udp6", addr, question("e.test.", dns.TypeA))
	time.Sleep(50 * time.Millisecond)
	if q := first.Totals().Queries; q != 1 {
		t.Fatalf("counted after SetStats(nil): %d", q)
	}
	second := stats.New()
	s.SetStats(second)
	ask(t, "udp6", addr, question("f.test.", dns.TypeA))
	waitFor("fresh counters", func() bool { return second.Totals().Queries == 1 })
	if q := first.Totals().Queries; q != 1 {
		t.Fatalf("old counters changed: %d", q)
	}
}
