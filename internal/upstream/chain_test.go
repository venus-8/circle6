package upstream

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

// stubEx is an Exchanger with a settable outcome that advances the fake clock by lat per call.
type stubEx struct {
	name string
	clk  *fakeClock
	lat  time.Duration

	mu    sync.Mutex
	err   error
	rcode int
	calls int
	msgs  []*dns.Msg
}

func (s *stubEx) String() string { return s.name }

func (s *stubEx) set(err error, rcode int) {
	s.mu.Lock()
	s.err, s.rcode = err, rcode
	s.mu.Unlock()
}

func (s *stubEx) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *stubEx) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	s.mu.Lock()
	s.calls++
	s.msgs = append(s.msgs, q.Copy())
	err, rcode := s.err, s.rcode
	s.mu.Unlock()
	if s.clk != nil {
		s.clk.advance(s.lat)
	}
	if err != nil {
		return nil, err
	}
	if rcode != 0 {
		return rcodeReply(q, rcode), nil
	}
	return answerA(q, "192.0.2.1"), nil
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

var errDown = errors.New("connection refused")

func newClockChain(log *slog.Logger, clk *fakeClock, list ...*stubEx) *Chain {
	exs := make([]Exchanger, len(list))
	for i, s := range list {
		s.clk = clk
		exs[i] = s
	}
	c := NewChain(time.Second, log, exs...)
	c.now = clk.now
	return c
}

func ask(t *testing.T, c *Chain) *dns.Msg {
	t.Helper()
	r, err := c.Exchange(context.Background(), query("example.test", dns.TypeA))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	return r
}

func asks(t *testing.T, c *Chain, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		ask(t, c)
	}
}

func TestChainMarksDownAfterTenTransportFailuresAndSkips(t *testing.T) {
	var out syncBuf
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", lat: 5 * time.Millisecond}
	b := &stubEx{name: "udp://b", lat: 50 * time.Millisecond}
	c := newClockChain(slog.New(slog.NewTextHandler(&out, nil)), clk, a, b)

	ask(t, c) // a answers and gets measured
	a.set(errDown, 0)
	if healthFailures != 10 {
		t.Fatalf("healthFailures = %d, the owner's threshold is 10", healthFailures)
	}
	asks(t, c, 9) // a fails each time, b answers
	if c.list[0].down {
		t.Fatal("a is down after 9 transport failures")
	}
	ask(t, c) // the 10th: down
	if !c.list[0].down {
		t.Fatal("a is not down after 10 consecutive transport failures")
	}
	before := a.count()
	for i := 0; i < 3; i++ {
		ask(t, c)
	}
	if a.count() != before {
		t.Errorf("a was tried %d more times while down", a.count()-before)
	}
	if !strings.Contains(out.String(), `msg="upstream down" upstream=udp://a error="connection refused"`) {
		t.Errorf("no info line for the state change: %s", out.String())
	}
	if n := strings.Count(out.String(), "upstream down"); n != 1 {
		t.Errorf("down logged %d times, want once", n)
	}
}

func TestChainSuccessResetsFailureCount(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", lat: 5 * time.Millisecond}
	b := &stubEx{name: "udp://b", lat: 50 * time.Millisecond}
	c := newClockChain(quiet, clk, a, b)
	ask(t, c)
	a.set(errDown, 0)
	asks(t, c, healthFailures-1)
	a.set(nil, 0)
	ask(t, c) // success resets the counter
	a.set(errDown, 0)
	asks(t, c, healthFailures-1)
	if c.list[0].down {
		t.Error("a went down on non-consecutive failures")
	}
}

func TestChainRcodeDoesNotCountAgainstUpstream(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", lat: time.Millisecond}
	b := &stubEx{name: "udp://b", lat: 50 * time.Millisecond}
	c := newClockChain(quiet, clk, a, b)
	ask(t, c)
	a.set(nil, dns.RcodeServerFailure)
	for i := 0; i < 5; i++ {
		if r := ask(t, c); r.Rcode != dns.RcodeSuccess {
			t.Fatalf("query %d: fallback did not answer: rcode %d", i, r.Rcode)
		}
	}
	if c.list[0].down {
		t.Error("SERVFAIL marked the upstream down")
	}
	if got := a.count(); got != 6 {
		t.Errorf("a tried %d times, want 6 (SERVFAIL falls back per query, never skips)", got)
	}
}

func TestChainAllDownTriesAll(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", err: errDown}
	b := &stubEx{name: "udp://b", err: errDown}
	c := newClockChain(quiet, clk, a, b)
	for i := 0; i < healthFailures; i++ {
		if _, err := c.Exchange(context.Background(), query("example.test", dns.TypeA)); err == nil {
			t.Fatal("want an error")
		}
	}
	if !c.list[0].down || !c.list[1].down {
		t.Fatal("both upstreams should be down")
	}
	b.set(nil, 0)
	r := ask(t, c) // all down: every upstream is tried, in order
	if want := healthFailures + 1; r == nil || a.count() != want || b.count() != want {
		t.Errorf("a tried %d, b tried %d times, want %d each", a.count(), b.count(), want)
	}
	if c.list[1].down {
		t.Error("b answered but is still down")
	}
}

func TestProbeRecoversDownUpstream(t *testing.T) {
	var out syncBuf
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", lat: 5 * time.Millisecond}
	b := &stubEx{name: "udp://b", lat: 50 * time.Millisecond}
	c := newClockChain(slog.New(slog.NewTextHandler(&out, nil)), clk, a, b)
	ask(t, c)
	a.set(errDown, 0)
	asks(t, c, healthFailures)
	if !c.list[0].down {
		t.Fatal("a should be down")
	}
	// a probe on a down upstream that still fails keeps it down and logs nothing new
	c.ProbeAll(context.Background())
	if !c.list[0].down || strings.Count(out.String(), "upstream down") != 1 {
		t.Errorf("failed probe changed state: down=%v log=%s", c.list[0].down, out.String())
	}
	a.set(nil, 0)
	c.ProbeAll(context.Background())
	if c.list[0].down {
		t.Fatal("a answered the probe but is still down")
	}
	if !strings.Contains(out.String(), "msg=\"upstream up\" upstream=udp://a") {
		t.Errorf("no up line: %s", out.String())
	}
	bb := b.count()
	ask(t, c)
	if b.count() != bb {
		t.Error("recovered a (fastest) was not tried first")
	}
}

func TestProbeFailuresCountAndServfailIsUp(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a"}
	c := newClockChain(quiet, clk, a)
	a.set(errDown, 0)
	for i := 0; i < healthFailures-1; i++ {
		c.ProbeAll(context.Background())
	}
	if c.list[0].down {
		t.Error("9 failed probes marked the upstream down")
	}
	c.ProbeAll(context.Background())
	if !c.list[0].down {
		t.Error("10 failed probes did not mark the upstream down")
	}
	a.set(nil, dns.RcodeServerFailure)
	c.ProbeAll(context.Background())
	if c.list[0].down {
		t.Error("a SERVFAIL probe response is an answer: the upstream is up")
	}
	if c.list[0].measured {
		t.Error("a SERVFAIL probe must not feed the RTT average")
	}
}

func TestProbeQueryIsRootNS(t *testing.T) {
	a := &stubEx{name: "udp://a"}
	c := newClockChain(quiet, &fakeClock{}, a)
	c.ProbeAll(context.Background())
	if len(a.msgs) != 1 {
		t.Fatalf("%d probe queries", len(a.msgs))
	}
	q := a.msgs[0]
	if qs := q.Question[0]; qs.Name != "." || qs.Qtype != dns.TypeNS || qs.Qclass != dns.ClassINET || !q.RecursionDesired {
		t.Errorf("probe = %v, want . IN NS with RD", q)
	}
}

func TestChainOrdersFastestFirstUnmeasuredLast(t *testing.T) {
	names := func(c *Chain) string {
		var s []string
		for _, m := range c.order() {
			s = append(s, m.name)
		}
		return strings.Join(s, " ")
	}
	clk := &fakeClock{}
	a := &stubEx{name: "a", lat: 50 * time.Millisecond}
	b := &stubEx{name: "b", lat: 10 * time.Millisecond}
	u := &stubEx{name: "u", lat: time.Millisecond, err: errDown} // never measured
	d := &stubEx{name: "d", lat: 10 * time.Millisecond}
	c := newClockChain(quiet, clk, a, u, b, d)
	if got := names(c); got != "a u b d" {
		t.Fatalf("before any sample: %s, want config order", got)
	}
	for _, m := range c.list {
		c.probe(context.Background(), m)
	}
	if got := names(c); got != "b d a u" {
		t.Errorf("order = %s, want fastest first, ties in config order, unmeasured last (b d a u)", got)
	}
	// a becomes the fastest: samples of 1ms pull the average under b's 10ms
	a.lat = time.Millisecond
	for i := 0; i < 6; i++ {
		c.probe(context.Background(), c.list[0])
	}
	if got := names(c); got != "a b d u" {
		t.Errorf("after a sped up: %s, want a b d u", got)
	}
}

func TestChainOrderString(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://[2001:db8::1]:53", lat: 23 * time.Millisecond}
	b := &stubEx{name: "tls://[2001:db8::2]:853#b", lat: 5 * time.Millisecond}
	d := &stubEx{name: "udp://[2001:db8::3]:53", lat: time.Millisecond, err: errDown}
	c := newClockChain(quiet, clk, a, b, d)
	if got, want := c.Order(), "udp://[2001:db8::1]:53(up,rtt=-), tls://[2001:db8::2]:853#b(up,rtt=-), udp://[2001:db8::3]:53(up,rtt=-)"; got != want {
		t.Errorf("unmeasured: %s, want %s", got, want)
	}
	for _, m := range c.list[:2] {
		c.probe(context.Background(), m)
	}
	for i := 0; i < healthFailures; i++ {
		c.probe(context.Background(), c.list[2])
	}
	want := "tls://[2001:db8::2]:853#b(up,rtt=5ms), udp://[2001:db8::1]:53(up,rtt=23ms), udp://[2001:db8::3]:53(down,rtt=-)"
	if got := c.Order(); got != want {
		t.Errorf("measured: %s, want %s", got, want)
	}
	for _, s := range []*stubEx{a, b} {
		s.set(errDown, 0)
	}
	for i := 0; i < healthFailures; i++ {
		c.probe(context.Background(), c.list[0])
		c.probe(context.Background(), c.list[1])
	}
	if got := c.Order(); strings.Count(got, "(down,") != 3 {
		t.Errorf("all down: %s", got)
	}
}

func TestChainStatesFollowOrder(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://[2001:db8::1]:53", lat: 23 * time.Millisecond}
	b := &stubEx{name: "tls://[2001:db8::2]:853#b", lat: 5 * time.Millisecond}
	d := &stubEx{name: "udp://[2001:db8::3]:53", lat: time.Millisecond, err: errDown}
	c := newClockChain(quiet, clk, a, b, d)
	for _, m := range c.list[:2] {
		c.probe(context.Background(), m)
	}
	for i := 0; i < healthFailures; i++ {
		c.probe(context.Background(), c.list[2])
	}
	// One successful probe samples RTT as the stub's lat (first sample is the EWMA). The down stub never measures.
	want := []State{
		{Name: "tls://[2001:db8::2]:853#b", Up: true, RTT: 5 * time.Millisecond, Measured: true},
		{Name: "udp://[2001:db8::1]:53", Up: true, RTT: 23 * time.Millisecond, Measured: true},
		{Name: "udp://[2001:db8::3]:53", Up: false},
	}
	got := c.States()
	if len(got) != len(want) {
		t.Fatalf("States = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("States = %v, want %v", got, want)
			break
		}
	}
}

func TestEWMAUsesAlpha03(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", lat: 100 * time.Millisecond}
	c := newClockChain(quiet, clk, a)
	ask(t, c)
	if got := c.list[0].ewma; got != 100*time.Millisecond {
		t.Fatalf("first sample: ewma = %v, want 100ms", got)
	}
	a.lat = 200 * time.Millisecond
	ask(t, c)
	if got, want := c.list[0].ewma, 130*time.Millisecond; got != want {
		t.Errorf("ewma = %v, want %v (0.3*200 + 0.7*100)", got, want)
	}
}

func TestChainPrefersFastUpstream(t *testing.T) {
	clk := &fakeClock{}
	slow := &stubEx{name: "slow", lat: 80 * time.Millisecond}
	fast := &stubEx{name: "fast", lat: 5 * time.Millisecond}
	c := newClockChain(quiet, clk, slow, fast)
	for _, m := range c.list {
		c.probe(context.Background(), m)
	}
	slowBefore := slow.count()
	for i := 0; i < 3; i++ {
		ask(t, c)
	}
	if slow.count() != slowBefore {
		t.Errorf("slow upstream got %d queries although fast answers", slow.count()-slowBefore)
	}
}

func TestChainLogsAnsweredAtDebug(t *testing.T) {
	var out syncBuf
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", lat: 7 * time.Millisecond}
	c := newClockChain(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})), clk, a)
	ask(t, c)
	for _, want := range []string{"level=DEBUG", `msg="upstream answered"`, "upstream=udp://a", "rtt=7ms", "rcode=NOERROR"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("debug log lacks %q: %s", want, out.String())
		}
	}

	var info syncBuf
	c = newClockChain(slog.New(slog.NewTextHandler(&info, &slog.HandlerOptions{Level: slog.LevelInfo})), clk, a)
	ask(t, c)
	if info.String() != "" {
		t.Errorf("per-query routing logged at info: %s", info.String())
	}
}

func TestChainRecordsRoute(t *testing.T) {
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", err: errDown}
	b := &stubEx{name: "udp://b"}
	c := newClockChain(quiet, clk, a, b)
	ctx, route := WithRoute(context.Background())
	if _, err := c.Exchange(ctx, query("example.test", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	if src, up := route.Get(); src != SourceUpstream || up != "udp://b" {
		t.Errorf("route = %q %q, want upstream udp://b", src, up)
	}
	// no Route in ctx: nothing to record, nothing breaks
	if _, err := c.Exchange(context.Background(), query("example.test", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
}

func TestRouteUpstreamWinsOverLaterCache(t *testing.T) {
	ctx, route := WithRoute(context.Background())
	SetRoute(ctx, SourceUpstream, "udp://a")
	SetRoute(ctx, SourceCache, "")
	if src, up := route.Get(); src != SourceUpstream || up != "udp://a" {
		t.Errorf("upstream then cache: route = %q %q, want upstream udp://a", src, up)
	}
	SetRoute(ctx, SourceUpstream, "udp://b")
	if src, up := route.Get(); src != SourceUpstream || up != "udp://b" {
		t.Errorf("upstream then upstream: route = %q %q, want the last upstream udp://b", src, up)
	}
	ctx, route = WithRoute(context.Background())
	SetRoute(ctx, SourceCache, "")
	SetRoute(ctx, SourceCache, "")
	if src, up := route.Get(); src != SourceCache || up != "" {
		t.Errorf("cache only: route = %q %q, want cache", src, up)
	}
	SetRoute(ctx, SourceUpstream, "udp://c")
	if src, up := route.Get(); src != SourceUpstream || up != "udp://c" {
		t.Errorf("cache then upstream: route = %q %q, want upstream udp://c", src, up)
	}
}

func TestRunProbesAtStartAndEveryInterval(t *testing.T) {
	a := &stubEx{name: "udp://a"}
	c := newClockChain(quiet, &fakeClock{}, a)
	c.interval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	for deadline := time.Now().Add(5 * time.Second); a.count() < 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("only %d probes after 5s with a 20ms interval", a.count())
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop on context cancel")
	}
}

func TestRunProbesOnceRightAfterStart(t *testing.T) {
	a := &stubEx{name: "udp://a"}
	c := newClockChain(quiet, &fakeClock{}, a) // default 5m interval
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	for deadline := time.Now().Add(5 * time.Second); a.count() < 1; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no probe right after start")
		}
	}
	cancel()
	<-done
	if a.count() != 1 {
		t.Errorf("%d probes, want exactly the start-up one", a.count())
	}
}

type attemptLog struct {
	mu sync.Mutex
	s  []string
}

func (l *attemptLog) add(upstream, kind string) {
	l.mu.Lock()
	l.s = append(l.s, upstream+" "+kind)
	l.mu.Unlock()
}

func (l *attemptLog) joined() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.s, "\n")
}

type netTimeout struct{}

func (netTimeout) Error() string   { return "i/o timeout" }
func (netTimeout) Timeout() bool   { return true }
func (netTimeout) Temporary() bool { return true }

type cancelOnCall struct {
	name   string
	cancel context.CancelFunc
}

func (c cancelOnCall) String() string { return c.name }

func (c cancelOnCall) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) {
	c.cancel()
	return nil, context.DeadlineExceeded
}

func TestAttemptTimeout(t *testing.T) {
	// A fresh chain per kind: a successful B is measured and sorted ahead of an unmeasured A,
	// so a second query on the same chain would never call A again.
	log := &attemptLog{}
	for _, err := range []error{context.DeadlineExceeded, netTimeout{}} {
		a := &stubEx{name: "udp://[2001:db8::1]:53", err: err}
		b := &stubEx{name: "udp://[2001:db8::2]:53"}
		c := newClockChain(quiet, &fakeClock{}, a, b)
		c.SetOnAttempt(log.add)
		ask(t, c) // A times out, B answers: only A is counted
	}
	want := "udp://[2001:db8::1]:53 timeout\nudp://[2001:db8::1]:53 timeout"
	if got := log.joined(); got != want {
		t.Fatalf("callback =\n%s\nwant\n%s", got, want)
	}
}

func TestAttemptTransport(t *testing.T) {
	a := &stubEx{name: "udp://[2001:db8::1]:53", err: errDown}
	b := &stubEx{name: "udp://[2001:db8::2]:53"}
	c := newClockChain(quiet, &fakeClock{}, a, b)
	log := &attemptLog{}
	c.SetOnAttempt(log.add)
	ask(t, c)
	if got, want := log.joined(), "udp://[2001:db8::1]:53 transport"; got != want {
		t.Fatalf("callback = %q, want %q", got, want)
	}
}

func TestAttemptServfail(t *testing.T) {
	a := &stubEx{name: "udp://[2001:db8::1]:53", rcode: dns.RcodeServerFailure}
	b := &stubEx{name: "udp://[2001:db8::2]:53"}
	c := newClockChain(quiet, &fakeClock{}, a, b)
	log := &attemptLog{}
	c.SetOnAttempt(log.add)
	if r := ask(t, c); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("fallback rcode = %d, want NOERROR", r.Rcode)
	}
	if got, want := log.joined(), "udp://[2001:db8::1]:53 servfail"; got != want {
		t.Fatalf("callback = %q, want %q", got, want)
	}
}

func TestAttemptRefused(t *testing.T) {
	a := &stubEx{name: "udp://[2001:db8::1]:53", rcode: dns.RcodeRefused}
	c := newClockChain(quiet, &fakeClock{}, a)
	log := &attemptLog{}
	c.SetOnAttempt(log.add)
	if r := ask(t, c); r.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %d, want REFUSED", r.Rcode)
	}
	if got, want := log.joined(), "udp://[2001:db8::1]:53 refused"; got != want {
		t.Fatalf("callback = %q, want %q", got, want)
	}
}

func TestAttemptIgnoresNOERRORAndNXDOMAIN(t *testing.T) {
	a := &stubEx{name: "udp://[2001:db8::1]:53"}
	c := newClockChain(quiet, &fakeClock{}, a)
	log := &attemptLog{}
	c.SetOnAttempt(log.add)
	ask(t, c)
	a.set(nil, dns.RcodeNameError)
	ask(t, c)
	if got := log.joined(); got != "" {
		t.Fatalf("callback = %q, want none", got)
	}
}

func TestAttemptIgnoresCancelledCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ex := cancelOnCall{name: "udp://[2001:db8::9]:53", cancel: cancel}
	c := NewChain(time.Second, quiet, ex)
	log := &attemptLog{}
	c.SetOnAttempt(log.add)
	if _, err := c.Exchange(ctx, query("example.test", dns.TypeA)); err == nil {
		t.Fatal("want an error")
	}
	if got := log.joined(); got != "" {
		t.Fatalf("cancelled caller counted: %q", got)
	}
}

func TestAttemptProbeDoesNotCall(t *testing.T) {
	a := &stubEx{name: "udp://[2001:db8::1]:53", err: errDown}
	c := newClockChain(quiet, &fakeClock{}, a)
	log := &attemptLog{}
	c.SetOnAttempt(log.add)
	c.ProbeAll(context.Background())
	a.set(nil, dns.RcodeServerFailure)
	c.ProbeAll(context.Background())
	a.set(nil, dns.RcodeRefused)
	c.ProbeAll(context.Background())
	if got := log.joined(); got != "" {
		t.Fatalf("probe called the callback: %q", got)
	}
	a.set(errDown, 0)
	if _, err := c.Exchange(context.Background(), query("example.test", dns.TypeA)); err == nil {
		t.Fatal("want an error")
	}
	if got, want := log.joined(), "udp://[2001:db8::1]:53 transport"; got != want {
		t.Fatalf("exchange = %q, want %q", got, want)
	}
}

func TestCancelledCallerDoesNotCountAgainstUpstream(t *testing.T) {
	a := &countEx{}
	c := NewChain(time.Second, quiet, a)
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		a.fn = func(context.Context, *dns.Msg) (*dns.Msg, error) { cancel(); return nil, context.Canceled }
		_, _ = c.Exchange(ctx, query("example.test", dns.TypeA))
		cancel()
	}
	if a.calls.Load() != 3 {
		t.Fatalf("upstream tried %d times, want 3", a.calls.Load())
	}
	if c.list[0].fails != 0 || c.list[0].down {
		t.Errorf("cancelled queries counted as failures: %+v", c.list[0])
	}
}

// --- audit fixes (#108) ---

// fnEx is a named Exchanger around a function.
type fnEx struct {
	name string
	fn   func(q *dns.Msg) (*dns.Msg, error)
}

func (f fnEx) String() string { return f.name }

func (f fnEx) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) { return f.fn(q) }

func TestChainRejectsMismatchedReply(t *testing.T) {
	good := func(q *dns.Msg) (*dns.Msg, error) { return answerA(q, "192.0.2.9"), nil }
	otherName := func(q *dns.Msg) (*dns.Msg, error) { return answerA(query("other.test", dns.TypeA), "192.0.2.1"), nil }
	otherType := func(q *dns.Msg) (*dns.Msg, error) {
		r := answerA(q, "192.0.2.1")
		r.Question[0].Qtype = dns.TypeAAAA
		return r, nil
	}
	otherClass := func(q *dns.Msg) (*dns.Msg, error) {
		r := answerA(q, "192.0.2.1")
		r.Question[0].Qclass = dns.ClassCHAOS
		return r, nil
	}
	noResponse := func(q *dns.Msg) (*dns.Msg, error) {
		r := answerA(q, "192.0.2.1")
		r.Response = false
		return r, nil
	}
	noQuestionServfail := func(q *dns.Msg) (*dns.Msg, error) {
		r := new(dns.Msg)
		r.SetRcode(q, dns.RcodeServerFailure)
		r.Question = nil
		return r, nil
	}
	noQuestionNoerror := func(q *dns.Msg) (*dns.Msg, error) {
		r := answerA(q, "192.0.2.1")
		r.Question = nil
		return r, nil
	}
	upperCase := func(q *dns.Msg) (*dns.Msg, error) {
		r := answerA(q, "192.0.2.1")
		r.Question[0].Name = "EXAMPLE.test."
		return r, nil
	}
	tests := []struct {
		name     string
		bad      func(q *dns.Msg) (*dns.Msg, error)
		rejected bool
	}{
		{"other qname", otherName, true},
		{"other qtype", otherType, true},
		{"other qclass", otherClass, true},
		{"not a response", noResponse, true},
		{"empty question on NOERROR", noQuestionNoerror, true},
		{"empty question on SERVFAIL", noQuestionServfail, false},
		{"qname case differs", upperCase, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var notes attemptLog
			c := NewChain(time.Second, quiet, fnEx{"udp://bad", tt.bad}, fnEx{"udp://good", good})
			c.SetOnAttempt(notes.add)
			r, err := c.Exchange(context.Background(), query("example.test", dns.TypeA))
			if tt.rejected {
				if err != nil {
					t.Fatal(err)
				}
				if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.9" {
					t.Errorf("answer = %v, want the good upstream's", r.Answer)
				}
				if got := notes.joined(); got != "udp://bad transport" {
					t.Errorf("attempts = %q, want a transport failure of the bad upstream", got)
				}
				return
			}
			// an acceptable reply is returned from the first upstream (SERVFAIL falls through to the
			// last response seen, so it is the reply too)
			if err != nil || r == nil {
				t.Fatalf("reply refused: %v", err)
			}
			if got := notes.joined(); strings.Contains(got, "transport") {
				t.Errorf("attempts = %q, the reply is acceptable", got)
			}
		})
	}
}

func TestChainAllUpstreamsFailedKeepsEveryError(t *testing.T) {
	errA, errB := errors.New("dial a refused"), errors.New("dial b timeout")
	c := NewChain(time.Second, quiet,
		fnEx{"udp://a", func(*dns.Msg) (*dns.Msg, error) { return nil, errA }},
		fnEx{"udp://b", func(*dns.Msg) (*dns.Msg, error) { return nil, errB }})
	_, err := c.Exchange(context.Background(), query("example.test", dns.TypeA))
	if !errors.Is(err, errA) || !errors.Is(err, errB) {
		t.Fatalf("err = %v, want both upstream errors", err)
	}
	for _, want := range []string{"udp://a: dial a refused", "udp://b: dial b timeout"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err %q lacks %q", err, want)
		}
	}
}

func TestProbeRejectsMismatchedReply(t *testing.T) {
	bad := fnEx{"udp://bad", func(*dns.Msg) (*dns.Msg, error) { return answerA(query("other.test", dns.TypeA), "192.0.2.1"), nil }}
	c := NewChain(time.Second, quiet, bad)
	for range healthFailures {
		c.ProbeAll(context.Background())
	}
	if !c.list[0].down {
		t.Error("probes answered with the wrong question did not count as failures")
	}
}

func TestChainStateChangeLogLevels(t *testing.T) {
	var out syncBuf
	clk := &fakeClock{}
	a := &stubEx{name: "udp://a", lat: time.Millisecond}
	c := newClockChain(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelInfo})), clk, a)
	a.set(errDown, 0)
	for range healthFailures {
		_, _ = c.Exchange(context.Background(), query("example.test", dns.TypeA))
	}
	if !strings.Contains(out.String(), "level=WARN msg=\"upstream down\"") {
		t.Errorf("down is not a warning: %s", out.String())
	}
	a.set(nil, 0)
	c.ProbeAll(context.Background())
	if !strings.Contains(out.String(), "level=INFO msg=\"upstream up\"") {
		t.Errorf("up is not info: %s", out.String())
	}
}

// dialErrno is a connect failure errors.Is can see. It is not a live dial.
func dialErrno(err error) error {
	return &net.OpError{Op: "dial", Net: "tcp6", Err: &os.SyscallError{Syscall: "connect", Err: err}}
}

func logHas(t *testing.T, logs, key, val string) {
	t.Helper()
	if strings.Contains(logs, key+"="+val) || strings.Contains(logs, key+"="+strconv.Quote(val)) {
		return
	}
	t.Errorf("log lacks %s=%s: %s", key, val, logs)
}

func logLine(t *testing.T, logs, msg string) string {
	t.Helper()
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, msg) {
			return line
		}
	}
	t.Fatalf("no line %s: %s", msg, logs)
	return ""
}

func TestAllDownNoRouteThenRecovery(t *testing.T) {
	var out syncBuf
	start := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: start}
	down := dialErrno(syscall.ENETUNREACH)
	a := &stubEx{name: "udp://a", err: down}
	b := &stubEx{name: "udp://b", err: down}
	c := newClockChain(slog.New(slog.NewTextHandler(&out, nil)), clk, a, b)
	q := query("example.test", dns.TypeA)
	for range healthFailures {
		if _, err := c.Exchange(context.Background(), q); err == nil {
			t.Fatal("want an error")
		}
	}
	if n := strings.Count(out.String(), `msg="all down"`); n != 1 {
		t.Fatalf("all down logged %d times, want 1: %s", n, out.String())
	}
	downLine := logLine(t, out.String(), `msg="all down"`)
	if !strings.Contains(downLine, `level=WARN msg="all down"`) {
		t.Errorf("all down is not a warning: %s", downLine)
	}
	logHas(t, downLine, "cause", "no route")
	logHas(t, downLine, "detail", "no IPv6 route to the upstream")
	if _, err := c.Exchange(context.Background(), q); err == nil {
		t.Fatal("want an error while down")
	}
	if n := strings.Count(out.String(), `msg="all down"`); n != 1 {
		t.Fatalf("all down logged again while down: %s", out.String())
	}
	o := c.Outage()
	if o.State != "down" || o.Cause != "no route" || o.DownSince == nil || !o.DownSince.Equal(start) {
		t.Fatalf("outage state=%s cause=%s downSince=%v, want down/no route/%s", o.State, o.Cause, o.DownSince, start)
	}
	// The opening exchange and the extra one both returned the joined error while all-down.
	const failedWhileDown = 2
	const gap = 5 * time.Second
	clk.advance(gap)
	b.set(nil, 0)
	if _, err := c.Exchange(context.Background(), q); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	logs := out.String()
	if n := strings.Count(logs, `msg="all up"`); n != 1 {
		t.Fatalf("all up logged %d times, want 1: %s", n, logs)
	}
	upLine := logLine(t, logs, `msg="all up"`)
	if !strings.Contains(upLine, `level=INFO msg="all up"`) {
		t.Errorf("all up is not info: %s", upLine)
	}
	logHas(t, upLine, "duration", gap.String())
	logHas(t, upLine, "failed_queries", strconv.Itoa(failedWhileDown))
	logHas(t, upLine, "cause", "no route")
	o = c.Outage()
	if o.State != "up" || o.DownSince != nil || o.Cause != "" {
		t.Fatalf("after recovery: state=%s cause=%q downSince=%v", o.State, o.Cause, o.DownSince)
	}
	if o.Last == nil || o.Last.Duration != gap || o.Last.Cause != "no route" || o.Last.FailedQueries != failedWhileDown ||
		!o.Last.StartedAt.Equal(start) || !o.Last.EndedAt.Equal(start.Add(gap)) {
		t.Fatalf("last = %+v, want duration %s cause no route queries %d", o.Last, gap, failedWhileDown)
	}
	// The next collapse warns again. Last stays the previous outage until this one recovers.
	b.set(down, 0)
	for range healthFailures {
		if _, err := c.Exchange(context.Background(), q); err == nil {
			t.Fatal("want an error")
		}
	}
	if n := strings.Count(out.String(), `msg="all down"`); n != 2 {
		t.Fatalf("second collapse logged all down %d times, want 2: %s", n, out.String())
	}
	if n := strings.Count(out.String(), `msg="all up"`); n != 1 {
		t.Fatalf("all up logged %d times during the next outage: %s", n, out.String())
	}
	o = c.Outage()
	if o.State != "down" || o.Last == nil || o.Last.FailedQueries != failedWhileDown || o.Last.Cause != "no route" {
		t.Fatalf("during the next outage last must stay: state=%s last=%+v", o.State, o.Last)
	}
}

func TestAllDownCauseClass(t *testing.T) {
	refused := dialErrno(syscall.ECONNREFUSED)
	cases := []struct {
		name   string
		err    error
		cause  string
		detail string
	}{
		{"timeout", context.DeadlineExceeded, "timeout", "upstream timed out"},
		{"refused", refused, "refused", "upstream refused the connection"},
		{"tls", errors.New("tls: handshake failure"), "tls", "tls handshake failed"},
		{"transport", errors.New("boom"), "transport", "upstream transport failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out syncBuf
			clk := &fakeClock{}
			a := &stubEx{name: "udp://a", err: tc.err}
			c := newClockChain(slog.New(slog.NewTextHandler(&out, nil)), clk, a)
			q := query("example.test", dns.TypeA)
			for range healthFailures {
				if _, err := c.Exchange(context.Background(), q); err == nil {
					t.Fatal("want an error")
				}
			}
			logs := out.String()
			if n := strings.Count(logs, `msg="all down"`); n != 1 {
				t.Fatalf("all down logged %d times, want 1: %s", n, logs)
			}
			line := logLine(t, logs, `msg="all down"`)
			logHas(t, line, "cause", tc.cause)
			logHas(t, line, "detail", tc.detail)
			o := c.Outage()
			if o.State != "down" || o.Cause != tc.cause {
				t.Fatalf("outage state=%s cause=%s, want down/%s", o.State, o.Cause, tc.cause)
			}
		})
	}
}
