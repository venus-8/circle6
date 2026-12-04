package nat64

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/nat64/api"
	"github.com/venus-8/circle6/internal/nat64/stats"
)

func TestClassifyDial(t *testing.T) {
	refused := timeoutErr{unwrap: syscall.ECONNREFUSED}
	cases := []struct {
		err  error
		kind string
	}{
		{timeoutErr{}, stats.KindDialTimeout},
		{fmt.Errorf("dial: %w", context.DeadlineExceeded), stats.KindDialTimeout},
		{fmt.Errorf("dial: %w", os.ErrDeadlineExceeded), stats.KindDialTimeout},
		{refused, stats.KindDialTimeout}, // timeout wins over the syscall class
		{fmt.Errorf("dial: %w", syscall.ECONNREFUSED), stats.KindDialRefused},
		{fmt.Errorf("dial: %w", syscall.EHOSTUNREACH), stats.KindDialUnreachable},
		{fmt.Errorf("dial: %w", syscall.ENETUNREACH), stats.KindDialUnreachable},
		{errors.New("fake: no route"), stats.KindDialOther},
		{nil, stats.KindDialOther},
	}
	for _, c := range cases {
		if got := classifyDial(c.err); got != c.kind {
			t.Errorf("classifyDial(%v) = %s, want %s", c.err, got, c.kind)
		}
	}
}

// timeoutErr is a net.Error. unwrap, when set, is also reported by Unwrap.
type timeoutErr struct{ unwrap error }

func (e timeoutErr) Error() string {
	if e.unwrap != nil {
		return "i/o timeout: " + e.unwrap.Error()
	}
	return "i/o timeout"
}
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
func (e timeoutErr) Unwrap() error { return e.unwrap }

func TestFlowLineLevel(t *testing.T) {
	var buf bytes.Buffer
	level := new(slog.LevelVar)
	level.Set(slog.LevelDebug)
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: level}))
	px, _, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: newFakeDialer(t), Log: log})
	client := netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), 9)
	dst := "192.0.2.1:443"

	px.logFlow("tcp", client, dst, 1, 2, time.Now(), "ok", nil)
	if !strings.Contains(buf.String(), "level=DEBUG") || !strings.Contains(buf.String(), "msg=flow") {
		t.Fatalf("log_flows off, line = %q", buf.String())
	}
	t.Logf("flow line off: %s", strings.TrimSpace(buf.String()))

	buf.Reset()
	px.SetLogFlows(true)
	px.logFlow("tcp", client, dst, 1, 2, time.Now(), "ok", nil)
	line := buf.String()
	if !strings.Contains(line, "level=INFO") || !strings.Contains(line, "msg=flow") || strings.Contains(line, "level=DEBUG") {
		t.Fatalf("log_flows on, line = %q", line)
	}
	t.Logf("flow line on: %s", strings.TrimSpace(line))

	buf.Reset()
	level.Set(slog.LevelWarn)
	px.logFlow("tcp", client, dst, 1, 2, time.Now(), "refused", errors.New("non_global"))
	if strings.Contains(buf.String(), "msg=flow") {
		t.Fatalf("line written above info: %s", buf.String())
	}
	// The refusal is still counted: the level check is after the window update.
	rep := px.ErrorReport()
	if rep.FailedTotal != 0 {
		t.Fatal("metrics are off; a hidden line must not require the window")
	}
	px.SetMetrics(true)
	px.logFlow("tcp", client, dst, 0, 0, time.Time{}, "refused", errors.New("non_global"))
	rep = px.ErrorReport()
	if rep.FailedTotal != 1 || len(rep.Types) != 1 || rep.Types[0].Type != stats.KindRefusedNonGlobal {
		t.Fatalf("hidden refusal not counted: %+v", rep)
	}
	if strings.Contains(buf.String(), "msg=flow") {
		t.Fatalf("line written above info with metrics on: %s", buf.String())
	}
}

func TestLogFlowRecordsEachFailure(t *testing.T) {
	px := metricsAt(t, time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC))
	client := netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), 9)
	dst := "192.0.2.1:443"
	cases := []struct {
		result string
		err    error
		kind   string
	}{
		{"refused", errors.New("non_global"), stats.KindRefusedNonGlobal},
		{"refused", errors.New("own_address"), stats.KindRefusedOwnAddress},
		{"cap_dropped", nil, stats.KindCapDropped},
		{"dial_failed", timeoutErr{}, stats.KindDialTimeout},
		{"dial_failed", fmt.Errorf("dial: %w", syscall.ECONNREFUSED), stats.KindDialRefused},
		{"dial_failed", fmt.Errorf("dial: %w", syscall.EHOSTUNREACH), stats.KindDialUnreachable},
		{"dial_failed", fmt.Errorf("dial: %w", syscall.ENETUNREACH), stats.KindDialUnreachable},
		{"dial_failed", errors.New("fake: reset"), stats.KindDialOther},
	}
	for _, c := range cases {
		before := px.ErrorReport().FailedTotal
		px.logFlow("tcp", client, dst, 0, 0, time.Time{}, c.result, c.err)
		rep := px.ErrorReport()
		if rep.FailedTotal != before+1 {
			t.Errorf("%s %v: failed_total %d, want %d", c.result, c.err, rep.FailedTotal, before+1)
		}
	}
	px.logFlow("tcp", client, dst, 1, 1, time.Now(), "ok", nil)
	px.logFlow("tcp", client, dst, 0, 0, time.Now(), "error", errors.New("splice"))
	rep := px.ErrorReport()
	if rep.FailedTotal != int64(len(cases)) {
		t.Fatalf("ok/error counted as failures: failed_total %d", rep.FailedTotal)
	}
	got := map[string]int64{}
	for _, ty := range rep.Types {
		got[ty.Type] = ty.Count
	}
	want := map[string]int64{
		stats.KindRefusedNonGlobal: 1, stats.KindRefusedOwnAddress: 1, stats.KindCapDropped: 1,
		stats.KindDialTimeout: 1, stats.KindDialRefused: 1, stats.KindDialUnreachable: 2, stats.KindDialOther: 1,
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("type %s = %d, want %d (got %v)", k, got[k], n, got)
		}
	}
	if px.Stats().FlowsRefusedTotal != 2 || px.Stats().FlowsDialFailedTotal != 5 || px.Stats().FlowsCapDroppedTotal != 0 {
		// cap_dropped's counter is admit's, not logFlow's. dial_failed and refused are logFlow's.
		t.Errorf("counters = %+v", px.Stats())
	}
}

func TestNat64ErrorsBody(t *testing.T) {
	// A bare proxy: New's history goroutine reads now, so the clock is set before anything runs.
	px := observeProxy(time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC))
	h := api.WhenMetrics(func() bool { return px.ctr.enabled.Load() }, api.FlowErrors(px.ErrorReport))
	if code, body := call(h, "/v1/errors"); code != http.StatusConflict || body != `{"error":"metrics disabled"}` {
		t.Fatalf("off: %d %s", code, body)
	}
	px.SetMetrics(true)
	a := netip.MustParseAddr("2001:db8::1")
	b := netip.MustParseAddr("2001:db8::2")
	px.noteFailure(stats.KindDialTimeout, a, "192.0.2.1:443")
	px.noteFailure(stats.KindDialTimeout, a, "192.0.2.1:443")
	px.noteFailure(stats.KindDialRefused, b, "192.0.2.1:443")
	px.noteFailure(stats.KindDialUnreachable, a, "192.0.2.10")
	px.noteFailure(stats.KindDialOther, a, "192.0.2.1:80")
	px.noteFailure(stats.KindCapDropped, a, "192.0.2.1:443")
	px.noteFailure(stats.KindRefusedNonGlobal, a, "192.0.2.1:53")
	px.noteFailure(stats.KindRefusedOwnAddress, b, "192.0.2.1")

	const want = `{"minutes":5,"types":[{"type":"dial_timeout","count":2},{"type":"cap_dropped","count":1},{"type":"dial_other","count":1},{"type":"dial_refused","count":1},{"type":"dial_unreachable","count":1},{"type":"refused_non_global","count":1},{"type":"refused_own_address","count":1}],"destinations":{"items":[{"key":"192.0.2.1:443","count":4},{"key":"192.0.2.1","count":1},{"key":"192.0.2.10","count":1},{"key":"192.0.2.1:53","count":1},{"key":"192.0.2.1:80","count":1}],"other":0,"total":8},"clients":{"items":[{"key":"2001:db8::1","count":6},{"key":"2001:db8::2","count":2}],"other":0,"total":8},"failed_total":8}`
	if code, body := call(h, "/v1/errors"); code != http.StatusOK || body != want {
		t.Fatalf("errors:\n got %s\nwant %s", body, want)
	}
	t.Logf("BODY /v1/errors %s", want)

	px.SetMetrics(true) // already on: the window stays
	if _, body := call(h, "/v1/errors"); body != want {
		t.Fatalf("SetMetrics(true) while on reset errors: %s", body)
	}
	px.SetMetrics(false)
	if code, body := call(h, "/v1/errors"); code != http.StatusConflict || body != `{"error":"metrics disabled"}` {
		t.Fatalf("off again: %d %s", code, body)
	}
	px.SetMetrics(true)
	const empty = `{"minutes":5,"types":[],"destinations":{"items":[],"other":0,"total":0},"clients":{"items":[],"other":0,"total":0},"failed_total":0}`
	if _, body := call(h, "/v1/errors"); body != empty {
		t.Fatalf("fresh window: %s", body)
	}
}

func TestNat64TopBody(t *testing.T) {
	at := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	px := metricsAt(t, at)
	a := netip.MustParseAddrPort("[2001:db8::1]:1")
	b := netip.MustParseAddrPort("[2001:db8::2]:2")
	d1 := netip.MustParseAddrPort("192.0.2.1:443")
	d2 := netip.MustParseAddrPort("192.0.2.10:53")
	px.noteAdmit("tcp", a, d1)
	px.noteAdmit("tcp", a, d1)
	px.noteAdmit("udp", b, d2)
	px.noteEcho(a.Addr()) // an echo is not an admitted flow
	var up, down int64 = 100, 40
	px.noteEnd(a.Addr(), d1.Addr(), &up, &down)
	up, down = 10, 5
	px.noteEnd(a.Addr(), d1.Addr(), &up, &down)

	h := api.Top(px.TopLists)
	const want = `{"minutes":5,"tops":[{"name":"destinations","items":[{"key":"192.0.2.1","count":2},{"key":"192.0.2.10","count":1}],"other":0,"total":3},{"name":"ports","items":[{"key":"tcp/443","count":2},{"key":"udp/53","count":1}],"other":0,"total":3},{"name":"clients","items":[{"key":"2001:db8::1","count":2},{"key":"2001:db8::2","count":1}],"other":0,"total":3},{"name":"bytes_destinations","items":[{"key":"192.0.2.1","count":155}],"other":0,"total":155}]}`
	if code, body := call(h, "/v1/top?minutes=5&n=10"); code != http.StatusOK || body != want {
		t.Fatalf("top:\n got %s\nwant %s", body, want)
	}
	t.Logf("BODY /v1/top %s", want)
	if _, body := call(h, "/v1/top?minutes=5&n=1"); !strings.Contains(body, `"items":[{"key":"192.0.2.1","count":2}]`) || !strings.Contains(body, `"total":3`) {
		t.Fatalf("n=1 did not keep total: %s", body)
	}
	if code, body := call(h, "/v1/top?minutes=0"); code != http.StatusBadRequest {
		t.Fatalf("minutes=0: %d %s", code, body)
	}
	if _, body := call(h, "/v1/top"); !strings.Contains(body, `"minutes":10`) {
		t.Fatalf("default minutes: %s", body)
	}
}

func TestNat64ClientsBody(t *testing.T) {
	at := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	px := metricsAt(t, at)
	a := netip.MustParseAddrPort("[2001:db8::1]:1")
	b := netip.MustParseAddrPort("[2001:db8::2]:2")
	d1 := netip.MustParseAddrPort("192.0.2.1:443")
	px.noteAdmit("tcp", a, d1)
	px.noteAdmit("tcp", a, d1)
	px.noteEcho(a.Addr())
	px.noteAdmit("udp", b, netip.MustParseAddrPort("192.0.2.10:53"))
	var up, down int64 = 100, 40
	px.noteEnd(a.Addr(), d1.Addr(), &up, &down)
	up, down = 10, 5
	px.noteEnd(a.Addr(), d1.Addr(), &up, &down)
	px.noteFailure(stats.KindRefusedNonGlobal, a.Addr(), "192.0.2.1:53")

	h := api.FlowClients(px.ClientList)
	const want = `{"since":"2026-11-17T10:00:00Z","clients":[{"address":"2001:db8::1","transports":{"icmp":1,"tcp":2},"total":3,"last_seen":"2026-11-17T10:00:00Z","live":0,"bytes_to_ipv4":110,"bytes_from_ipv4":45,"refused":1},{"address":"2001:db8::2","transports":{"udp":1},"total":1,"last_seen":"2026-11-17T10:00:00Z","live":1,"bytes_to_ipv4":0,"bytes_from_ipv4":0,"refused":0}],"other":{"clients":0,"transports":{},"total":0,"live":0,"bytes_to_ipv4":0,"bytes_from_ipv4":0,"refused":0}}`
	if code, body := call(h, "/v1/clients"); code != http.StatusOK || body != want {
		t.Fatalf("clients:\n got %s\nwant %s", body, want)
	}
	t.Logf("BODY /v1/clients %s", want)
}

func TestRefusedCountsOnceWhenHidden(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))
	px, nep, _ := newProxyCfg(t, Config{Prefix: wkp, Dialer: newFakeDialer(t), Log: log})
	px.SetMetrics(true)
	src := netip.AddrPortFrom(clientIP, 40000)
	dst := netip.MustParseAddr("64:ff9b::c000:201") // 192.0.2.1
	inject(nep, udpPacket(src, netip.AddrPortFrom(dst, 53), []byte("q")))
	if strings.Contains(buf.String(), "msg=flow") {
		t.Fatalf("flow line at error with log_flows off: %s", buf.String())
	}
	if s := px.Stats(); s.FlowsRefusedTotal != 1 {
		t.Fatalf("refused = %d, want 1 (no double count)", s.FlowsRefusedTotal)
	}
	rep := px.ErrorReport()
	if rep.FailedTotal != 1 || len(rep.Types) != 1 || rep.Types[0].Type != stats.KindRefusedNonGlobal || rep.Types[0].Count != 1 {
		t.Fatalf("errors = %+v", rep)
	}
	if len(rep.Destinations.Items) != 1 || rep.Destinations.Items[0].Key != "192.0.2.1:53" || rep.Destinations.Items[0].Count != 1 {
		t.Fatalf("destinations = %+v", rep.Destinations)
	}
	if len(rep.Clients.Items) != 1 || rep.Clients.Items[0].Key != "2001:db8::1" {
		t.Fatalf("clients = %+v", rep.Clients)
	}
	cl := px.ClientList()
	if len(cl.Clients) != 1 || cl.Clients[0].Refused != 1 || cl.Clients[0].Total != 0 {
		t.Fatalf("client row = %+v", cl.Clients)
	}
}

func TestEchoCountsIcmpTransportOnly(t *testing.T) {
	fp := &fakePinger{err: errors.New("fake: timeout")}
	px, nep, _ := newProxy(t, wkp, newFakeDialer(t), fp)
	px.SetMetrics(true)
	inject(nep, echoRequest(clientIP, netip.MustParseAddr("64:ff9b::808:808"), 1, 1, []byte("x")))
	cl := px.ClientList()
	if len(cl.Clients) != 1 || cl.Clients[0].Address != "2001:db8::1" || cl.Clients[0].Transports["icmp"] != 1 || cl.Clients[0].Total != 1 || cl.Clients[0].Live != 0 {
		t.Fatalf("echo client = %+v", cl.Clients)
	}
	for _, top := range px.TopLists(10, 10) {
		if top.Total != 0 {
			t.Errorf("echo counted in %s: %+v", top.Name, top)
		}
	}
	waitStats(t, px, "failed ping", func(s Stats) bool { return s.PingsFailedTotal == 1 })
	if rep := px.ErrorReport(); rep.FailedTotal != 0 || len(rep.Types) != 0 {
		t.Fatalf("ping failure entered the error window: %+v", rep)
	}
}

// observeProxy is a proxy with no netstack and no history goroutine, so tests can pin now.
func observeProxy(at time.Time) *Proxy {
	return &Proxy{
		now:  func() time.Time { return at },
		log:  slog.New(slog.DiscardHandler),
		hist: newHistory(),
	}
}

func metricsAt(t *testing.T, at time.Time) *Proxy {
	t.Helper()
	px := observeProxy(at)
	px.SetMetrics(true)
	return px
}

func call(h http.Handler, target string) (int, string) {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec.Code, strings.TrimSpace(rec.Body.String())
}
