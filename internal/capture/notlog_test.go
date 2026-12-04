package capture_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/capture"
	"github.com/venus-8/circle6/internal/dns64"
	"github.com/venus-8/circle6/internal/server"
)

// External test package: server imports capture, so a test that starts a server cannot be package capture.

type failExchange struct {
	n int
}

func (f *failExchange) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) {
	f.n++
	return nil, errors.New("upstream down")
}

func TestCaptureNotLogOrMetric(t *testing.T) {
	h := capture.NewHub()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rw := newBody()
	go h.Handler().ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/v1/capture", nil).WithContext(ctx))
	if !rw.waitStatus(http.StatusOK, 2*time.Second) {
		t.Fatal("capture handler did not start")
	}

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	up := &failExchange{}
	res := dns64.New(up, netip.MustParsePrefix("64:ff9b::/96"))
	srv, err := server.Listen([]server.Bind{{
		Addr: netip.MustParseAddrPort("[::1]:0"),
		Res:  res,
	}}, false, logger)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetCapture(h)
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() {
		shut, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = srv.Shutdown(shut)
	})

	q := new(dns.Msg)
	q.SetQuestion("ipv4only.arpa.", dns.TypeAAAA)
	c := &dns.Client{Net: "udp6", Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(q, srv.Addrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode %d", resp.Rcode)
	}
	if up.n != 0 {
		t.Fatalf("ipv4only.arpa went upstream %d times", up.n)
	}
	if !rw.waitHas("ipv4only.arpa.", 2*time.Second) {
		t.Fatalf("capture missed the query: %s", rw.text())
	}
	if strings.Contains(logs.String(), "msg=query") {
		t.Fatalf("query log line with log_queries off: %s", logs.String())
	}
	ev := eventJSON(t, rw.text())
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(ev, &keys); err != nil {
		t.Fatal(err)
	}
	want := []string{"time", "client", "qname", "qtype", "rcode"}
	if len(keys) != len(want) {
		t.Fatalf("event keys %s", ev)
	}
	for _, k := range want {
		if _, ok := keys[k]; !ok {
			t.Fatalf("event missing %s: %s", k, ev)
		}
	}
	var parsed struct {
		Client string `json:"client"`
		QName  string `json:"qname"`
		QType  string `json:"qtype"`
		RCode  string `json:"rcode"`
	}
	if err := json.Unmarshal(ev, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.QName != "ipv4only.arpa." || parsed.QType != "AAAA" || parsed.RCode != "NOERROR" || parsed.Client != "::1" {
		t.Fatalf("event %+v", parsed)
	}

	state, err := json.Marshal(api.RuntimeState{LogLevel: "info", Metrics: false})
	if err != nil {
		t.Fatal(err)
	}
	var stateKeys map[string]json.RawMessage
	if err := json.Unmarshal(state, &stateKeys); err != nil {
		t.Fatal(err)
	}
	if _, ok := stateKeys["capture"]; ok {
		t.Fatalf("runtime state has capture: %s", state)
	}
	if _, ok := stateKeys["log_queries"]; ok {
		t.Fatalf("unset log_queries was encoded: %s", state)
	}
	on := true
	withQueries, err := json.Marshal(api.RuntimeState{LogLevel: "info", LogQueries: &on, Metrics: true})
	if err != nil {
		t.Fatal(err)
	}
	var qKeys map[string]json.RawMessage
	if err := json.Unmarshal(withQueries, &qKeys); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"log_level", "log_queries", "metrics"} {
		if _, ok := qKeys[k]; !ok {
			t.Fatalf("runtime missing %s: %s", k, withQueries)
		}
	}
	if _, ok := qKeys["capture"]; ok || len(qKeys) != 3 {
		t.Fatalf("runtime keys %s", withQueries)
	}

	set := false
	rec := httptest.NewRecorder()
	api.Runtime(api.RuntimeControl{
		HasQueries: true,
		State:      func() api.RuntimeState { return api.RuntimeState{LogLevel: "info"} },
		Set: func(api.RuntimeChange) api.RuntimeState {
			set = true
			return api.RuntimeState{LogLevel: "info"}
		},
	}).ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/v1/runtime", strings.NewReader(`{"capture":true}`)))
	if rec.Code != http.StatusBadRequest || set {
		t.Fatalf("PUT capture: %d set=%v body %s", rec.Code, set, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "unknown key") {
		t.Fatalf("body %s", rec.Body.String())
	}
}

func eventJSON(t *testing.T, body string) []byte {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if rest, ok := strings.CutPrefix(line, "data: "); ok && strings.HasPrefix(rest, "{") {
			return []byte(rest)
		}
	}
	t.Fatalf("no data event in %s", body)
	return nil
}

type bodyRW struct {
	mu   sync.Mutex
	hdr  http.Header
	code int
	buf  bytes.Buffer
}

func newBody() *bodyRW { return &bodyRW{hdr: make(http.Header)} }

func (b *bodyRW) Header() http.Header { return b.hdr }

func (b *bodyRW) WriteHeader(code int) {
	b.mu.Lock()
	b.code = code
	b.mu.Unlock()
}

func (b *bodyRW) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *bodyRW) Flush() {}

func (b *bodyRW) text() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *bodyRW) status() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.code
}

func (b *bodyRW) waitStatus(code int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if b.status() == code {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return b.status() == code
}

func (b *bodyRW) waitHas(s string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(b.text(), s) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return strings.Contains(b.text(), s)
}
