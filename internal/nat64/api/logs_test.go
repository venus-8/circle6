package api

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func drain(c *logClient) []string {
	var out []string
	for {
		select {
		case l := <-c.ch:
			out = append(out, l)
		default:
			return out
		}
	}
}

func TestLogHubFanOut(t *testing.T) {
	h := NewLogHub()
	a, err := h.subscribe()
	if err != nil {
		t.Fatal(err)
	}
	b, err := h.subscribe()
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("one\ntwo\n")
	n, err := h.Write(src)
	if n != len(src) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	copy(src, "XXX\nXXX\n") // the hub must have copied the bytes
	for name, c := range map[string]*logClient{"a": a, "b": b} {
		if got := strings.Join(drain(c), "|"); got != "one|two" {
			t.Errorf("client %s got %q", name, got)
		}
	}
	h.unsubscribe(a)
	_, _ = h.Write([]byte("three\n"))
	if got := drain(a); len(got) != 0 {
		t.Errorf("unsubscribed client got %v", got)
	}
	if got := strings.Join(drain(b), "|"); got != "three" {
		t.Errorf("client b got %q", got)
	}
}

func TestLogHubMultiLineWrite(t *testing.T) {
	h := NewLogHub()
	c, _ := h.subscribe()
	_, _ = h.Write([]byte("\nl1\n\nl2\nl3\n\n"))
	if got := strings.Join(drain(c), "|"); got != "l1|l2|l3" {
		t.Errorf("got %q, want empty pieces dropped", got)
	}
	_, _ = h.Write([]byte(""))
	_, _ = h.Write([]byte("\n"))
	if got := drain(c); len(got) != 0 {
		t.Errorf("empty writes produced %v", got)
	}
	if c.dropped.Load() != 0 {
		t.Errorf("dropped = %d", c.dropped.Load())
	}
}

func TestLogHubSlowClientDropsAndNeverBlocks(t *testing.T) {
	h := NewLogHub()
	slow, _ := h.subscribe()
	fast, _ := h.subscribe()
	const total = 10000
	fastGot := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range total {
			if n, err := h.Write(fmt.Appendf(nil, "line-%d\n", i)); err != nil || n == 0 {
				t.Errorf("Write = %d, %v", n, err)
				return
			}
			fastGot += len(drain(fast)) // the fast client keeps up
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Write blocked on a client that never reads")
	}
	if cap(slow.ch) != logQueue || len(slow.ch) != logQueue {
		t.Errorf("queue len=%d cap=%d, want both %d", len(slow.ch), cap(slow.ch), logQueue)
	}
	if got, want := slow.dropped.Load(), uint64(total-logQueue); got != want {
		t.Errorf("slow dropped = %d, want %d", got, want)
	}
	if fast.dropped.Load() != 0 || fastGot != total {
		t.Errorf("fast client: dropped=%d got=%d, want 0 and %d", fast.dropped.Load(), fastGot, total)
	}
	if first := <-slow.ch; first != "line-0" {
		t.Errorf("slow queue keeps the oldest lines, first = %q", first)
	}
}

func TestLogHubLimitAndClose(t *testing.T) {
	h := NewLogHub()
	var cs []*logClient
	for range MaxLogStreams {
		c, err := h.subscribe()
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	if _, err := h.subscribe(); err != errTooManyStreams {
		t.Errorf("fifth subscribe: %v", err)
	}
	h.unsubscribe(cs[0])
	if _, err := h.subscribe(); err != nil {
		t.Errorf("subscribe after a slot freed: %v", err)
	}
	h.Close()
	h.Close()
	for _, c := range cs[1:] {
		select {
		case <-c.done:
		default:
			t.Error("Close did not signal a client")
		}
	}
	if _, err := h.subscribe(); err != errHubClosed {
		t.Errorf("subscribe after Close: %v", err)
	}
	if h.count() != 0 {
		t.Errorf("count = %d", h.count())
	}
	if n, err := h.Write([]byte("x\n")); n != 2 || err != nil {
		t.Errorf("Write after Close = %d, %v", n, err)
	}
}

// sink is a concurrency-safe ResponseWriter stand-in for stream.
type sink struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *sink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *sink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLogStreamDroppedEvent(t *testing.T) {
	h := NewLogHub()
	h.ping = time.Hour
	c, _ := h.subscribe()
	for i := range logQueue + 5 {
		_, _ = h.Write(fmt.Appendf(nil, "line-%d\n", i))
	}
	out := &sink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.stream(ctx, out, func() error { return nil }, c)
	}()
	last := fmt.Sprintf("data: line-%d\n\n", logQueue-1)
	waitFor(t, "queue drained", func() bool { return strings.HasSuffix(out.String(), last) })
	want := "event: dropped\ndata: 5\n\ndata: line-0\n\ndata: line-1\n\n"
	if got := out.String(); !strings.HasPrefix(got, want) {
		t.Errorf("stream starts %q, want prefix %q", got[:min(len(got), 80)], want)
	}
	if n := strings.Count(out.String(), "event: dropped"); n != 1 {
		t.Errorf("dropped events = %d, want 1", n)
	}
	// No new drops: the next line is a plain data event.
	_, _ = h.Write([]byte("after\n"))
	waitFor(t, "after line", func() bool { return strings.HasSuffix(out.String(), "data: after\n\n") })
	if n := strings.Count(out.String(), "event: dropped"); n != 1 {
		t.Errorf("dropped events after a drop-free line = %d, want 1", n)
	}
	cancel()
	<-done
}

func TestLogStreamDroppedTotalIsCumulative(t *testing.T) {
	h := NewLogHub()
	h.ping = time.Hour
	c, _ := h.subscribe()
	for i := range logQueue + 3 {
		_, _ = h.Write(fmt.Appendf(nil, "a-%d\n", i))
	}
	out := &sink{}
	gate := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.stream(ctx, out, func() error { <-gate; return nil }, c) // flush blocks until released
	}()
	// The stream took the first line and blocks in flush; refill the queue and overflow it again.
	waitFor(t, "first event written", func() bool { return strings.Contains(out.String(), "data: 3\n") })
	waitFor(t, "slot freed", func() bool { return len(c.ch) < logQueue })
	for i := 0; i < logQueue+10; i++ {
		_, _ = h.Write(fmt.Appendf(nil, "b-%d\n", i))
	}
	total := c.dropped.Load()
	if total <= 3 {
		t.Fatalf("expected more drops, total %d", total)
	}
	close(gate)
	waitFor(t, "second dropped event", func() bool {
		return strings.Contains(out.String(), fmt.Sprintf("event: dropped\ndata: %d\n\n", total))
	})
	cancel()
	<-done
}

func newLogsFixture(t *testing.T, ping time.Duration) (*fixture, *LogHub, string) {
	t.Helper()
	f := newFixture(t)
	h := NewLogHub()
	if ping > 0 {
		h.ping = ping
	}
	f.srv.HandleLogs(h)
	return f, h, "Bearer " + f.token(t)
}

// openLogs connects and returns the response and a reader; cancel closes the connection.
func openLogs(t *testing.T, f *fixture, authz string) (*http.Response, *bufio.Reader, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url+"/v1/logs", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", authz)
	resp, err := f.client.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = resp.Body.Close() })
	return resp, bufio.NewReader(resp.Body), cancel
}

// readBlock reads one SSE block (up to the blank line), without the trailing blank line.
func readBlock(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	var sb strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v (have %q)", err, sb.String())
		}
		if line == "\n" {
			return sb.String()
		}
		sb.WriteString(line)
	}
}

func TestLogsHandlerStreamsLines(t *testing.T) {
	f, h, authz := newLogsFixture(t, 0)
	resp, r, _ := openLogs(t, f, authz)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q", cc)
	}
	_, _ = h.Write([]byte("time=x level=INFO msg=hello\n"))
	if got := readBlock(t, r); got != "data: time=x level=INFO msg=hello\n" {
		t.Errorf("event = %q", got)
	}
	_, _ = h.Write([]byte("second\nthird\n"))
	if a, b := readBlock(t, r), readBlock(t, r); a != "data: second\n" || b != "data: third\n" {
		t.Errorf("events = %q, %q", a, b)
	}
	// logs is listed in info.endpoints.
	_, body := f.get(t, http.MethodGet, "/v1/info", authz)
	if !strings.Contains(string(body), `"logs"`) {
		t.Errorf("info lacks logs: %s", body)
	}
}

func TestLogsHandlerPing(t *testing.T) {
	f, _, authz := newLogsFixture(t, 20*time.Millisecond)
	_, r, _ := openLogs(t, f, authz)
	for range 2 {
		if got := readBlock(t, r); got != ": ping\n" {
			t.Errorf("block = %q, want a ping comment", got)
		}
	}
}

func TestLogsHandlerFifthStream503(t *testing.T) {
	f, h, authz := newLogsFixture(t, 0)
	for range MaxLogStreams {
		resp, _, _ := openLogs(t, f, authz)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	resp, body := f.get(t, http.MethodGet, "/v1/logs", authz)
	if resp.StatusCode != http.StatusServiceUnavailable || strings.TrimSpace(string(body)) != `{"error":"too many log streams"}` {
		t.Errorf("fifth stream: %d %s", resp.StatusCode, body)
	}
	if h.count() != MaxLogStreams {
		t.Errorf("count = %d", h.count())
	}
}

func TestLogsHandlerNeedsToken(t *testing.T) {
	f, h, _ := newLogsFixture(t, 0)
	resp, _ := f.get(t, http.MethodGet, "/v1/logs", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if h.count() != 0 {
		t.Errorf("count = %d", h.count())
	}
}

func TestLogsHandlerDisconnectUnsubscribes(t *testing.T) {
	f, h, authz := newLogsFixture(t, 0)
	_, _, cancel := openLogs(t, f, authz)
	if h.count() != 1 {
		t.Fatalf("count after connect = %d", h.count())
	}
	cancel()
	waitFor(t, "unsubscribe", func() bool { return h.count() == 0 })
}

func TestLogsHandlerShutdownEndsStream(t *testing.T) {
	f, h, authz := newLogsFixture(t, 0)
	_, r, _ := openLogs(t, f, authz)
	_, _ = h.Write([]byte("last words\n"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := f.srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Shutdown took %v with a stream open", d)
	}
	if got := readBlock(t, r); got != "data: last words\n" {
		t.Errorf("queued line lost on shutdown: %q", got)
	}
}
