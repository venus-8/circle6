package capture

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/api/apitest"
	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

func TestCaptureIdleStoresNothing(t *testing.T) {
	h := NewHub()
	h.ping = time.Hour
	gone := netip.MustParseAddr("2001:db8::1")
	h.Note(gone, "gone.example.", "A", "NOERROR", time.Now())
	if !ringIsNil(h) {
		t.Fatal("ring allocated with zero subscribers")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rw := newMemRW()
	go h.Handler().ServeHTTP(rw, req(ctx, "/v1/capture"))
	waitCount(t, h, 1, 2*time.Second)
	if rw.waitHas("gone.example.", 200*time.Millisecond) {
		t.Fatalf("subscriber saw a note from before it connected: %s", rw.text())
	}
	h.Note(gone, "seen.example.", "AAAA", "NOERROR", time.Now())
	if !rw.waitHas("seen.example.", 2*time.Second) {
		t.Fatalf("subscriber missed the later note: %s", rw.text())
	}
	if strings.Contains(rw.text(), "gone.example.") {
		t.Fatalf("earlier qname was retained: %s", rw.text())
	}
}

func TestCaptureFourSubscribersTwoLeave(t *testing.T) {
	h := NewHub()
	h.ping = time.Hour
	h.ka = net.KeepAliveConfig{Enable: true, Idle: time.Second, Interval: time.Second, Count: 2}
	fix := startCaptureAPI(t, h)
	a1 := netip.MustParseAddr("2001:db8::1")
	a2 := netip.MustParseAddr("2001:db8::2")
	a3 := netip.MustParseAddr("2001:db8::3")
	a9 := netip.MustParseAddr("2001:db8::9")

	proxy := newBlackhole(t, fix.addr)
	A := fix.open(t, a1.String(), nil)
	C := fix.open(t, "", nil)
	D := fix.open(t, "", nil)
	B := fix.open(t, a2.String(), proxy.dial)
	waitCount(t, h, 4, 2*time.Second)
	if ct := A.hdr.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type %q", ct)
	}

	h.Note(a1, "a.example.", "AAAA", "NOERROR", time.Now())
	if !A.waitHas("a.example.", 2*time.Second) || !C.waitHas("a.example.", 2*time.Second) || !D.waitHas("a.example.", 2*time.Second) {
		t.Fatalf("a not delivered: A=%s C=%s D=%s", A.text(), C.text(), D.text())
	}
	if B.waitHas("a.example.", 200*time.Millisecond) {
		t.Fatalf("B received a filtered row: %s", B.text())
	}

	h.Note(a2, "b.example.", "AAAA", "NOERROR", time.Now())
	if !B.waitHas("b.example.", 2*time.Second) || !C.waitHas("b.example.", 2*time.Second) || !D.waitHas("b.example.", 2*time.Second) {
		t.Fatalf("b not delivered: B=%s C=%s D=%s", B.text(), C.text(), D.text())
	}
	if strings.Contains(A.text(), "b.example.") {
		t.Fatalf("A received b: %s", A.text())
	}

	h.Note(a3, "c.example.", "A", "NXDOMAIN", time.Now())
	if !C.waitHas("c.example.", 2*time.Second) || !D.waitHas("c.example.", 2*time.Second) {
		t.Fatalf("c not delivered: C=%s D=%s", C.text(), D.text())
	}
	time.Sleep(200 * time.Millisecond)
	if strings.Contains(A.text(), "c.example.") || strings.Contains(B.text(), "c.example.") {
		t.Fatalf("filtered subscriber received c: A=%s B=%s", A.text(), B.text())
	}
	before := qnames(h)
	if strings.Join(before, ",") != "a.example.,b.example.,c.example." {
		t.Fatalf("ring %v", before)
	}

	A.close()
	waitCount(t, h, 3, 2*time.Second)
	if got := qnames(h); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("ring reset when A left: %v", got)
	}

	// Idle so the server is back in select. stopForwarding leaves both sockets open.
	// The keepalive options are checked on the accepted socket, then the dialed peer
	// is reset. Ping is an hour, so only B's hijacked read can drop B.
	time.Sleep(100 * time.Millisecond)
	proxy.stopForwarding(t)
	serverKeepalive(t, proxy.server)
	if err := proxy.server.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := proxy.server.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for h.count() > 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if h.count() != 2 {
		t.Fatalf("reset subscriber still connected after %s, count=%d", time.Since(start), h.count())
	}
	if got := qnames(h); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("ring reset when B was dropped: %v", got)
	}

	h.Note(a9, "later.example.", "AAAA", "NOERROR", time.Now())
	if !C.waitHas("later.example.", 2*time.Second) || !D.waitHas("later.example.", 2*time.Second) {
		t.Fatalf("later row missing: C=%s D=%s", C.text(), D.text())
	}
	for _, s := range []*sseStream{C, D} {
		text := s.text()
		ia := strings.Index(text, "a.example.")
		ib := strings.Index(text, "b.example.")
		ic := strings.Index(text, "c.example.")
		il := strings.Index(text, "later.example.")
		if ia < 0 || ib < ia || ic < ib || il < ic {
			t.Fatalf("stream was reset: %s", text)
		}
		if strings.Contains(text, "event: dropped") {
			t.Fatalf("survivor was dropped: %s", text)
		}
	}
	if min, max, n := dropStats(h); n != 2 || min != 0 || max != 0 {
		t.Fatalf("survivor drops min=%d max=%d n=%d", min, max, n)
	}
	if got := qnames(h); len(got) != 4 || got[3] != "later.example." {
		t.Fatalf("ring after later note: %v", got)
	}
}

func TestCaptureUnreadSubscriberRemoved(t *testing.T) {
	h := NewHub()
	h.ping = time.Hour
	fix := startCaptureAPI(t, h)
	reader := fix.open(t, "", nil)
	waitCount(t, h, 1, 2*time.Second)

	// A client that never reads still ACKs until its window is zero, so keepalive does not fire.
	// A small receive buffer fills and the event write blocks. The handler closes that conn at 5s
	// so the write returns; only that subscriber is removed.
	tcp, err := net.Dial("tcp6", fix.addr)
	if err != nil {
		t.Fatal(err)
	}
	raw := tcp.(*net.TCPConn)
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	var rcv int
	if sc, err := raw.SyscallConn(); err == nil {
		_ = sc.Control(func(fd uintptr) {
			rcv, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		})
	}
	t.Logf("unread SO_RCVBUF=%d", rcv)
	tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: "circle6"})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	req := fmt.Sprintf("GET /v1/capture HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", fix.addr, fix.token)
	if _, err := io.WriteString(tlsConn, req); err != nil {
		t.Fatal(err)
	}
	waitCount(t, h, 2, 2*time.Second)

	client := netip.MustParseAddr("2001:db8::7")
	h.Note(client, "prime.example.", "A", "NOERROR", time.Now())
	if !reader.waitHas("prime.example.", 2*time.Second) {
		t.Fatalf("reader missed prime: %s", reader.text())
	}

	start := time.Now()
	notes := 0
	for h.count() == 2 && time.Since(start) < 15*time.Second {
		h.Note(client, fmt.Sprintf("u%05d.example.", notes), "A", "NOERROR", time.Now())
		notes++
		time.Sleep(time.Millisecond)
	}
	elapsed := time.Since(start)
	if h.count() != 1 {
		t.Fatalf("unread subscriber not removed after %s, count=%d notes=%d rcvbuf=%d", elapsed, h.count(), notes, rcv)
	}
	if elapsed < 3*time.Second {
		t.Fatalf("removed in %s, want the 5s write deadline", elapsed)
	}
	h.Note(client, "after.example.", "AAAA", "NOERROR", time.Now())
	if !reader.waitHas("after.example.", 2*time.Second) {
		t.Fatalf("reader missed the row after removal: %s", reader.text())
	}
	if !strings.Contains(reader.text(), "prime.example.") {
		t.Fatalf("reader was reset: %s", reader.text())
	}
}

func TestCaptureLastLeaveDropsRing(t *testing.T) {
	h := NewHub()
	h.ping = time.Hour
	client := netip.MustParseAddr("2001:db8::4")
	ctx, cancel := context.WithCancel(context.Background())
	rw := newMemRW()
	go h.Handler().ServeHTTP(rw, req(ctx, "/v1/capture"))
	waitCount(t, h, 1, 2*time.Second)
	h.Note(client, "first.example.", "A", "NOERROR", time.Now())
	if !rw.waitHas("first.example.", 2*time.Second) {
		t.Fatalf("missed first: %s", rw.text())
	}
	cancel()
	waitCount(t, h, 0, 2*time.Second)
	if !ringIsNil(h) {
		t.Fatal("ring still held after the last subscriber left")
	}
	h.Note(client, "ghost.example.", "A", "NOERROR", time.Now())
	if !ringIsNil(h) {
		t.Fatal("note after the last leave was retained")
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	rw2 := newMemRW()
	go h.Handler().ServeHTTP(rw2, req(ctx2, "/v1/capture"))
	waitCount(t, h, 1, 2*time.Second)
	if rw2.waitHas("ghost.example.", 200*time.Millisecond) || rw2.waitHas("first.example.", 50*time.Millisecond) {
		t.Fatalf("new subscriber saw the previous session: %s", rw2.text())
	}
	h.Note(client, "fresh.example.", "AAAA", "NOERROR", time.Now())
	if !rw2.waitHas("fresh.example.", 2*time.Second) {
		t.Fatalf("missed fresh: %s", rw2.text())
	}
	if strings.Contains(rw2.text(), "ghost.example.") || strings.Contains(rw2.text(), "first.example.") {
		t.Fatalf("previous session leaked: %s", rw2.text())
	}
}

func TestCaptureRingAndQueueCaps(t *testing.T) {
	h := NewHub()
	h.ping = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	slow := newGateRW()
	fast := newMemRW()
	go h.Handler().ServeHTTP(slow, req(ctx, "/v1/capture"))
	go h.Handler().ServeHTTP(fast, req(ctx, "/v1/capture"))
	waitCount(t, h, 2, 2*time.Second)

	client := netip.MustParseAddr("2001:db8::5")
	oldAt := time.Now().Add(-11 * time.Minute)
	h.Note(client, "aged.example.", "A", "NOERROR", oldAt)
	if !waitInt(&slow.entered, 1, 2*time.Second) {
		t.Fatal("slow subscriber did not block in the first write")
	}
	if !fast.waitHas("aged.example.", 2*time.Second) {
		t.Fatalf("fast missed aged: %s", fast.text())
	}
	h.Note(client, "fresh.example.", "A", "NOERROR", time.Now())
	if !fast.waitHas("fresh.example.", 2*time.Second) {
		t.Fatalf("fast missed fresh: %s", fast.text())
	}
	got := qnames(h)
	if len(got) != 1 || got[0] != "fresh.example." {
		t.Fatalf("age trim = %v, want only fresh", got)
	}

	const extra = ringCap + 1
	var last string
	for i := 0; i < extra; i++ {
		last = fmt.Sprintf("n%05d.example.", i)
		h.Note(client, last, "AAAA", "NOERROR", time.Now())
		if i%64 == 63 || i == extra-1 {
			if !fast.waitHas(last, 3*time.Second) {
				t.Fatalf("fast missed %s at %d", last, i)
			}
		}
	}
	got = qnames(h)
	if len(got) != ringCap {
		t.Fatalf("ring len %d, want %d", len(got), ringCap)
	}
	if containsName(got, "fresh.example.") || containsName(got, "aged.example.") || containsName(got, "n00000.example.") {
		t.Fatalf("oldest rows still in the ring: %s ... %s", got[0], got[len(got)-1])
	}
	if got[len(got)-1] != last {
		t.Fatalf("newest = %s, want %s", got[len(got)-1], last)
	}
	minD, maxD, n := dropStats(h)
	if n != 2 || minD != 0 || maxD == 0 {
		t.Fatalf("drops min=%d max=%d n=%d, want one subscriber at 0 and one over the queue", minD, maxD, n)
	}
	if strings.Contains(fast.text(), "event: dropped") {
		t.Fatal("drained subscriber got event: dropped")
	}
	close(slow.gate)
	if !slow.waitHas("event: dropped\ndata: ", 2*time.Second) {
		t.Fatalf("slow subscriber did not report drops: %s", slow.text())
	}
	if !fast.waitHas(last, time.Second) {
		t.Fatalf("fast subscriber lost the newest row: %s", fast.text())
	}
}

func TestCaptureFifthIs503(t *testing.T) {
	h := NewHub()
	h.ping = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for range maxSubs {
		go h.Handler().ServeHTTP(newMemRW(), req(ctx, "/v1/capture"))
	}
	waitCount(t, h, maxSubs, 2*time.Second)
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/capture", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("fifth status %d body %s", rec.Code, rec.Body.Bytes())
	}
	if !strings.Contains(rec.Body.String(), `"too many capture streams"`) {
		t.Fatalf("body %s", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type %q", ct)
	}
}

func TestCaptureBadClientIs400(t *testing.T) {
	h := NewHub()
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/capture?client=not-an-ip", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.Bytes())
	}
	if !strings.Contains(rec.Body.String(), `"bad client"`) {
		t.Fatalf("body %s", rec.Body.String())
	}
	if h.count() != 0 {
		t.Fatalf("bad client subscribed, count %d", h.count())
	}
}

type memRW struct {
	mu   sync.Mutex
	hdr  http.Header
	code int
	buf  bytes.Buffer
}

func newMemRW() *memRW { return &memRW{hdr: make(http.Header)} }

func (m *memRW) Header() http.Header { return m.hdr }

func (m *memRW) WriteHeader(code int) {
	m.mu.Lock()
	m.code = code
	m.mu.Unlock()
}

func (m *memRW) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buf.Write(p)
}

func (m *memRW) Flush() {}

func (m *memRW) text() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.buf.String()
}

func (m *memRW) waitHas(s string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if strings.Contains(m.text(), s) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

type gateRW struct {
	memRW
	gate    chan struct{}
	entered atomic.Int32
	once    sync.Once
}

func newGateRW() *gateRW {
	g := &gateRW{gate: make(chan struct{})}
	g.hdr = make(http.Header)
	return g
}

func (g *gateRW) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("data:")) || bytes.Contains(p, []byte("event:")) {
		g.once.Do(func() {
			g.entered.Add(1)
			<-g.gate
		})
	}
	return g.memRW.Write(p)
}

func req(ctx context.Context, raw string) *http.Request {
	return httptest.NewRequest(http.MethodGet, raw, nil).WithContext(ctx)
}

func waitCount(t *testing.T, h *Hub, n int, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if h.count() == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("subscriber count = %d, want %d", h.count(), n)
}

func waitInt(v *atomic.Int32, n int32, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if v.Load() == n {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return v.Load() == n
}

func ringIsNil(h *Hub) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ring == nil
}

func qnames(h *Hub) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ring == nil {
		return nil
	}
	rows := h.ring[h.head:]
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.QName
	}
	return out
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

func dropStats(h *Hub) (min, max uint64, n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n = len(h.subs)
	first := true
	for s := range h.subs {
		d := s.dropped.Load()
		if first {
			min, max = d, d
			first = false
			continue
		}
		if d < min {
			min = d
		}
		if d > max {
			max = d
		}
	}
	return min, max, n
}

type apiFix struct {
	srv   *api.Server
	token string
	addr  string
	base  string
}

func startCaptureAPI(t *testing.T, h *Hub) apiFix {
	t.Helper()
	files := apitest.Write(t, t.TempDir())
	srv, err := api.New(api.Options{
		Service: "circle6-dns64",
		Listen:  netip.MustParseAddrPort("[::1]:0"),
		TLSCert: files.TLSCert,
		TLSKey:  files.TLSKey,
		JWTKey:  files.JWTKey,
		Config:  func() any { return map[string]any{} },
		Status:  func() any { return map[string]any{} },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Handle("capture", h.Handler())
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Close() })
	tok, err := api.Mint(files.Key, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.Addr().String()
	return apiFix{srv: srv, token: tok, addr: addr, base: "https://" + addr}
}

func (f apiFix) open(t *testing.T, client string, dial func(context.Context, string, string) (net.Conn, error)) *sseStream {
	t.Helper()
	if dial == nil {
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp6", addr)
		}
	}
	clientHTTP := &http.Client{Transport: &http.Transport{
		DialContext:           dial,
		ResponseHeaderTimeout: 5 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
	}}
	rawURL := f.base + "/v1/capture"
	if client != "" {
		rawURL += "?client=" + url.QueryEscape(client)
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.token)
	resp, err := clientHTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET capture: %d %s", resp.StatusCode, b)
	}
	s := &sseStream{body: resp.Body, hdr: resp.Header}
	go s.read()
	return s
}

type sseStream struct {
	body io.ReadCloser
	hdr  http.Header
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (s *sseStream) read() {
	tmp := make([]byte, 2048)
	for {
		n, err := s.body.Read(tmp)
		if n > 0 {
			s.mu.Lock()
			s.buf.Write(tmp[:n])
			s.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (s *sseStream) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *sseStream) waitHas(sub string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if strings.Contains(s.text(), sub) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

func (s *sseStream) close() { _ = s.body.Close() }

// serverKeepalive checks the accepted socket paired with dialed.
// Its local address is dialed.RemoteAddr and its peer is dialed.LocalAddr,
// so the dialed fd itself does not match. Values are seconds from this test's h.ka.
func serverKeepalive(t *testing.T, dialed *net.TCPConn) {
	t.Helper()
	if dialed == nil {
		t.Fatal("dialed conn is nil")
	}
	wantLocal := mustAddrPort(t, dialed.RemoteAddr())
	wantPeer := mustAddrPort(t, dialed.LocalAddr())
	idleOpt, intvlOpt, cntOpt := keepaliveOpts()
	fds, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range fds {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		local, err := unix.Getsockname(fd)
		if err != nil { // ENOTSOCK, or EBADF while /dev/fd is walked
			continue
		}
		peer, err := unix.Getpeername(fd)
		if err != nil {
			continue
		}
		gotLocal, ok := sockaddrPort(local)
		if !ok || gotLocal != wantLocal {
			continue
		}
		gotPeer, ok := sockaddrPort(peer)
		if !ok || gotPeer != wantPeer {
			continue
		}
		idle, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, idleOpt)
		if err != nil {
			t.Fatal(err)
		}
		intvl, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, intvlOpt)
		if err != nil {
			t.Fatal(err)
		}
		cnt, err := unix.GetsockoptInt(fd, unix.IPPROTO_TCP, cntOpt)
		if err != nil {
			t.Fatal(err)
		}
		if idle != 1 || intvl != 1 || cnt != 2 {
			t.Fatalf("server keepalive idle=%d interval=%d count=%d, want 1, 1, 2", idle, intvl, cnt)
		}
		return
	}
	t.Fatalf("server capture socket not found, local %s peer %s", wantLocal, wantPeer)
}

func mustAddrPort(t *testing.T, a net.Addr) netip.AddrPort {
	t.Helper()
	ta, ok := a.(*net.TCPAddr)
	if !ok || ta == nil {
		t.Fatalf("addr %T %v", a, a)
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		t.Fatalf("addr %v", ta)
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(ta.Port))
}

func sockaddrPort(sa unix.Sockaddr) (netip.AddrPort, bool) {
	switch s := sa.(type) {
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(s.Addr).Unmap(), uint16(s.Port)), true
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(s.Addr), uint16(s.Port)), true
	default:
		return netip.AddrPort{}, false
	}
}

type blackhole struct {
	ln     net.Listener
	stop   chan struct{}
	ready  chan struct{}
	wg     sync.WaitGroup
	mu     sync.Mutex
	client net.Conn
	server *net.TCPConn
}

func newBlackhole(t *testing.T, upstream string) *blackhole {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &blackhole{ln: ln, stop: make(chan struct{}), ready: make(chan struct{})}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s, err := net.Dial("tcp6", upstream)
		if err != nil {
			_ = c.Close()
			return
		}
		tcp, ok := s.(*net.TCPConn)
		if !ok {
			_ = c.Close()
			_ = s.Close()
			return
		}
		b.mu.Lock()
		b.client = c
		b.server = tcp
		b.mu.Unlock()
		b.wg.Add(2)
		go b.copy(c, tcp)
		go b.copy(tcp, c)
		close(b.ready)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.client != nil {
			_ = b.client.Close()
		}
		if b.server != nil {
			_ = b.server.Close()
		}
	})
	return b
}

func (b *blackhole) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp6", b.ln.Addr().String())
}

func (b *blackhole) stopForwarding(t *testing.T) {
	t.Helper()
	select {
	case <-b.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not accept")
	}
	close(b.stop)
	b.wg.Wait()
}

func (b *blackhole) copy(dst, src net.Conn) {
	defer b.wg.Done()
	buf := make([]byte, 32<<10)
	for {
		_ = src.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		select {
		case <-b.stop:
			return
		default:
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			return
		}
	}
}
