package route

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

// fake is an in-memory Router. addGate and delGate, when set, block that call until they are closed,
// after signalling on addIn or delIn.
type fake struct {
	mu        sync.Mutex
	have      map[key]Route
	addErr    error
	listErr   error
	listCalls int
	afterList func() // runs in List after the snapshot is taken
	addGate   chan struct{}
	addIn     chan struct{}
	delGate   chan struct{}
	delIn     chan struct{}
}

func (f *fake) Add(r Route) error {
	if f.addGate != nil {
		f.addIn <- struct{}{}
		<-f.addGate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addErr != nil {
		return f.addErr
	}
	if f.have == nil {
		f.have = map[key]Route{}
	}
	f.have[key{r.Table, r.Addr}] = r
	return nil
}

func (f *fake) Del(r Route) error {
	if f.delGate != nil {
		f.delIn <- struct{}{}
		<-f.delGate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.have, key{r.Table, r.Addr})
	return nil
}

func (f *fake) List() (map[uint32][]netip.Addr, error) {
	f.mu.Lock()
	f.listCalls++
	hook := f.afterList
	if f.listErr != nil {
		f.mu.Unlock()
		return nil, f.listErr
	}
	out := map[uint32][]netip.Addr{}
	for k := range f.have {
		out[k.table] = append(out[k.table], k.addr)
	}
	f.mu.Unlock()
	if hook != nil {
		hook() // the snapshot is already taken: whatever it changes is newer than the dump
	}
	return out, nil
}

func (f *fake) has(a string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.have[key{100, netip.MustParseAddr(a)}]
	return ok
}

func (f *fake) flush() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.have = nil
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

type env struct {
	f   *fake
	m   *Manager
	r   *Rule
	now time.Time
	log *logBuf
}

func newEnv() *env {
	e := &env{f: &fake{}, now: time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC), log: &logBuf{}}
	e.m = New(e.f, slog.New(slog.NewTextHandler(e.log, &slog.HandlerOptions{Level: slog.LevelDebug})), func() time.Time { return e.now })
	e.r = e.m.NewRule("[::1]:53", netip.MustParsePrefix("2001:db8:a::/96"), Spec{Table: 100, Dev: "tun0"})
	return e
}

func ans(a string, ttl uint32) []Answer { return []Answer{{Addr: netip.MustParseAddr(a), TTL: ttl}} }

func (e *env) expires(t *testing.T) time.Time {
	t.Helper()
	_, routes, _ := e.m.Snapshot(10)
	if len(routes) != 1 {
		t.Fatalf("routes = %v, want 1", routes)
	}
	return routes[0].ExpiresAt
}

func TestTTLFloorAndCap(t *testing.T) {
	for _, tc := range []struct {
		ttl  uint32
		want time.Duration
	}{{1, 300 * time.Second}, {600, 600 * time.Second}, {10 * 86400, 86400 * time.Second}} {
		e := newEnv()
		e.r.Ensure("a.test.", ans("2001:db8:1::1", tc.ttl))
		if got := e.expires(t).Sub(e.now); got != tc.want {
			t.Errorf("ttl %d: lifetime %v, want %v", tc.ttl, got, tc.want)
		}
	}
}

func TestEnsureRefreshesButNeverShortens(t *testing.T) {
	e := newEnv()
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 3600))
	first := e.expires(t)
	e.now = e.now.Add(100 * time.Second)
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 1)) // floor 300 s from now: earlier than first
	if got := e.expires(t); !got.Equal(first) {
		t.Errorf("expiry %v, want unchanged %v", got, first)
	}
	e.now = e.now.Add(4000 * time.Second)
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 3600))
	if got := e.expires(t); got.Sub(e.now) != time.Hour {
		t.Errorf("expiry %v from now, want 1h", got.Sub(e.now))
	}
}

func TestSweepDeletesExpired(t *testing.T) {
	e := newEnv()
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 1))
	e.now = e.now.Add(299 * time.Second)
	e.m.Sweep()
	if !e.f.has("2001:db8:1::1") {
		t.Fatal("route removed before its expiry")
	}
	e.now = e.now.Add(2 * time.Second)
	e.m.Sweep()
	if e.f.has("2001:db8:1::1") {
		t.Error("expired route not removed")
	}
	if _, routes, _ := e.m.Snapshot(10); len(routes) != 0 {
		t.Errorf("routes after sweep: %v", routes)
	}
	if e.log.count("route expired") != 1 {
		t.Errorf("log lacks one `route expired`:\n%s", e.log.b.String())
	}
}

func TestReassertRestoresFlushedTable(t *testing.T) {
	e := newEnv()
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 600))
	e.f.flush()
	e.m.Reassert()
	if !e.f.has("2001:db8:1::1") {
		t.Fatal("route not restored")
	}
	if e.log.count("route restored") != 1 {
		t.Errorf("log lacks `route restored`:\n%s", e.log.b.String())
	}
	e.m.Reassert()
	if e.log.count("route restored") != 1 {
		t.Error("an intact route logged as restored")
	}
}

func TestReassertDumpFailureWarnsOnce(t *testing.T) {
	e := newEnv()
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 600))
	e.f.listErr = errors.New("denied")
	e.m.Reassert()
	e.m.Reassert()
	if n := e.log.count("route re-assert failed"); n != 1 {
		t.Errorf("%d failure warnings, want 1", n)
	}
	e.f.listErr = nil
	e.m.Reassert()
	if n := e.log.count("route re-assert recovered"); n != 1 {
		t.Errorf("%d recovery lines, want 1", n)
	}
}

func TestInstallFailureWarnsOncePerStreakAndRetries(t *testing.T) {
	e := newEnv()
	e.f.addErr = errors.New("no such device")
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 600))
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 600))
	e.m.Reassert()
	if n := e.log.count("route install failed"); n != 1 {
		t.Errorf("%d install warnings, want 1", n)
	}
	rules, _, _ := e.m.Snapshot(10)
	if rules[0].Errors < 2 {
		t.Errorf("errors = %d, want every failure counted", rules[0].Errors)
	}
	e.f.addErr = nil
	e.m.Reassert()
	if !e.f.has("2001:db8:1::1") {
		t.Error("route not installed once the device came back")
	}
}

func TestReevalDeletesRoutesWhoseNamesNoLongerMatch(t *testing.T) {
	e := newEnv()
	keep := map[string]bool{"keep.test.": true, "drop.test.": true}
	e.r.SetMatch(func(n string) bool { return keep[n] })
	e.r.Ensure("keep.test.", ans("2001:db8:1::1", 600))
	e.r.Ensure("drop.test.", ans("2001:db8:1::2", 600))
	e.r.Ensure("drop.test.", ans("2001:db8:1::1", 600)) // shared address: two names
	keep["drop.test."] = false
	e.m.Reeval()
	if !e.f.has("2001:db8:1::1") {
		t.Error("route still named by a matching name was removed")
	}
	if e.f.has("2001:db8:1::2") {
		t.Error("route of a name that no longer matches was kept")
	}
	keep["keep.test."] = false
	e.m.Reeval()
	if e.f.has("2001:db8:1::1") {
		t.Error("route kept after every name stopped matching")
	}
	if e.log.count("route removed") != 2 {
		t.Errorf("want two `route removed` lines:\n%s", e.log.b.String())
	}
}

// A route pruned by a list change logs the name it had, like an expiry does.
func TestReevalLogsTheNameOfThePrunedRoute(t *testing.T) {
	e := newEnv()
	keep := map[string]bool{"a.test.": true}
	e.r.SetMatch(func(n string) bool { return keep[n] })
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 600))
	keep["a.test."] = false
	e.m.Reeval()
	out := e.log.b.String()
	if e.log.count(`msg="route removed"`) != 1 || !strings.Contains(out, "name=a.test.") || strings.Contains(out, `name=""`) {
		t.Errorf("want one `route removed` line with name=a.test.:\n%s", out)
	}
}

func TestShutdownDeletesEveryRouteAndStopsInstalling(t *testing.T) {
	e := newEnv()
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 600))
	e.r.Ensure("a.test.", ans("2001:db8:1::2", 600))
	e.m.Shutdown()
	if len(e.f.have) != 0 {
		t.Errorf("%d routes left", len(e.f.have))
	}
	e.r.Ensure("a.test.", ans("2001:db8:1::3", 600))
	if len(e.f.have) != 0 {
		t.Error("route installed after shutdown")
	}
}

func TestCleanupDeletesStaleRoutes(t *testing.T) {
	e := newEnv()
	e.f.have = map[key]Route{{100, netip.MustParseAddr("2001:db8:9::9")}: {Addr: netip.MustParseAddr("2001:db8:9::9"), Table: 100}}
	e.m.Cleanup()
	if len(e.f.have) != 0 {
		t.Error("stale route survived the startup cleanup")
	}
}

func TestSnapshotCountsPerRuleAndTruncates(t *testing.T) {
	e := newEnv()
	for i := range 5 {
		e.r.Ensure("a.test.", ans(fmt.Sprintf("2001:db8:1::%d", i+1), 600))
	}
	rules, routes, trunc := e.m.Snapshot(3)
	if len(rules) != 1 || rules[0].Routes != 5 || rules[0].Errors != 0 {
		t.Errorf("rules = %+v", rules)
	}
	if len(routes) != 3 || !trunc {
		t.Errorf("routes = %d truncated = %v, want 3 and true", len(routes), trunc)
	}
}
