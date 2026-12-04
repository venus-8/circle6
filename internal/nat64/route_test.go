package nat64

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIPRouteCommands(t *testing.T) {
	mainTbl := ipRouteCommands(wkp, "tun9", 0)
	wantUp := [][]string{
		{"ip", "link", "set", "dev", "tun9", "up"},
		{"ip", "-6", "route", "add", "64:ff9b::/96", "dev", "tun9"},
	}
	wantDown := []string{"ip", "-6", "route", "del", "64:ff9b::/96", "dev", "tun9"}
	if !reflect.DeepEqual(mainTbl.up, wantUp) || !reflect.DeepEqual(mainTbl.down, wantDown) || mainTbl.reassert != nil {
		t.Errorf("main table: up %q down %q reassert %+v", mainTbl.up, mainTbl.down, mainTbl.reassert)
	}

	add := []string{"ip", "-6", "route", "add", "64:ff9b::/96", "dev", "tun9", "metric", "1", "table", "100"}
	tbl := ipRouteCommands(wkp, "tun9", 100)
	wantUp = [][]string{{"ip", "link", "set", "dev", "tun9", "up"}, add}
	wantDown = []string{"ip", "-6", "route", "del", "64:ff9b::/96", "dev", "tun9", "metric", "1", "table", "100"}
	wantRe := tableReassert{
		show:   []string{"ip", "-6", "route", "show", "table", "100", "exact", "64:ff9b::/96"},
		add:    add,
		dev:    "tun9",
		metric: "1",
	}
	if !reflect.DeepEqual(tbl.up, wantUp) || !reflect.DeepEqual(tbl.down, wantDown) {
		t.Errorf("table 100: up %q down %q", tbl.up, tbl.down)
	}
	if tbl.reassert == nil || !reflect.DeepEqual(*tbl.reassert, wantRe) {
		t.Errorf("table 100 reassert: %+v\nwant %+v", tbl.reassert, wantRe)
	}

	maxTbl := ipRouteCommands(wkp, "tun9", 4294967295)
	if got := maxTbl.down; got[len(got)-1] != "4294967295" {
		t.Errorf("max table down: %q", got)
	}
	if got := maxTbl.reassert.show; got[5] != "4294967295" {
		t.Errorf("max table show: %q", got)
	}
}

// Lines as ip -6 route show table 100 exact 64:ff9b::/96 prints them: ours, and the router's
// mirror of a main-table route on another dev.
const (
	oursLine     = "64:ff9b::/96 dev tun9 metric 1 pref medium\n"
	mirroredLine = "64:ff9b::/96 dev nat64 metric 1024 pref medium\n"
)

func TestTableRouteListed(t *testing.T) {
	r := ipRouteCommands(wkp, "tun9", 100).reassert
	for _, c := range []struct {
		name string
		out  string
		want bool
	}{
		{"ours", oursLine, true},
		{"ours after the mirrored route", mirroredLine + oursLine, true},
		{"ours without newline", strings.TrimSuffix(oursLine, "\n"), true},
		{"empty", "", false},
		{"mirrored route only", mirroredLine, false},
		{"our dev, other metric", "64:ff9b::/96 dev tun9 metric 1024 pref medium\n", false},
		{"other dev, our metric", "64:ff9b::/96 dev nat64 metric 1 pref medium\n", false},
		{"dev name extends ours", "64:ff9b::/96 dev tun90 metric 1 pref medium\n", false},
		{"metric extends ours", "64:ff9b::/96 dev tun9 metric 10 pref medium\n", false},
		{"pairs on different lines", "64:ff9b::/96 dev tun9 metric 1024\n64:ff9b::/96 dev nat64 metric 1\n", false},
	} {
		if got := r.listed(c.out); got != c.want {
			t.Errorf("%s: listed %v, want %v", c.name, got, c.want)
		}
	}
}

var (
	errExists = errors.New("ip -6 route add 64:ff9b::/96 dev tun9 metric 1 table 100: exit status 2: RTNETLINK answers: File exists")
	errDown   = errors.New("ip -6 route add 64:ff9b::/96 dev tun9 metric 1 table 100: exit status 2: RTNETLINK answers: Network is down")
	errShow   = errors.New("ip -6 route show table 100 exact 64:ff9b::/96: exit status 1: Cannot send dump request")
)

type showResult struct {
	out string
	err error
}

var (
	present = showResult{out: mirroredLine + oursLine}
	absent  = showResult{out: mirroredLine}
	showErr = showResult{err: errShow}
)

// fakeRunner records every command line. The first route add is the start-up one and returns
// startErr; each re-assert show returns the next of shows and each re-assert add the next of
// adds, the last repeating (none: empty output, nil).
type fakeRunner struct {
	mu       sync.Mutex
	calls    []string
	startErr error
	shows    []showResult
	adds     []error
	nShow    int
	nAdd     int
}

func (f *fakeRunner) run(name string, args ...string) (string, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, line)
	switch {
	case strings.HasPrefix(line, "ip -6 route show "):
		f.nShow++
		if len(f.shows) == 0 {
			return "", nil
		}
		r := f.shows[min(f.nShow-1, len(f.shows)-1)]
		return r.out, r.err
	case strings.HasPrefix(line, "ip -6 route add "):
		f.nAdd++
		if f.nAdd == 1 {
			return "", f.startErr
		}
		if len(f.adds) == 0 {
			return "", nil
		}
		return "", f.adds[min(f.nAdd-2, len(f.adds)-1)]
	}
	return "", nil
}

func (f *fakeRunner) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// counts is the number of re-assert shows and adds so far.
func (f *fakeRunner) counts() (shows, adds int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nShow, max(f.nAdd-1, 0)
}

func (f *fakeRunner) shown() int {
	n, _ := f.counts()
	return n
}

const tick = 2 * time.Millisecond

// fakeOps is routeOps with the linux commands, f and a short interval.
func fakeOps(f *fakeRunner) routeOps {
	return routeOps{
		commands: func(p netip.Prefix, ifname string, table uint32) (routeCmds, error) {
			return ipRouteCommands(p, ifname, table), nil
		},
		run:   f.run,
		every: tick,
	}
}

// startRoute runs routeOps.add on fakeOps(f).
func startRoute(t *testing.T, ctx context.Context, f *fakeRunner, table uint32) (remove func() error, logs *syncBuf, st *RouteState) {
	t.Helper()
	logs = &syncBuf{}
	var err error
	remove, st, err = fakeOps(f).add(ctx, wkp, "tun9", table, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return remove, logs, st
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRouteReassertPresentIsSilent(t *testing.T) {
	f := &fakeRunner{shows: []showResult{present}}
	remove, logs, st := startRoute(t, context.Background(), f, 100)
	defer func() { _ = remove() }()
	waitFor(t, "5 shows", func() bool { return f.shown() >= 5 })
	if got := logs.String(); got != "" {
		t.Errorf("present route logged:\n%s", got)
	}
	if _, adds := f.counts(); adds != 0 {
		t.Errorf("present route re-added %d times", adds)
	}
	v := st.View()
	if !v.Reassert || !v.Present || v.Failing || v.Restored != 0 || v.CheckedAt == nil || v.LastError != nil || v.LastRestoredAt != nil {
		t.Errorf("present route state: %+v", v)
	}
}

func TestRouteReassertRestored(t *testing.T) {
	for _, c := range []struct {
		name  string
		first showResult
	}{
		{"empty table", showResult{}},
		{"mirrored route only", absent},
		{"our dev, other metric", showResult{out: mirroredLine + "64:ff9b::/96 dev tun9 metric 1024 pref medium\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRunner{shows: []showResult{c.first, present}}
			remove, logs, st := startRoute(t, context.Background(), f, 100)
			defer func() { _ = remove() }()
			waitFor(t, "5 shows", func() bool { return f.shown() >= 5 })
			got := logs.String()
			if n := strings.Count(got, `msg="route restored"`); n != 1 {
				t.Errorf("route restored logged %d times, want 1:\n%s", n, got)
			}
			for _, want := range []string{"level=WARN", "prefix=64:ff9b::/96", "tun=tun9", "table=100", "metric=1"} {
				if !strings.Contains(got, want) {
					t.Errorf("log lacks %q:\n%s", want, got)
				}
			}
			if _, adds := f.counts(); adds != 1 {
				t.Errorf("re-assert adds %d, want 1", adds)
			}
			v := st.View()
			if !v.Present || v.Failing || v.Restored != 1 || v.CheckedAt == nil || v.LastRestoredAt == nil {
				t.Errorf("restored route state: %+v", v)
			}
			add := "ip -6 route add 64:ff9b::/96 dev tun9 metric 1 table 100"
			if n := strings.Count(strings.Join(f.Calls(), "\n")+"\n", add+"\n"); n != 2 {
				t.Errorf("%q run %d times, want 2 (start, restore):\n%s", add, n, strings.Join(f.Calls(), "\n"))
			}
		})
	}
}

func TestRouteReassertFailingThenRecovering(t *testing.T) {
	for _, c := range []struct {
		name     string
		shows    []showResult
		adds     []error
		wantAdds int
		want     map[string]int
	}{
		{"add File exists, then ours listed", []showResult{absent, absent, absent, present}, []error{errExists}, 3,
			map[string]int{`msg="route re-assert failed"`: 1, "File exists": 1, `msg="route re-assert recovered"`: 1, `msg="route restored"`: 0}},
		{"show fails, then ours listed", []showResult{showErr, showErr, showErr, present}, nil, 0,
			map[string]int{`msg="route re-assert failed"`: 1, "Cannot send dump request": 1, `msg="route re-assert recovered"`: 1, `msg="route restored"`: 0}},
		{"show fails while add fails", []showResult{absent, showErr, absent, present}, []error{errExists}, 2,
			map[string]int{`msg="route re-assert failed"`: 1, `msg="route re-assert recovered"`: 1}},
		{"recovers by restoring", []showResult{absent, absent, absent, present}, []error{errDown, errDown, nil}, 3,
			map[string]int{`msg="route re-assert failed"`: 1, "Network is down": 1, `msg="route re-assert recovered"`: 0, `msg="route restored"`: 1}},
		{"fails again after recovery", []showResult{absent, present, absent, absent, present}, []error{errDown}, 3,
			map[string]int{`msg="route re-assert failed"`: 2, `msg="route re-assert recovered"`: 2, `msg="route restored"`: 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRunner{shows: c.shows, adds: c.adds}
			remove, logs, st := startRoute(t, context.Background(), f, 100)
			defer func() { _ = remove() }()
			waitFor(t, "all shows and 3 more", func() bool { return f.shown() >= len(c.shows)+3 })
			got := logs.String()
			for s, n := range c.want {
				if k := strings.Count(got, s); k != n {
					t.Errorf("%s: %d, want %d:\n%s", s, k, n, got)
				}
			}
			if _, adds := f.counts(); adds != c.wantAdds {
				t.Errorf("re-assert adds %d, want %d", adds, c.wantAdds)
			}
			if v := st.View(); v.Failing || !v.Present || v.CheckedAt == nil {
				t.Errorf("state after recovery: %+v", v)
			}
		})
	}
}

// TestRouteStartupAddFails: a foreign route with our prefix and metric in the table makes the
// start-up add fail; nothing is taken over, no loop starts.
func TestRouteStartupAddFails(t *testing.T) {
	f := &fakeRunner{startErr: errExists, shows: []showResult{present}}
	remove, st, err := fakeOps(f).add(context.Background(), wkp, "tun9", 100, slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
	if err == nil || !strings.Contains(err.Error(), "File exists") || remove != nil || st != nil {
		t.Fatalf("add: remove %v, state %v, err %v", remove != nil, st != nil, err)
	}
	time.Sleep(20 * tick)
	want := []string{
		"ip link set dev tun9 up",
		"ip -6 route add 64:ff9b::/96 dev tun9 metric 1 table 100",
	}
	if got := f.Calls(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls:\n%s", strings.Join(got, "\n"))
	}
}

func TestRouteReassertStopsBeforeDelete(t *testing.T) {
	for _, viaCancel := range []bool{false, true} {
		f := &fakeRunner{shows: []showResult{absent}, adds: []error{errExists}}
		ctx, cancel := context.WithCancel(context.Background())
		remove, _, _ := startRoute(t, ctx, f, 100)
		waitFor(t, "3 shows", func() bool { return f.shown() >= 3 })
		if viaCancel {
			cancel()
		}
		if err := remove(); err != nil {
			t.Fatal(err)
		}
		before := f.Calls()
		time.Sleep(20 * tick)
		after := f.Calls()
		del := "ip -6 route del 64:ff9b::/96 dev tun9 metric 1 table 100"
		if len(after) != len(before) || after[len(after)-1] != del {
			t.Errorf("cancel=%v: calls after remove:\n%s", viaCancel, strings.Join(after, "\n"))
		}
		cancel()
	}
}

func TestMainTableRouteIsNotReasserted(t *testing.T) {
	f := &fakeRunner{shows: []showResult{absent}}
	remove, logs, st := startRoute(t, context.Background(), f, 0)
	time.Sleep(20 * tick)
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip link set dev tun9 up",
		"ip -6 route add 64:ff9b::/96 dev tun9",
		"ip -6 route del 64:ff9b::/96 dev tun9",
	}
	if got := f.Calls(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls:\n%s", strings.Join(got, "\n"))
	}
	if logs.String() != "" {
		t.Errorf("main-table route logged:\n%s", logs.String())
	}
	v := st.View()
	if v.Reassert || !v.Present || v.Failing || v.Restored != 0 || v.CheckedAt != nil || v.LastError != nil || v.LastRestoredAt != nil || v.LastErrorAt != nil {
		t.Errorf("main-table state: %+v", v)
	}
}

// TestRouteStateTransitions walks failing → recovered and failing → restored on reassertOnce,
// the check keepRoute runs. A failed show leaves present as it was; last_error is kept after
// recovery and after a restore.
func TestRouteStateTransitions(t *testing.T) {
	r := ipRouteCommands(wkp, "tun9", 100).reassert
	t0 := time.Date(2026, 11, 17, 9, 58, 0, 0, time.UTC)
	t1 := time.Date(2026, 11, 17, 9, 59, 0, 0, time.UTC)
	t2 := time.Date(2026, 11, 17, 10, 0, 5, 0, time.UTC)

	run := func(shows []showResult, adds []error) cmdRunner {
		var nShow, nAdd int
		return func(name string, args ...string) (string, error) {
			line := name + " " + strings.Join(args, " ")
			switch {
			case strings.Contains(line, " route show "):
				nShow++
				s := shows[min(nShow-1, len(shows)-1)]
				return s.out, s.err
			case strings.Contains(line, " route add "):
				nAdd++
				if len(adds) == 0 {
					return "", nil
				}
				return "", adds[min(nAdd-1, len(adds)-1)]
			}
			return "", nil
		}
	}
	log := slog.New(slog.NewTextHandler(&syncBuf{}, nil))

	recovered := NewRouteState(true)
	failing := reassertOnce(r, run([]showResult{showErr}, nil), log, recovered, false, t0)
	if !failing {
		t.Fatal("show error did not enter failing")
	}
	if v := recovered.View(); !v.Failing || !v.Present || v.LastError == nil || *v.LastError == "" || v.CheckedAt == nil {
		t.Fatalf("after show error: %+v", v)
	}
	failing = reassertOnce(r, run([]showResult{present}, nil), log, recovered, failing, t2)
	if failing {
		t.Fatal("listed route stayed failing")
	}
	v := recovered.View()
	if v.Failing || !v.Present || v.Restored != 0 || v.LastError == nil || v.LastErrorAt == nil || v.CheckedAt == nil || *v.CheckedAt != t2.Format(time.RFC3339) {
		t.Fatalf("after recovered: %+v", v)
	}

	restored := NewRouteState(true)
	failing = reassertOnce(r, run([]showResult{absent}, []error{errDown}), log, restored, false, t1)
	if !failing {
		t.Fatal("failed add did not enter failing")
	}
	if v := restored.View(); v.Present || !v.Failing || v.LastError == nil {
		t.Fatalf("after failed add: %+v", v)
	}
	failing = reassertOnce(r, run([]showResult{absent}, nil), log, restored, failing, t2)
	if failing {
		t.Fatal("restore stayed failing")
	}
	v = restored.View()
	if v.Failing || !v.Present || v.Restored != 1 || v.LastRestoredAt == nil || *v.LastRestoredAt != t2.Format(time.RFC3339) || v.LastError == nil {
		t.Fatalf("after restored: %+v", v)
	}
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("route-json %s", body)
}

// TestRunCmd: stdout is returned; a failure's error names the command line and carries stdout
// and stderr.
func TestRunCmd(t *testing.T) {
	out, err := runCmd("sh", "-c", "echo "+strings.TrimSpace(oursLine))
	if err != nil || out != oursLine {
		t.Errorf("ok: out %q, err %v", out, err)
	}
	out, err = runCmd("sh", "-c", "echo partial; echo 'RTNETLINK answers: File exists' >&2; exit 2")
	if out != "partial\n" {
		t.Errorf("failed: out %q", out)
	}
	if err == nil {
		t.Fatal("failed: nil error")
	}
	for _, want := range []string{"sh -c echo partial;", "exit status 2", "partial", "RTNETLINK answers: File exists"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

// TestMarkFailsClosedOffLinux: off linux a mark must fail every egress socket, never open it
// unmarked. On linux SO_MARK needs CAP_NET_ADMIN and is not exercised.
func TestMarkFailsClosedOffLinux(t *testing.T) {
	if NewDialer(0).Control != nil {
		t.Error("NewDialer(0) sets a Control")
	}
	if runtime.GOOS == "linux" {
		t.Skip("SO_MARK needs CAP_NET_ADMIN; not exercised")
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	c, err := NewDialer(0x1).DialContext(context.Background(), "tcp6", ln.Addr().String())
	if err == nil {
		_ = c.Close()
		t.Error("marked dial connected off linux")
	} else if !strings.Contains(err.Error(), "SO_MARK is linux only") {
		t.Errorf("marked dial error: %v", err)
	}
	if _, err := NewSystemPinger(0x1); err == nil || !strings.Contains(err.Error(), "SO_MARK is linux only") {
		t.Errorf("marked pinger: %v", err)
	}
}
