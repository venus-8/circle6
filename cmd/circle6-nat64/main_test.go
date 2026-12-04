package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/venus-8/circle6/internal/nat64"
	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

// idleTUN is a tun.Device that carries no packets; Read blocks until Close.
type idleTUN struct {
	closed chan struct{}
	once   sync.Once
}

func newIdleTUN() *idleTUN { return &idleTUN{closed: make(chan struct{})} }

func (d *idleTUN) File() *os.File { return nil }
func (d *idleTUN) Read([][]byte, []int, int) (int, error) {
	<-d.closed
	return 0, os.ErrClosed
}
func (d *idleTUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (d *idleTUN) MTU() (int, error)                       { return nat64.MTU, nil }
func (d *idleTUN) Name() (string, error)                   { return "faketun7", nil }
func (d *idleTUN) Events() <-chan tun.Event                { return nil }
func (d *idleTUN) BatchSize() int                          { return 1 }
func (d *idleTUN) Close() error                            { d.once.Do(func() { close(d.closed) }); return nil }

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

type routeCall struct {
	prefix  netip.Prefix
	ifname  string
	table   uint32
	removed bool
}

// seamCalls records what serve passed to the fake seams.
type seamCalls struct {
	mu          sync.Mutex
	tunOpens    int
	routes      []routeCall
	pingerMarks []uint32
	dialerMarks []uint32
	removeErr   error // returned by every route removal; set before run
}

func (s *seamCalls) snapshot() (tunOpens int, routes []routeCall, pingerMarks, dialerMarks []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunOpens, append([]routeCall(nil), s.routes...), append([]uint32(nil), s.pingerMarks...), append([]uint32(nil), s.dialerMarks...)
}

// fakeSeams replaces the root-only seams (and goos) for one test and returns the recorded calls.
func fakeSeams(t *testing.T, hostOS string, tunErr error) *seamCalls {
	t.Helper()
	oldGOOS, oldTUN, oldRoute, oldDialer, oldPinger, oldProxy := goos, openTUN, addRoute, newDialer, newPinger, newProxy
	t.Cleanup(func() {
		goos, openTUN, addRoute, newDialer, newPinger, newProxy = oldGOOS, oldTUN, oldRoute, oldDialer, oldPinger, oldProxy
	})
	s := &seamCalls{}
	goos = hostOS
	openTUN = func(string) (tun.Device, error) {
		s.mu.Lock()
		s.tunOpens++
		s.mu.Unlock()
		if tunErr != nil {
			return nil, tunErr
		}
		return newIdleTUN(), nil
	}
	addRoute = func(_ context.Context, p netip.Prefix, ifname string, table uint32, _ *slog.Logger) (func() error, *nat64.RouteState, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.routes = append(s.routes, routeCall{prefix: p, ifname: ifname, table: table})
		i := len(s.routes) - 1
		return func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.routes[i].removed = true
			return s.removeErr
		}, nat64.NewRouteState(table != 0), nil
	}
	newDialer = func(mark uint32) *net.Dialer {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.dialerMarks = append(s.dialerMarks, mark)
		return &net.Dialer{}
	}
	newPinger = func(mark uint32) (nat64.Pinger, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pingerMarks = append(s.pingerMarks, mark)
		return nil, errors.New("fake: no icmp socket")
	}
	return s
}

// startAndStop runs argv until the started line, cancels, and returns the log and exit code.
func startAndStop(t *testing.T, argv []string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &syncBuf{}
	var errOut bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, argv, out, &errOut) }()

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "msg=started") {
		if time.Now().After(deadline) {
			t.Fatalf("no started line: %q", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d, stderr %q", code, errOut.String())
		}
		return out.String(), code
	case <-time.After(5 * time.Second):
		t.Fatal("no shutdown after cancel")
	}
	return "", -1
}

func TestVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), "circle6-nat64 dev build=dev commit=") {
		t.Errorf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestParseArgs(t *testing.T) {
	a, err := parseArgs([]string{"--config", "x.cue", "--prefix", "2001:db8:64::/96", "--tun", "utun9", "--log-level", "debug"}, &bytes.Buffer{})
	if err != nil || a.configPath != "x.cue" || a.o.Prefix != "2001:db8:64::/96" || a.tunName != "utun9" || a.o.LogLevel != "debug" || a.showVersion {
		t.Errorf("args=%+v err=%v", a, err)
	}
	if _, err := parseArgs([]string{"extra"}, &bytes.Buffer{}); err == nil {
		t.Error("stray argument accepted")
	}
	var errOut bytes.Buffer
	if code := run(context.Background(), []string{"--listen", "[::1]:53"}, &bytes.Buffer{}, &errOut); code != 2 {
		t.Errorf("dns64-only flag: code=%d err=%q", code, errOut.String())
	}
}

func TestParseMarkAndTable(t *testing.T) {
	for _, c := range []struct {
		flag, val string
		want      uint32
		ok        bool
	}{
		{"--mark", "0x1", 0x1, true},
		{"--mark", "0X1f", 0x1f, true},
		{"--mark", "0xffffffff", 0xffffffff, true},
		{"--mark", "16", 16, true},
		{"--mark", "4294967295", 0xffffffff, true},
		{"--mark", "0", 0, true},
		{"--mark", "", 0, true},
		{"--mark", "0x100000000", 0, false},
		{"--mark", "4294967296", 0, false},
		{"--mark", "-1", 0, false},
		{"--mark", "x1", 0, false},
		{"--route-table", "100", 100, true},
		{"--route-table", "4294967295", 4294967295, true},
		{"--route-table", "", 0, true},
		{"--route-table", "0", 0, false},
		{"--route-table", "4294967296", 0, false},
		{"--route-table", "0x64", 0, false},
		{"--route-table", "main", 0, false},
	} {
		var errOut bytes.Buffer
		a, err := parseArgs([]string{c.flag, c.val}, &errOut)
		got := a.mark
		if c.flag == "--route-table" {
			got = a.table
		}
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s %q: got %d err=%v, want %d ok=%v", c.flag, c.val, got, err, c.want, c.ok)
		}
		if !c.ok && !strings.Contains(errOut.String(), "for flag -"+strings.TrimPrefix(c.flag, "--")) {
			t.Errorf("%s %q: usage error does not name the flag: %q", c.flag, c.val, errOut.String())
		}
	}
	var errOut bytes.Buffer
	if code := run(context.Background(), []string{"--mark", "0xzz"}, &bytes.Buffer{}, &errOut); code != 2 {
		t.Errorf("bad --mark: code=%d err=%q", code, errOut.String())
	}
}

func TestMarkAndTableLinuxOnly(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want string
	}{
		{[]string{"--mark", "0x1"}, "--mark: linux only, this is darwin"},
		{[]string{"--route-table", "100"}, "--route-table: linux only, this is darwin"},
		{[]string{"--mark", "1", "--route-table", "100"}, "--mark, --route-table: linux only, this is darwin"},
	} {
		s := fakeSeams(t, "darwin", nil)
		var out, errOut bytes.Buffer
		code := run(context.Background(), c.argv, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%v: code=%d err=%q, want %q", c.argv, code, errOut.String(), c.want)
		}
		if tunOpens, routes, _, _ := s.snapshot(); tunOpens != 0 || len(routes) != 0 {
			t.Errorf("%v: tun opened %d times, routes %+v", c.argv, tunOpens, routes)
		}
	}
	// --mark 0 is no mark, so it passes off linux.
	fakeSeams(t, "darwin", nil)
	if log, code := startAndStop(t, []string{"--mark", "0"}); code != 0 || strings.Contains(log, "mark=") {
		t.Errorf("--mark 0 on darwin: code=%d log:\n%s", code, log)
	}
}

func TestBadPrefixIsStartupError(t *testing.T) {
	fakeSeams(t, "linux", nil)
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"--prefix", "64:ff9b::/64"}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "--prefix") || !strings.Contains(errOut.String(), "only /96 supported") {
		t.Errorf("code=%d err=%q", code, errOut.String())
	}
}

func TestTUNOpenErrorIsFatal(t *testing.T) {
	s := fakeSeams(t, "linux", errors.New("open tun \"utun\": operation not permitted (needs root: sudo on macOS, CAP_NET_ADMIN on linux)"))
	var out, errOut bytes.Buffer
	code := run(context.Background(), nil, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "circle6-nat64: open tun") || !strings.Contains(errOut.String(), "needs root") {
		t.Errorf("code=%d err=%q", code, errOut.String())
	}
	if _, routes, _, _ := s.snapshot(); len(routes) != 0 {
		t.Errorf("route added without a tun: %+v", routes)
	}
}

func TestStartAndShutdown(t *testing.T) {
	s := fakeSeams(t, "linux", nil)
	log, _ := startAndStop(t, []string{"--prefix", "2001:db8:64::/96"})
	for _, want := range []string{"prefix=2001:db8:64::/96", "tun=faketun7", "mtu=1500", "version=dev", `msg="icmp echo disabled"`, "fake: no icmp socket", `msg="shutting down"`} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
	for _, unwanted := range []string{"mark=", "table="} {
		if strings.Contains(log, unwanted) {
			t.Errorf("log has %q without the flag:\n%s", unwanted, log)
		}
	}
	_, routes, pingerMarks, dialerMarks := s.snapshot()
	want := routeCall{prefix: netip.MustParsePrefix("2001:db8:64::/96"), ifname: "faketun7", removed: true}
	if len(routes) != 1 || routes[0] != want {
		t.Errorf("route calls = %+v, want [%+v]", routes, want)
	}
	if len(pingerMarks) != 1 || pingerMarks[0] != 0 || len(dialerMarks) != 1 || dialerMarks[0] != 0 {
		t.Errorf("marks: pinger %v, dialer %v, want [0] each", pingerMarks, dialerMarks)
	}
}

func TestMarkAndTablePassThrough(t *testing.T) {
	s := fakeSeams(t, "linux", nil)
	log, _ := startAndStop(t, []string{"--prefix", "2001:db8:64::/96", "--mark", "0x1", "--route-table", "100"})
	for _, want := range []string{"msg=started", "mark=0x1", "table=100"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
	_, routes, pingerMarks, dialerMarks := s.snapshot()
	want := routeCall{prefix: netip.MustParsePrefix("2001:db8:64::/96"), ifname: "faketun7", table: 100, removed: true}
	if len(routes) != 1 || routes[0] != want {
		t.Errorf("route calls = %+v, want [%+v]", routes, want)
	}
	if len(pingerMarks) != 1 || pingerMarks[0] != 1 || len(dialerMarks) != 1 || dialerMarks[0] != 1 {
		t.Errorf("marks: pinger %v, dialer %v, want [1] each", pingerMarks, dialerMarks)
	}
}
