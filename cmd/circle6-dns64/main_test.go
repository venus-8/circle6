package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

func TestVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), "circle6-dns64 dev build=dev commit=") {
		t.Errorf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestNoUpstreamIsStartupError(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--listen", "[::1]:0"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "upstreams") {
		t.Errorf("code=%d err=%q", code, errOut.String())
	}
}

func TestIPv4ListenIsStartupError(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"--listen", "127.0.0.1:5353", "--upstream", "udp://[::1]:9"}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "listen[0]") {
		t.Errorf("code=%d err=%q", code, errOut.String())
	}
}

func TestParseArgs(t *testing.T) {
	a, err := parseArgs([]string{
		"--config", "x.cue", "--listen", "[::1]:1", "--listen", "[::1]:2",
		"--upstream", "udp://[2001:db8::53]", "--upstream", "tls://[2001:db8::54]#n", "--upstream", "tcp://[2001:db8::55]",
		"--dns64-prefix", "64:ff9b::/96", "--timeout", "1s", "--log-queries", "--log-level", "debug",
	}, &bytes.Buffer{})
	if err != nil || a.showVersion {
		t.Fatal(err, a.showVersion)
	}
	if o := a.o; a.configPath != "x.cue" || len(o.Listen) != 2 || len(o.Upstream) != 3 || o.DNS64Prefix != "64:ff9b::/96" ||
		o.Timeout != "1s" || o.LogQueries == nil || !*o.LogQueries || o.LogLevel != "debug" {
		t.Errorf("path=%q overrides=%+v", a.configPath, o)
	}
	a, err = parseArgs(nil, &bytes.Buffer{})
	if o := a.o; err != nil || o.LogQueries != nil || o.Listen != nil {
		t.Errorf("unset flags must stay unset: %+v %v", o, err)
	}
	if o := a.o; o.CacheMB != nil || o.HealthInterval != "" {
		t.Errorf("unset cache/health flags must stay unset: %+v", o)
	}
	if a.apiListen != "" || a.issueToken || a.tokenTTL != 8760*time.Hour {
		t.Errorf("api flag defaults: %+v", a)
	}
	a, err = parseArgs([]string{"--api-listen", "[::1]:8443", "--issue-token", "--token-ttl", "90m"}, &bytes.Buffer{})
	if err != nil || a.apiListen != "[::1]:8443" || !a.issueToken || a.tokenTTL != 90*time.Minute {
		t.Errorf("api flags: %+v %v", a, err)
	}
	a, err = parseArgs([]string{"--cache-mb", "4", "--health-interval", "30s"}, &bytes.Buffer{})
	if o := a.o; err != nil || o.CacheMB == nil || *o.CacheMB != 4 || o.HealthInterval != "30s" {
		t.Errorf("--cache-mb/--health-interval: %+v %v", o, err)
	}
	a, err = parseArgs([]string{"--cache-mb=0"}, &bytes.Buffer{})
	if o := a.o; err != nil || o.CacheMB == nil || *o.CacheMB != 0 {
		t.Errorf("--cache-mb=0 must be a set override: %+v %v", o, err)
	}
	if a.o.DNS64 != nil {
		t.Errorf("--dns64 must stay unset: %+v", a.o)
	}
	a, err = parseArgs([]string{"--dns64=false", "--dns64-prefix", "64:ff9b::/96"}, &bytes.Buffer{})
	if o := a.o; err != nil || o.DNS64 == nil || *o.DNS64 || o.DNS64Prefix != "64:ff9b::/96" {
		t.Errorf("--dns64=false: %+v %v", o, err)
	}
	a, err = parseArgs([]string{"--dns64"}, &bytes.Buffer{})
	if o := a.o; err != nil || o.DNS64 == nil || !*o.DNS64 {
		t.Errorf("--dns64: %+v %v", o, err)
	}
	a, err = parseArgs([]string{"--log-queries=false"}, &bytes.Buffer{})
	if o := a.o; err != nil || o.LogQueries == nil || *o.LogQueries {
		t.Errorf("--log-queries=false: %+v %v", o, err)
	}
	if _, err = parseArgs([]string{"stray"}, &bytes.Buffer{}); err == nil {
		t.Error("stray argument accepted")
	}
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

func TestStartsAndShutsDownOnSignal(t *testing.T) {
	out := runUntilStarted(t, "--dns64-prefix", "64:ff9b::/96")
	for _, want := range []string{"version=dev", "dns64=64:ff9b::/96", "udp://[::1]:9", "tcp://[::1]:9", "listen=", "cache_mb=8", "health_interval=5m0s"} {
		if !strings.Contains(out, want) {
			t.Errorf("startup line lacks %q: %s", want, out)
		}
	}
}

func TestStartupDNS64Field(t *testing.T) {
	if out := runUntilStarted(t); !strings.Contains(out, "dns64=64:ff9b::/96") {
		t.Errorf("default run: %s", out)
	}
	if out := runUntilStarted(t, "--dns64=false"); !strings.Contains(out, "dns64=off") {
		t.Errorf("--dns64=false: %s", out)
	}
	if out := runUntilStarted(t, "--dns64=false", "--dns64-prefix", "2001:db8:64::/96"); !strings.Contains(out, "dns64=off") {
		t.Errorf("both flags: %s", out)
	}
	if out := runUntilStarted(t, "--dns64-prefix", "2001:db8:64::/96"); !strings.Contains(out, "dns64=2001:db8:64::/96") {
		t.Errorf("prefix only: %s", out)
	}
}

// TestDebugRunShutsDownWithStatsLoop covers the stats goroutine's start and stop; the line itself is
// tested in internal/stats (the interval is a constant).
func TestDebugRunShutsDownWithStatsLoop(t *testing.T) {
	for _, level := range []string{"debug", "info"} {
		if out := runUntilStarted(t, "--log-level", level); !strings.Contains(out, "msg=started") {
			t.Errorf("%s: %s", level, out)
		}
	}
}

// runUntilStarted runs the server on loopback with extra args, stops it after the startup line and returns stdout.
func runUntilStarted(t *testing.T, extra ...string) string {
	t.Helper()
	return runArgsUntilStarted(t, append([]string{"--listen", "[::1]:0", "--upstream", "udp://[::1]:9", "--upstream", "tcp://[::1]:9"}, extra...)...)
}

// runArgsUntilStarted is runUntilStarted with the full command line.
func runArgsUntilStarted(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errOut syncBuf
	done := make(chan int, 1)
	go func() { done <- run(ctx, args, &out, &errOut) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "msg=started") {
		if time.Now().After(deadline) {
			t.Fatalf("no startup line: %q %q", out.String(), errOut.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d, err=%q", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not shut down")
	}
	return out.String()
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestStartedLineShowsModePerListener(t *testing.T) {
	p1, p2 := freeUDPPort(t), freeUDPPort(t)
	cfg := filepath.Join(t.TempDir(), "modes.cue")
	src := fmt.Sprintf("listen: [\n{address: \"::1\", port: %d},\n{address: \"::1\", port: %d, dns64: {enabled: false}},\n]\nupstreams: [{address: \"::1\", port: 9}]\n", p1, p2)
	if err := os.WriteFile(cfg, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runArgsUntilStarted(t, "--config", cfg)
	for _, want := range []string{
		fmt.Sprintf("[::1]:%d dns64=64:ff9b::/96", p1),
		fmt.Sprintf("[::1]:%d dns64=off", p2),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("startup line lacks %q: %s", want, out)
		}
	}
	// --dns64=false changes the global mode only: the listener without its own field follows it.
	out = runArgsUntilStarted(t, "--config", cfg, "--dns64=false")
	if strings.Contains(out, "dns64=64:ff9b") {
		t.Errorf("--dns64=false left a listener on: %s", out)
	}
}

func TestStartedIgnoreNative(t *testing.T) {
	p := freeUDPPort(t)
	cfg := filepath.Join(t.TempDir(), "in.cue")
	src := fmt.Sprintf("listen: [{address: \"::1\", port: %d, dns64: {ignore_native: true}}]\nupstreams: [{address: \"::1\", port: 9}]\n", p)
	if err := os.WriteFile(cfg, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runArgsUntilStarted(t, "--config", cfg)
	want := fmt.Sprintf("[::1]:%d dns64=64:ff9b::/96 ignore_native", p)
	if !strings.Contains(out, want) {
		t.Errorf("started line lacks %q: %s", want, out)
	}

	p = freeUDPPort(t)
	src = fmt.Sprintf("listen: [{address: \"::1\", port: %d}]\nupstreams: [{address: \"::1\", port: 9}]\n", p)
	if err := os.WriteFile(cfg, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	out = runArgsUntilStarted(t, "--config", cfg)
	if strings.Contains(out, "ignore_native") {
		t.Errorf("omitted ignore_native appeared: %s", out)
	}
	if !strings.Contains(out, fmt.Sprintf("[::1]:%d dns64=64:ff9b::/96", p)) {
		t.Errorf("omitted field lost the prefix token: %s", out)
	}
}
