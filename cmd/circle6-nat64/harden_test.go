package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/venus-8/circle6/internal/nat64"
)

func TestMaxFlowsFlag(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want int
		ok   bool
	}{
		{nil, nat64.DefaultMaxFlows, true},
		{[]string{"--max-flows", "0"}, 0, true},
		{[]string{"--max-flows", "5"}, 5, true},
		{[]string{"--max-flows", "-1"}, 0, false},
		{[]string{"--max-flows", "many"}, 0, false},
		{[]string{"--max-flows", "99999999999"}, 0, false},
		{[]string{"--max-flows", ""}, 0, false},
	} {
		var errOut bytes.Buffer
		a, err := parseArgs(c.argv, &errOut)
		if (err == nil) != c.ok || (c.ok && a.maxFlows != c.want) {
			t.Errorf("%v: maxFlows=%d err=%v, want %d ok=%v", c.argv, a.maxFlows, err, c.want, c.ok)
		}
		if !c.ok && !strings.Contains(errOut.String(), "for flag -max-flows") {
			t.Errorf("%v: usage error does not name the flag: %q", c.argv, errOut.String())
		}
	}
}

func TestMaxFlowsReachesProxy(t *testing.T) {
	fakeSeams(t, "linux", nil)
	var got atomic.Int64
	got.Store(-1)
	newProxy = func(ep stack.LinkEndpoint, cfg nat64.Config) (*nat64.Proxy, error) {
		got.Store(int64(cfg.MaxFlows))
		return nat64.New(ep, cfg)
	}
	startAndStop(t, []string{"--prefix", "2001:db8:64::/96", "--max-flows", "7"})
	if got.Load() != 7 {
		t.Errorf("proxy MaxFlows = %d, want 7", got.Load())
	}
	fakeSeams(t, "linux", nil)
	got.Store(-1)
	newProxy = func(ep stack.LinkEndpoint, cfg nat64.Config) (*nat64.Proxy, error) {
		got.Store(int64(cfg.MaxFlows))
		return nat64.New(ep, cfg)
	}
	startAndStop(t, []string{"--prefix", "2001:db8:64::/96"})
	if got.Load() != nat64.DefaultMaxFlows {
		t.Errorf("default proxy MaxFlows = %d, want %d", got.Load(), nat64.DefaultMaxFlows)
	}
}

// A route delete that fails after nat64.New failed was discarded; it must be logged.
func TestRouteRemoveFailureLoggedWhenProxyFails(t *testing.T) {
	s := fakeSeams(t, "linux", nil)
	s.removeErr = errors.New("fake: ip route del: Operation not permitted")
	newProxy = func(stack.LinkEndpoint, nat64.Config) (*nat64.Proxy, error) {
		return nil, errors.New("fake: netstack")
	}
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"--prefix", "2001:db8:64::/96"}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "fake: netstack") {
		t.Errorf("code=%d err=%q", code, errOut.String())
	}
	if log := out.String(); !strings.Contains(log, `msg="route remove failed"`) || !strings.Contains(log, "Operation not permitted") {
		t.Errorf("failed route delete not logged:\n%s", log)
	}
}

// A failed route delete on signal shutdown leaves the prefix route installed: not exit 0.
func TestShutdownRouteDeleteFailureExitsNonZero(t *testing.T) {
	s := fakeSeams(t, "linux", nil)
	s.removeErr = errors.New("fake: ip route del: Operation not permitted")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := &syncBuf{}
	var errOut bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"--prefix", "2001:db8:64::/96"}, out, &errOut) }()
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
		if code != 1 || !strings.Contains(errOut.String(), "route remove") || !strings.Contains(errOut.String(), "Operation not permitted") {
			t.Errorf("code=%d err=%q, want 1 naming the route delete", code, errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no shutdown after cancel")
	}
	if !strings.Contains(out.String(), `msg="route remove failed"`) {
		t.Errorf("no route remove failed line:\n%s", out.String())
	}
}

// The first signal must restore the default signal behaviour at once (stop), not at exit: a second
// signal during a stuck shutdown then terminates the process.
func TestSignalContextStopsOnFirstSignal(t *testing.T) {
	var stopped atomic.Bool
	var firstSignal context.CancelFunc // stands for the first signal arriving
	notify := func(parent context.Context, _ ...os.Signal) (context.Context, context.CancelFunc) {
		var ctx context.Context
		ctx, firstSignal = context.WithCancel(parent)
		return ctx, func() { stopped.Store(true) }
	}
	_, stop := signalContext(context.Background(), notify, os.Interrupt)
	defer stop()
	time.Sleep(20 * time.Millisecond)
	if stopped.Load() {
		t.Fatal("stop ran before any signal")
	}
	firstSignal()
	deadline := time.Now().Add(2 * time.Second)
	for !stopped.Load() {
		if time.Now().After(deadline) {
			t.Fatal("stop not called after the context was canceled")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
