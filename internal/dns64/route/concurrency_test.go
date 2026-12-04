package route

import (
	"net/netip"
	"testing"
	"time"
)

const a1 = "2001:db8:1::1"

// Shutdown while an Add is still in the kernel call must leave no route behind.
func TestShutdownMidInstallLeavesNoRoute(t *testing.T) {
	old := shutdownWait
	shutdownWait = 20 * time.Millisecond // Shutdown gives up waiting while the Add is still blocked
	t.Cleanup(func() { shutdownWait = old })
	e := newEnv()
	e.f.addGate, e.f.addIn = make(chan struct{}), make(chan struct{}, 1)
	ensured := make(chan struct{})
	go func() {
		e.r.Ensure("a.test.", ans(a1, 600))
		close(ensured)
	}()
	<-e.f.addIn // the Add is in flight
	e.m.Shutdown()
	close(e.f.addGate) // the Add lands after Shutdown returned: it must undo itself
	<-ensured
	for range 200 { // the install goroutine deletes the route right after Ensure is released or just before
		e.f.mu.Lock()
		n := len(e.f.have)
		e.f.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	if len(e.f.have) != 0 {
		t.Errorf("routes left after Shutdown mid-install: %v", e.f.have)
	}
}

// An answer that refreshes a route while a sweep is deleting it waits for the delete and the route is
// back before Ensure returns.
func TestEnsureDuringInFlightDeleteReinstallsBeforeReturning(t *testing.T) {
	e := newEnv()
	e.r.Ensure("a.test.", ans(a1, 600))
	e.f.delGate, e.f.delIn = make(chan struct{}), make(chan struct{}, 1)
	e.now = e.now.Add(700 * time.Second) // expired
	swept := make(chan struct{})
	go func() {
		e.m.Sweep()
		close(swept)
	}()
	<-e.f.delIn // the Del is in flight
	ensured := make(chan struct{})
	go func() {
		e.r.Ensure("a.test.", ans(a1, 600))
		close(ensured)
	}()
	select {
	case <-ensured:
		t.Fatal("Ensure returned while the delete was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	close(e.f.delGate)
	<-ensured
	if !e.f.has(a1) {
		t.Error("the route is gone after Ensure returned")
	}
	<-swept
	if _, routes, _ := e.m.Snapshot(10); len(routes) != 1 {
		t.Errorf("routes = %v, want the refreshed one", routes)
	}
}

func TestReassertDumpsOncePerTick(t *testing.T) {
	e := newEnv()
	r2 := e.m.NewRule("[::1]:54", netip.MustParsePrefix("2001:db8:b::/96"), Spec{Table: 101, Dev: "tun1"})
	e.r.Ensure("a.test.", ans(a1, 600))
	r2.Ensure("b.test.", ans("2001:db8:1::2", 600))
	e.m.Reassert()
	if e.f.listCalls != 1 {
		t.Errorf("%d dumps for two tables, want 1", e.f.listCalls)
	}
}

// A dump that was taken before an install ended must not report that route as lost.
func TestReassertIgnoresInstallNewerThanTheDump(t *testing.T) {
	e := newEnv()
	e.f.afterList = func() { e.r.Ensure("a.test.", ans(a1, 600)) }
	e.m.Reassert()
	if n := e.log.count("route restored"); n != 0 {
		t.Errorf("%d spurious `route restored`:\n%s", n, e.log.b.String())
	}
	e.f.afterList = nil
	e.m.Reassert()
	if n := e.log.count("route restored"); n != 0 {
		t.Errorf("route present in the next dump logged as restored:\n%s", e.log.b.String())
	}
}

func TestRouteCapAnswersWithoutInstalling(t *testing.T) {
	old := maxRoutes
	maxRoutes = 2
	t.Cleanup(func() { maxRoutes = old })
	e := newEnv()
	e.r.Ensure("a.test.", ans("2001:db8:1::1", 600))
	e.r.Ensure("a.test.", ans("2001:db8:1::2", 600))
	e.r.Ensure("a.test.", ans("2001:db8:1::3", 600))
	e.r.Ensure("a.test.", ans("2001:db8:1::4", 600))
	rules, routes, _ := e.m.Snapshot(10)
	if len(routes) != 2 || rules[0].Errors != 2 {
		t.Errorf("routes = %d errors = %d, want 2 and 2", len(routes), rules[0].Errors)
	}
	if n := e.log.count("route limit reached"); n != 1 {
		t.Errorf("%d limit warnings in one streak, want 1", n)
	}
	e.now = e.now.Add(time.Hour)
	e.m.Sweep() // below the cap again: the streak ends
	e.r.Ensure("a.test.", ans("2001:db8:1::5", 600))
	e.r.Ensure("a.test.", ans("2001:db8:1::6", 600))
	e.r.Ensure("a.test.", ans("2001:db8:1::7", 600))
	if n := e.log.count("route limit reached"); n != 2 {
		t.Errorf("%d limit warnings after a second streak, want 2", n)
	}
}
