package main

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/server"
	"github.com/venus-8/circle6/internal/stats"
	"github.com/venus-8/circle6/internal/upstream"
)

// runtimeCtl owns what PUT /v1/runtime changes: the log level (a LevelVar shared with the logger), the
// query log switch of the server, and the metrics counters. Metrics on means counters exist, the
// server and the chain feed them and the per-minute stats line runs; off drops all of it, so the
// per-query cost is one atomic load. On again starts from fresh counters.
type runtimeCtl struct {
	log      *slog.Logger
	level    *slog.LevelVar
	srv      *server.Server
	chain    *upstream.Chain
	clients  bool            // stats.clients: per-client table while metrics are on
	snapshot func() []any    // extra attributes of the stats line
	parent   context.Context // the stats goroutine ends with it

	mu     sync.Mutex // serializes switches
	cur    atomic.Pointer[stats.Counters]
	cancel context.CancelFunc
	done   chan struct{}
}

// counters is what the metrics routes read. A request that passed the metrics gate just before a
// switch off gets an empty set instead of nil.
func (c *runtimeCtl) counters() *stats.Counters {
	if x := c.cur.Load(); x != nil {
		return x
	}
	return c.newCounters()
}

func (c *runtimeCtl) newCounters() *stats.Counters {
	n := stats.New()
	if c.clients {
		n.EnableClients()
	}
	return n
}

func (c *runtimeCtl) metricsOn() bool { return c.cur.Load() != nil }

// setMetrics switches metrics; a switch to the current state changes nothing (counters keep counting).
func (c *runtimeCtl) setMetrics(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.switchMetrics(on)
}

func (c *runtimeCtl) switchMetrics(on bool) {
	if on == c.metricsOn() {
		return
	}
	if !on {
		c.srv.SetStats(nil)
		c.chain.SetOnAttempt(nil)
		c.cur.Store(nil)
		c.stopRun()
		return
	}
	n := c.newCounters()
	c.chain.SetOnAttempt(n.NoteAttempt)
	c.srv.SetStats(n)
	c.cur.Store(n)
	ctx, cancel := context.WithCancel(c.parent)
	done := make(chan struct{})
	c.cancel, c.done = cancel, done
	go func() {
		defer close(done)
		stats.Run(ctx, n, c.log, c.snapshot)
	}()
}

func (c *runtimeCtl) stopRun() {
	if c.cancel != nil {
		c.cancel()
		<-c.done
		c.cancel, c.done = nil, nil
	}
}

// stop ends the stats goroutine at shutdown.
func (c *runtimeCtl) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopRun()
}

func levelName(l slog.Level) string { return strings.ToLower(l.String()) }

func (c *runtimeCtl) stateAt(level slog.Level) api.RuntimeState {
	lq := c.srv.LogQueries()
	return api.RuntimeState{LogLevel: levelName(level), LogQueries: &lq, Metrics: c.metricsOn()}
}

func (c *runtimeCtl) state() api.RuntimeState { return c.stateAt(c.level.Level()) }

// set applies an accepted PUT and logs it at info. The level is switched last; when the old level
// still shows info, the line is written before the switch so a change to warn or error is not lost.
func (c *runtimeCtl) set(ch api.RuntimeChange) api.RuntimeState {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.level.Level()
	level := old
	if ch.LogLevel != nil {
		level, _ = config.ParseLogLevel(*ch.LogLevel) // checked by the handler
	}
	if ch.LogQueries != nil {
		c.srv.SetLogQueries(*ch.LogQueries)
	}
	if ch.Metrics != nil {
		c.switchMetrics(*ch.Metrics)
	}
	st := c.stateAt(level)
	logChange := func() {
		c.log.Info("runtime changed", "log_level", st.LogLevel, "log_queries", *st.LogQueries, "metrics", st.Metrics)
	}
	if old <= slog.LevelInfo {
		logChange()
		c.level.Set(level)
	} else {
		c.level.Set(level)
		logChange()
	}
	c.warnSilentQueries()
	return st
}

// warnSilentQueries says so when the query log is on but its info lines are filtered out. A warning
// that the level itself would hide goes out at error, which every level shows.
func (c *runtimeCtl) warnSilentQueries() {
	level := c.level.Level()
	if !c.srv.LogQueries() || level <= slog.LevelInfo {
		return
	}
	at := slog.LevelWarn
	if level > at {
		at = slog.LevelError
	}
	c.log.Log(context.Background(), at, "log_queries is on but log_level hides the query lines (logged at info)",
		"log_level", levelName(level))
}

// control is the api.Runtime wiring: dns64 has a query log.
func (c *runtimeCtl) control() api.RuntimeControl {
	return api.RuntimeControl{State: c.state, Set: c.set, HasQueries: true}
}
