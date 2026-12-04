package main

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/venus-8/circle6/internal/nat64"
	"github.com/venus-8/circle6/internal/nat64/api"
	"github.com/venus-8/circle6/internal/nat64/config"
)

// runtimeCtl owns what PUT /v1/runtime changes: the log level (a LevelVar shared with the logger),
// the flow log switch and the metrics switch of the proxy. nat64 has no query log.
type runtimeCtl struct {
	log   *slog.Logger
	level *slog.LevelVar
	proxy *nat64.Proxy

	mu sync.Mutex // serializes switches
	on atomic.Bool
}

func (c *runtimeCtl) metricsOn() bool { return c.on.Load() }

// setMetrics switches metrics; a switch to the current state changes nothing (counters keep counting).
func (c *runtimeCtl) setMetrics(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.switchMetrics(on)
}

func (c *runtimeCtl) switchMetrics(on bool) {
	if on == c.on.Load() {
		return
	}
	c.proxy.SetMetrics(on)
	c.on.Store(on)
}

func levelName(l slog.Level) string { return strings.ToLower(l.String()) }

func (c *runtimeCtl) stateAt(level slog.Level) api.RuntimeState {
	lf := c.proxy.LogFlows()
	return api.RuntimeState{LogLevel: levelName(level), LogFlows: &lf, Metrics: c.metricsOn()}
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
	if ch.LogFlows != nil {
		c.proxy.SetLogFlows(*ch.LogFlows)
	}
	if ch.Metrics != nil {
		c.switchMetrics(*ch.Metrics)
	}
	st := c.stateAt(level)
	logChange := func() {
		c.log.Info("runtime changed", "log_level", st.LogLevel, "log_flows", *st.LogFlows, "metrics", st.Metrics)
	}
	if old <= slog.LevelInfo {
		logChange()
		c.level.Set(level)
	} else {
		c.level.Set(level)
		logChange()
	}
	c.warnSilentFlows()
	return st
}

// warnSilentFlows says so when the flow log is on but its info lines are filtered out. A warning
// that the level itself would hide goes out at error, which every level shows.
func (c *runtimeCtl) warnSilentFlows() {
	level := c.level.Level()
	if !c.proxy.LogFlows() || level <= slog.LevelInfo {
		return
	}
	at := slog.LevelWarn
	if level > at {
		at = slog.LevelError
	}
	c.log.Log(context.Background(), at, "log_flows is on but log_level hides the flow lines (logged at info)",
		"log_level", levelName(level))
}

// control is the api.Runtime wiring: nat64 has a flow log and no query log.
func (c *runtimeCtl) control() api.RuntimeControl {
	return api.RuntimeControl{State: c.state, Set: c.set, HasQueries: false, HasFlows: true}
}

// metricList is /v1/metrics: gauges first, then counters, in the documented order.
func metricList(s nat64.Stats) []api.Metric {
	g := func(n string, v int64) api.Metric {
		return api.Metric{Name: n, Value: float64(v), Type: api.MetricGauge}
	}
	k := func(n string, v int64) api.Metric {
		return api.Metric{Name: n, Value: float64(v), Type: api.MetricCounter}
	}
	return []api.Metric{
		g("flows_tcp_live", s.FlowsTCPLive),
		g("flows_udp_live", s.FlowsUDPLive),
		g("flows_max", s.FlowsMax),
		g("pings_in_flight", s.PingsInFlight),
		k("flows_tcp_total", s.FlowsTCPTotal),
		k("flows_udp_total", s.FlowsUDPTotal),
		k("flows_refused_total", s.FlowsRefusedTotal),
		k("flows_dial_failed_total", s.FlowsDialFailedTotal),
		k("flows_cap_dropped_total", s.FlowsCapDroppedTotal),
		k("bytes_to_ipv4_total", s.BytesToIPv4Total),
		k("bytes_from_ipv4_total", s.BytesFromIPv4Total),
		k("pings_total", s.PingsTotal),
		k("pings_failed_total", s.PingsFailedTotal),
	}
}
