package main

import (
	"time"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/cache"
	"github.com/venus-8/circle6/internal/stats"
	"github.com/venus-8/circle6/internal/upstream"
)

// metricList is the body of /v1/metrics in the fixed order of the spec (#39): counters since start
// from c, gauges read now. cache_entries and cache_bytes only with the cache on (answers != nil).
func metricList(c *stats.Counters, chain *upstream.Chain, answers *cache.Cache) []api.Metric {
	t := c.Totals()
	m := []api.Metric{
		counter("queries", t.Queries),
		counter("servfail", t.Servfail),
		counter("answered_upstream", t.Upstream),
		counter("answered_cache", t.Cache),
		counter("answered_local", t.Local),
		counter("aaaa_native", t.AAAANative),
		counter("aaaa_synthesized", t.AAAASynthesized),
		counter("aaaa_empty", t.AAAAEmpty),
		ratio("aaaa_synthesized_share", t.AAAASynthesized, t.AAAANative+t.AAAASynthesized),
		ratio("cache_hit_share", t.Cache, t.Cache+t.Upstream),
	}
	if answers != nil {
		entries, bytes := answers.Len()
		m = append(m, gauge("cache_entries", entries), gauge("cache_bytes", bytes))
	}
	up, total := 0, 0
	for _, s := range chain.States() {
		total++
		if s.Up {
			up++
		}
	}
	return append(m, gauge("upstreams_up", up), gauge("upstreams_total", total))
}

func counter(name string, v int64) api.Metric {
	return api.Metric{Name: name, Value: float64(v), Type: api.MetricCounter}
}

func gauge(name string, v int) api.Metric {
	return api.Metric{Name: name, Value: float64(v), Type: api.MetricGauge}
}

// ratio is num/den, 0 when den is 0.
func ratio(name string, num, den int64) api.Metric {
	v := 0.0
	if den > 0 {
		v = float64(num) / float64(den)
	}
	return api.Metric{Name: name, Value: v, Type: api.MetricRatio}
}

// errorReport is the body of /v1/errors. Minutes is filled by the handler.
func errorReport(c *stats.Counters) api.ErrorsReport {
	s := c.ErrorSnapshot()
	out := api.ErrorsReport{
		Upstreams:      make([]api.UpstreamError, len(s.Upstreams)),
		Types:          make([]api.ErrorType, len(s.Types)),
		Domains:        api.ErrorDomains{Items: make([]api.TopItem, len(s.Domains)), Other: s.DomainsOther, Total: s.DomainsTotal},
		UpstreamsOther: s.UpstreamsOther,
		AttemptsTotal:  s.AttemptsTotal,
	}
	for i, u := range s.Upstreams {
		out.Upstreams[i] = api.UpstreamError{Upstream: u.Upstream, Errors: u.Errors}
	}
	for i, ty := range s.Types {
		out.Types[i] = api.ErrorType{Type: ty.Type, Count: ty.Count}
	}
	for i, d := range s.Domains {
		out.Domains.Items[i] = api.TopItem{Key: d.Key, Count: d.Count}
	}
	return out
}

// topLists is the body of /v1/top: the three tops of c over the window, in the api types.
func topLists(c *stats.Counters, minutes, n int) []api.TopList {
	res := c.Top().Query(minutes, n)
	out := make([]api.TopList, len(res))
	for i, r := range res {
		items := make([]api.TopItem, len(r.Items))
		for j, it := range r.Items {
			items[j] = api.TopItem{Key: it.Key, Count: it.Count}
		}
		out[i] = api.TopList{Name: r.Name, Items: items, Other: r.Other, Total: r.Total}
	}
	return out
}

// clientList is the body of /v1/clients: the per-client table of c in the api types.
func clientList(c *stats.Counters) api.ClientList {
	snap := c.Clients().Snapshot()
	out := api.ClientList{
		Since:   snap.Since.UTC().Format(time.RFC3339),
		Clients: make([]api.ClientEntry, len(snap.Clients)),
		Other: api.ClientOther{
			Clients:    snap.Other.Clients,
			Transports: transportMap(snap.Other.Transports),
			DDR:        snap.Other.DDR,
			Total:      snap.Other.Total,
		},
	}
	for i, e := range snap.Clients {
		out.Clients[i] = api.ClientEntry{
			Address:    e.Address,
			Transports: transportMap(e.Transports),
			DDR:        e.DDR,
			Total:      e.Total,
			LastSeen:   e.LastSeen.UTC().Format(time.RFC3339),
		}
	}
	return out
}

func transportMap(ts []stats.TransportCount) map[string]int64 {
	m := make(map[string]int64, len(ts))
	for _, t := range ts {
		if t.Count > 0 {
			m[t.Name] = t.Count
		}
	}
	return m
}
