package main

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/dns64/route"
)

// checkRoutesSupported refuses a config with a rule `route` on an OS other than Linux (routes are
// installed over rtnetlink). The error names the listener and the rule.
func checkRoutesSupported(rt *config.Runtime, goos string) error {
	if goos == "linux" {
		return nil
	}
	for i, l := range rt.Listen {
		for j, ru := range l.Rules {
			if ru.Route != nil {
				return fmt.Errorf("listen[%d] %s: dns64 rule %d (prefix %s): route is supported on Linux only, this is %s", i, l.Addr, j, ru.Prefix, goos)
			}
		}
	}
	return nil
}

// hasRouteRule reports whether any of the rules carries a route object.
func hasRouteRule(rules []config.RuntimeRule) bool {
	for _, ru := range rules {
		if ru.Route != nil {
			return true
		}
	}
	return false
}

// hasRoutes reports whether any rule of any listener carries a route object.
func hasRoutes(rt *config.Runtime) bool {
	for _, l := range rt.Listen {
		if hasRouteRule(l.Rules) {
			return true
		}
	}
	return false
}

func routeSpec(r *config.RuntimeRoute) route.Spec {
	return route.Spec{Table: r.Table, Dev: r.Dev, Via: r.Via}
}

// routesReport is the body of GET /v1/routes; m nil (no rule has a route) is an empty report.
func routesReport(m *route.Manager) api.RoutesReport {
	var rep api.RoutesReport
	if m == nil {
		return rep
	}
	rules, routes, truncated := m.Snapshot(route.MaxListed)
	for _, r := range rules {
		rr := api.RouteRule{Listener: r.Listener, Prefix: r.Prefix.String(), Table: r.Spec.Table, Dev: r.Spec.Dev, Routes: r.Routes, Errors: r.Errors}
		if r.Spec.Via.IsValid() {
			rr.Via = r.Spec.Via.String()
		}
		rep.Rules = append(rep.Rules, rr)
	}
	for _, r := range routes {
		rep.Routes = append(rep.Routes, api.RouteItem{Addr: r.Addr.String(), Table: r.Table, Name: r.Name, ExpiresAt: r.ExpiresAt.UTC().Truncate(time.Second)})
	}
	rep.Truncated = truncated
	return rep
}

// startRoutes returns the manager for the config's route rules, nil when no rule has one. The caller
// registers the rules, then calls Cleanup before the first listener opens.
func startRoutes(rt *config.Runtime, log *slog.Logger) (*route.Manager, error) {
	if !hasRoutes(rt) {
		return nil, nil
	}
	nl, err := route.NewNetlink()
	if err != nil {
		return nil, err
	}
	return route.New(nl, log, nil), nil
}
