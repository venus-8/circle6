package api

import (
	"net/http"
	"time"
)

// RoutesName is the route of the per-rule /128 routes: GET /v1/routes (#272).
const RoutesName = "routes"

// RouteRule is one rule with a route object. Via is omitted when the rule names no gateway.
type RouteRule struct {
	Listener string `json:"listener"`
	Prefix   string `json:"prefix"`
	Table    uint32 `json:"table"`
	Dev      string `json:"dev"`
	Via      string `json:"via,omitempty"`
	Routes   int    `json:"routes"`
	Errors   int    `json:"errors"`
}

// RouteItem is one installed route: the name is the first question name that produced it.
type RouteItem struct {
	Addr      string    `json:"addr"`
	Table     uint32    `json:"table"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RoutesReport is the body of GET /v1/routes. Truncated is sent only when Routes was cut.
type RoutesReport struct {
	Rules     []RouteRule `json:"rules"`
	Routes    []RouteItem `json:"routes"`
	Truncated bool        `json:"truncated,omitempty"`
}

// Routes serves GET /v1/routes. Register it with Server.Handle(RoutesName, ...).
func Routes(report func() RoutesReport) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rep := report()
		if rep.Rules == nil {
			rep.Rules = []RouteRule{}
		}
		if rep.Routes == nil {
			rep.Routes = []RouteItem{}
		}
		writeJSON(w, http.StatusOK, rep)
	})
}
