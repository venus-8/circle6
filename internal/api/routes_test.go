package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRoutesRouteShape(t *testing.T) {
	f := newFixture(t)
	exp := time.Date(2026, 11, 25, 10, 5, 0, 0, time.UTC)
	f.srv.Handle(RoutesName, Routes(func() RoutesReport {
		return RoutesReport{
			Rules:     []RouteRule{{Listener: "[::1]:5300", Prefix: "2001:db8:a::/96", Table: 100, Dev: "tun0", Via: "2001:db8::fe", Routes: 1, Errors: 2}},
			Routes:    []RouteItem{{Addr: "2001:db8:1::1", Table: 100, Name: "v6only.example.ru.", ExpiresAt: exp}},
			Truncated: true,
		}
	}))
	resp, body := f.do(t, http.MethodGet, "/v1/routes", "")
	want := `{"rules":[{"listener":"[::1]:5300","prefix":"2001:db8:a::/96","table":100,"dev":"tun0","via":"2001:db8::fe","routes":1,"errors":2}],` +
		`"routes":[{"addr":"2001:db8:1::1","table":100,"name":"v6only.example.ru.","expires_at":"2026-11-25T10:05:00Z"}],"truncated":true}`
	if resp.StatusCode != 200 || body != want {
		t.Fatalf("GET: %d %s\nwant %s", resp.StatusCode, body, want)
	}
	if _, body = f.do(t, http.MethodGet, "/v1/info", ""); !strings.Contains(body, `"routes"`) {
		t.Errorf("info.endpoints lacks routes: %s", body)
	}
}

func TestRoutesRouteEmptyOmitsViaAndTruncated(t *testing.T) {
	f := newFixture(t)
	f.srv.Handle(RoutesName, Routes(func() RoutesReport {
		return RoutesReport{Rules: []RouteRule{{Listener: "[::1]:5300", Prefix: "2001:db8:a::/96", Table: 100, Dev: "tun0"}}}
	}))
	_, body := f.do(t, http.MethodGet, "/v1/routes", "")
	if want := `{"rules":[{"listener":"[::1]:5300","prefix":"2001:db8:a::/96","table":100,"dev":"tun0","routes":0,"errors":0}],"routes":[]}`; body != want {
		t.Errorf("body %s, want %s", body, want)
	}
}

func TestRoutesRouteMethodsAndAuth(t *testing.T) {
	f := newFixture(t)
	f.srv.Handle(RoutesName, Routes(func() RoutesReport { return RoutesReport{} }))
	for _, m := range []string{http.MethodPut, http.MethodPost, http.MethodDelete} {
		resp, _ := f.do(t, m, "/v1/routes", "")
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET" {
			t.Errorf("%s /v1/routes: %d Allow=%q, want 405 GET", m, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	for _, authz := range []string{"", "Bearer nope"} {
		if resp, _ := f.get(t, http.MethodGet, "/v1/routes", authz); resp.StatusCode != 401 {
			t.Errorf("GET /v1/routes with %q: %d, want 401", authz, resp.StatusCode)
		}
	}
}
