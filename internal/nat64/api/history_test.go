package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestHistoryHandler(t *testing.T) {
	f := newFixture(t)
	on := false
	var got int
	f.srv.Handle("flows", Flows(func() any {
		return map[string]any{"tcp_live": 0, "udp_live": 0, "max": 1024, "flows": []any{}, "truncated": false}
	}))
	f.srv.Handle("history", WhenMetrics(func() bool { return on }, History(func(m int) any {
		got = m
		return map[string]any{"minutes": m, "buckets": []any{}}
	})))
	auth := "Bearer " + f.token(t)

	resp, body := f.get(t, http.MethodGet, "/v1/flows", auth)
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"flows":[],"max":1024,"tcp_live":0,"truncated":false,"udp_live":0}` {
		t.Errorf("flows while metrics off: %d %s", resp.StatusCode, body)
	}
	resp, body = f.get(t, http.MethodGet, "/v1/history?minutes=0", auth)
	if resp.StatusCode != http.StatusConflict || strings.TrimSpace(string(body)) != `{"error":"metrics disabled"}` {
		t.Errorf("metrics off must answer 409 before the minutes check: %d %s", resp.StatusCode, body)
	}
	if got != 0 {
		t.Errorf("handler ran while metrics were off: minutes=%d", got)
	}

	on = true
	resp, body = f.get(t, http.MethodGet, "/v1/history", auth)
	if resp.StatusCode != http.StatusOK || got != DefaultHistoryMinutes || !strings.HasPrefix(string(body), `{"buckets":[],"minutes":60}`) {
		t.Errorf("default: %d %s minutes=%d", resp.StatusCode, body, got)
	}
	resp, body = f.get(t, http.MethodGet, "/v1/history?minutes=1", auth)
	if resp.StatusCode != http.StatusOK || got != 1 || !strings.Contains(string(body), `"minutes":1`) {
		t.Errorf("minutes=1: %d %s got=%d", resp.StatusCode, body, got)
	}
	resp, _ = f.get(t, http.MethodGet, "/v1/history?minutes=60", auth)
	if resp.StatusCode != http.StatusOK || got != 60 {
		t.Errorf("minutes=60: %d got=%d", resp.StatusCode, got)
	}
	for _, q := range []string{"minutes=0", "minutes=61", "minutes=abc", "minutes=", "minutes=1.5"} {
		resp, body := f.get(t, http.MethodGet, "/v1/history?"+q, auth)
		if resp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(string(body), `{"error":"minutes must be an integer in 1..60"}`) {
			t.Errorf("%s: %d %s", q, resp.StatusCode, body)
		}
	}
}

func TestFlowsHandler(t *testing.T) {
	f := newFixture(t)
	f.srv.Handle("flows", Flows(func() any {
		return map[string]any{
			"tcp_live": int64(2), "udp_live": int64(1), "max": int64(1024),
			"flows":     []any{},
			"truncated": false,
		}
	}))
	auth := "Bearer " + f.token(t)
	resp, body := f.get(t, http.MethodGet, "/v1/flows", auth)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"flows":[]`) || !strings.Contains(string(body), `"truncated":false`) {
		t.Errorf("flows: %d %s", resp.StatusCode, body)
	}
	if resp, _ := f.get(t, http.MethodPost, "/v1/flows", auth); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST flows: %d", resp.StatusCode)
	}
}
