package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestClientsHandler(t *testing.T) {
	f := newFixture(t)
	body := ClientList{Since: "2026-11-15T10:00:00Z"}
	f.srv.Handle("clients", Clients(func() ClientList { return body }))
	auth := "Bearer " + f.token(t)

	resp, got := f.get(t, http.MethodGet, "/v1/clients", auth)
	want := `{"since":"2026-11-15T10:00:00Z","clients":[],"other":{"clients":0,"transports":{},"ddr":0,"total":0}}`
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(got)) != want {
		t.Errorf("empty: %d %s, want %s", resp.StatusCode, got, want)
	}

	body = ClientList{
		Since: "2026-11-15T10:00:00Z",
		Clients: []ClientEntry{
			{Address: "2001:db8::1", Transports: map[string]int64{"udp": 2, "tcp": 1}, DDR: 1, Total: 3, LastSeen: "2026-11-15T10:01:00Z"},
			{Address: "2001:db8::2", Total: 1, LastSeen: "2026-11-15T10:02:00Z"},
		},
		Other: ClientOther{Clients: 4, Transports: map[string]int64{"udp": 5}, Total: 5},
	}
	resp, got = f.get(t, http.MethodGet, "/v1/clients", auth)
	want = `{"since":"2026-11-15T10:00:00Z","clients":[` +
		`{"address":"2001:db8::1","transports":{"tcp":1,"udp":2},"ddr":1,"total":3,"last_seen":"2026-11-15T10:01:00Z"},` +
		`{"address":"2001:db8::2","transports":{},"ddr":0,"total":1,"last_seen":"2026-11-15T10:02:00Z"}],` +
		`"other":{"clients":4,"transports":{"udp":5},"ddr":0,"total":5}}`
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(got)) != want {
		t.Errorf("filled: %d %s, want %s", resp.StatusCode, got, want)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type %q", ct)
	}
	if resp, _ := f.get(t, http.MethodGet, "/v1/clients", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, http.MethodPost, "/v1/clients", auth); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}
