package api

import (
	"net/http"
	"strings"
	"testing"
)

func TestTopHandler(t *testing.T) {
	f := newFixture(t)
	var gotMinutes, gotN int
	f.srv.Handle("top", Top(func(minutes, n int) []TopList {
		gotMinutes, gotN = minutes, n
		return []TopList{
			{Name: "domains", Items: []TopItem{{Key: "a.test.", Count: 2}}, Other: 1, Total: 4},
			{Name: "synthesized"},
			{Name: "clients", Items: []TopItem{}},
		}
	}))
	auth := "Bearer " + f.token(t)
	resp, body := f.get(t, http.MethodGet, "/v1/top", auth)
	want := `{"minutes":10,"tops":[{"name":"domains","items":[{"key":"a.test.","count":2}],"other":1,"total":4},{"name":"synthesized","items":[],"other":0,"total":0},{"name":"clients","items":[],"other":0,"total":0}]}`
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != want {
		t.Errorf("default: %d %s, want %s", resp.StatusCode, body, want)
	}
	if gotMinutes != 10 || gotN != 10 {
		t.Errorf("defaults = %d/%d, want 10/10", gotMinutes, gotN)
	}
	resp, body = f.get(t, http.MethodGet, "/v1/top?minutes=60&n=100", auth)
	if resp.StatusCode != http.StatusOK || gotMinutes != 60 || gotN != 100 || !strings.HasPrefix(string(body), `{"minutes":60,`) {
		t.Errorf("explicit: %d %s minutes=%d n=%d", resp.StatusCode, body, gotMinutes, gotN)
	}
	resp, _ = f.get(t, http.MethodGet, "/v1/top?minutes=1&n=1", auth)
	if resp.StatusCode != http.StatusOK || gotMinutes != 1 || gotN != 1 {
		t.Errorf("lower bounds: %d minutes=%d n=%d", resp.StatusCode, gotMinutes, gotN)
	}
	for _, q := range []string{"minutes=0", "minutes=61", "n=0", "n=101", "minutes=abc", "n=abc", "minutes=", "n=-1", "minutes=1.5"} {
		resp, body := f.get(t, http.MethodGet, "/v1/top?"+q, auth)
		if resp.StatusCode != http.StatusBadRequest || !strings.HasPrefix(string(body), `{"error":"`) {
			t.Errorf("%s: %d %s, want 400 with error body", q, resp.StatusCode, body)
		}
	}
	if resp, _ := f.get(t, http.MethodGet, "/v1/top", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, http.MethodPost, "/v1/top", auth); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}
