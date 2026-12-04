package api

import (
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestErrorsHandler(t *testing.T) {
	f := newFixture(t)
	var mu sync.Mutex
	var body ErrorsReport
	f.srv.Handle("errors", Errors(func() ErrorsReport {
		mu.Lock()
		defer mu.Unlock()
		return body
	}))
	set := func(v ErrorsReport) {
		mu.Lock()
		body = v
		mu.Unlock()
	}
	auth := "Bearer " + f.token(t)

	set(ErrorsReport{
		Minutes:        9,
		Upstreams:      []UpstreamError{{Upstream: "tls://[2001:db8::53]:853#dns.example", Errors: 12}},
		Types:          []ErrorType{{Type: "timeout", Count: 9}},
		Domains:        ErrorDomains{Items: []TopItem{{Key: "example.com.", Count: 4}}, Other: 0, Total: 4},
		UpstreamsOther: 0,
	})
	resp, raw := f.get(t, http.MethodGet, "/v1/errors?minutes=1", auth)
	want := `{"minutes":5,"upstreams":[{"upstream":"tls://[2001:db8::53]:853#dns.example","errors":12}],"types":[{"type":"timeout","count":9}],"domains":{"items":[{"key":"example.com.","count":4}],"other":0,"total":4},"upstreams_other":0,"attempts_total":0}`
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(raw)) != want {
		t.Errorf("shape: %d %s, want %s", resp.StatusCode, raw, want)
	}

	set(ErrorsReport{})
	resp, raw = f.get(t, http.MethodGet, "/v1/errors", auth)
	want = `{"minutes":5,"upstreams":[],"types":[],"domains":{"items":[],"other":0,"total":0},"upstreams_other":0,"attempts_total":0}`
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(raw)) != want {
		t.Errorf("empty: %d %s, want %s", resp.StatusCode, raw, want)
	}
	if strings.Contains(string(raw), "null") {
		t.Errorf("empty slices encoded null: %s", raw)
	}

	if resp, _ := f.get(t, http.MethodGet, "/v1/errors", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, http.MethodPost, "/v1/errors", auth); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}
