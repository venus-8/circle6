package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/venus-8/circle6/internal/nat64/api/apitest"
)

// translate mode (#247): the API surface is info, status, config, flows and logs;
// a flag or setting that only exists for proxy mode warns once at startup.

func translateCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nat64.cue")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func warnLines(log string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "level=WARN") || strings.Contains(l, "level=ERROR") {
			out = append(out, l)
		}
	}
	return out
}

func TestTranslateWarnsForIgnoredSettings(t *testing.T) {
	fakeSeams(t, "linux", nil)
	plain := "nat64: {mode: \"translate\", pool: \"192.0.2.1-192.0.2.4\"}\n"
	withStats := "stats: enabled: true\n" + plain
	for _, tc := range []struct {
		name string
		cfg  string
		argv []string
		want []string // substrings, one warn line each
	}{
		{"none", plain, nil, nil},
		{"explicit off", plain, []string{"--log-flows=false", "--metrics=false"}, nil},
		{"log-flows", plain, []string{"--log-flows"}, []string{"--log-flows"}},
		{"metrics flag", plain, []string{"--metrics"}, []string{"--metrics"}},
		{"stats.enabled", withStats, nil, []string{"stats.enabled"}},
		{"all three", withStats, []string{"--log-flows", "--metrics"}, []string{"--log-flows", "--metrics", "stats.enabled"}},
	} {
		argv := append([]string{"--config", translateCfg(t, tc.cfg), "--prefix", "2001:db8:64::/96"}, tc.argv...)
		log, _ := startAndStop(t, argv)
		got := warnLines(log)
		if len(got) != len(tc.want) {
			t.Errorf("%s: %d warn lines, want %d:\n%s", tc.name, len(got), len(tc.want), strings.Join(got, "\n"))
			continue
		}
		for i, w := range tc.want {
			if !strings.Contains(got[i], w) || !strings.Contains(got[i], "translate") {
				t.Errorf("%s: warn line %d = %q, want %q and the mode", tc.name, i, got[i], w)
			}
		}
	}
	// proxy mode keeps the flags and says nothing
	proxyCfg := translateCfg(t, "stats: enabled: true\n")
	log, _ := startAndStop(t, []string{"--config", proxyCfg, "--log-flows", "--metrics"})
	for _, l := range warnLines(log) {
		if strings.Contains(l, "translate") { // the fake pinger's own warning is not ours
			t.Errorf("proxy mode warned about translate: %s", l)
		}
	}
}

// The surface under translate: what the docs list, and 404 for the proxy-only endpoints.
func TestTranslateAPISurface(t *testing.T) {
	fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	cfg := translateCfg(t, fmt.Sprintf("stats: enabled: true\nnat64: {mode: \"translate\", pool: \"192.0.2.1-192.0.2.4\"}\napi: {tls_cert: %q, tls_key: %q, jwt_key: %q}\n", files.TLSCert, files.TLSKey, files.JWTKey))
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--prefix", "2001:db8:64::/96", "--max-flows", "77", "--route-table", "9", "--log-flows", "--metrics", "--api-listen", "[::1]:0")

	info := getJSON(t, r, "/v1/info", token)
	if fmt.Sprint(info["endpoints"]) != "[config flows info logs status]" {
		t.Errorf("endpoints = %v", info["endpoints"])
	}
	for _, p := range []string{"/v1/runtime", "/v1/metrics", "/v1/history", "/v1/errors", "/v1/top", "/v1/clients"} {
		if code, body := r.get(t, p, token); code != http.StatusNotFound {
			t.Errorf("GET %s under translate: %d %s", p, code, body)
		}
	}
	if code, body := r.put(t, "/v1/runtime", token, `{"metrics":true}`); code != http.StatusNotFound {
		t.Errorf("PUT /v1/runtime under translate: %d %s", code, body)
	}
	conf := getJSON(t, r, "/v1/config", token)
	if conf["mode"] != "translate" || conf["pool"] != "192.0.2.1-192.0.2.4" || conf["prefix"] != "2001:db8:64::/96" {
		t.Errorf("config view: %v", conf)
	}
	st := getJSON(t, r, "/v1/status", token)
	fl, _ := st["flows"].(map[string]any)
	if fl["max"] != float64(77) || fl["tcp_live"] != float64(0) || fl["udp_live"] != float64(0) || fl["pings_in_flight"] != float64(0) {
		t.Errorf("status flows: %v", st["flows"])
	}
	fb := getJSON(t, r, "/v1/flows", token)
	if fb["max"] != float64(77) || fmt.Sprint(fb["flows"]) != "[]" {
		t.Errorf("flows body: %v", fb)
	}
	// the warn lines are in the log the API serves, too: one per ignored flag
	if n := len(warnLines(r.out.String())); n != 3 {
		t.Errorf("warn lines at startup = %d, want 3:\n%s", n, r.out.String())
	}
}
