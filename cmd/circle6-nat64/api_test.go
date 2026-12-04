package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/nat64"
	"github.com/venus-8/circle6/internal/nat64/api/apitest"
)

var (
	apiAddrRe = regexp.MustCompile(`\bapi="?(\[[^\s"]+\]:\d+)"?`)
	apiSumRe  = regexp.MustCompile(`\bapi_cert_sha256=([0-9a-f]{64})\b`)
)

var errNoRoot = errors.New("open tun: operation not permitted")

func apiConfig(t *testing.T, files apitest.Files) string {
	t.Helper()
	src := fmt.Sprintf("api: {tls_cert: %q, tls_key: %q, jwt_key: %q}\n", files.TLSCert, files.TLSKey, files.JWTKey)
	path := filepath.Join(t.TempDir(), "nat64.cue")
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func issueToken(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(context.Background(), append([]string{"--issue-token"}, args...), &out, &errOut); code != 0 {
		t.Fatalf("issue-token: code=%d err=%q", code, errOut.String())
	}
	if !strings.HasSuffix(out.String(), "\n") || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("issue-token must print one token and a newline: %q", out.String())
	}
	return strings.TrimSpace(out.String())
}

type apiRun struct {
	base    string
	sum     string
	started string
	out     *syncBuf
}

func startAPIRun(t *testing.T, argv ...string) *apiRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut syncBuf
	done := make(chan int, 1)
	go func() { done <- run(ctx, argv, &out, &errOut) }()
	t.Cleanup(func() {
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				t.Errorf("exit %d, err=%q", code, errOut.String())
			}
		case <-time.After(10 * time.Second):
			t.Error("did not shut down")
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "msg=started") {
		if time.Now().After(deadline) {
			t.Fatalf("no startup line: %q %q", out.String(), errOut.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	line := out.String()
	addr, sum := apiAddrRe.FindStringSubmatch(line), apiSumRe.FindStringSubmatch(line)
	if addr == nil || sum == nil {
		t.Fatalf("started line lacks api= or api_cert_sha256=: %s", line)
	}
	return &apiRun{base: "https://" + addr[1], sum: sum[1], started: line, out: &out}
}

func (r *apiRun) get(t *testing.T, path, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, r.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := apitest.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

func getJSON(t *testing.T, r *apiRun, path, token string) map[string]any {
	t.Helper()
	code, body := r.get(t, path, token)
	if code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("GET %s: %v: %s", path, err, body)
	}
	return m
}

func TestAPIEndToEnd(t *testing.T) {
	s := fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files)
	token := issueToken(t, "--config", cfg)
	if tunOpens, _, _, _ := s.snapshot(); tunOpens != 0 {
		t.Fatalf("--issue-token opened the TUN %d times", tunOpens)
	}
	r := startAPIRun(t, "--config", cfg, "--prefix", "2001:db8:64::/96", "--mark", "0x1", "--route-table", "100", "--log-level", "debug", "--api-listen", "[::1]:0")

	if code, _ := r.get(t, "/v1/info", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	info := getJSON(t, r, "/v1/info", token)
	if info["service"] != "circle6-nat64" || fmt.Sprint(info["endpoints"]) != "[clients config errors flows history info logs metrics runtime status top]" {
		t.Errorf("info = %v", info)
	}

	conn, err := tls.Dial("tcp6", strings.TrimPrefix(r.base, "https://"), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // generated in-test cert
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	_ = conn.Close()
	if hex.EncodeToString(sum[:]) != r.sum {
		t.Errorf("api_cert_sha256 = %s, presented cert is %x", r.sum, sum)
	}

	conf := getJSON(t, r, "/v1/config", token)
	for k, want := range map[string]any{"prefix": "2001:db8:64::/96", "tun": "faketun7", "mark": "0x1", "route_table": float64(100), "log_level": "debug"} {
		if conf[k] != want {
			t.Errorf("config %s = %v, want %v", k, conf[k], want)
		}
	}
	a, _ := conf["api"].(map[string]any)
	if a["listen"] != strings.TrimPrefix(r.base, "https://") || a["tls_cert"] != files.TLSCert || a["tls_key"] != files.TLSKey || a["jwt_key"] != files.JWTKey {
		t.Errorf("config api = %v", conf["api"])
	}
	raw, _ := json.Marshal(conf)
	if bytes.Contains(raw, files.Key) {
		t.Error("the JWT key content is in /v1/config")
	}

	st := getJSON(t, r, "/v1/status", token)
	if _, ok := st["uptime_s"].(float64); !ok {
		t.Errorf("status uptime_s = %v", st["uptime_s"])
	}
	for k, want := range map[string]any{"prefix": "2001:db8:64::/96", "tun": "faketun7", "mark": "0x1", "route_table": float64(100)} {
		if st[k] != want {
			t.Errorf("status %s = %v, want %v", k, st[k], want)
		}
	}
}

func TestAPIConfigNullsWithoutMarkAndTable(t *testing.T) {
	fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files)
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0")
	conf := getJSON(t, r, "/v1/config", token)
	if v, ok := conf["mark"]; !ok || v != nil {
		t.Errorf("mark must be null: %v (present %v)", v, ok)
	}
	if v, ok := conf["route_table"]; !ok || v != nil {
		t.Errorf("route_table must be null: %v (present %v)", v, ok)
	}
	if conf["prefix"] != "64:ff9b::/96" || conf["log_level"] != "info" {
		t.Errorf("defaults: %v", conf)
	}
	st := getJSON(t, r, "/v1/status", token)
	if st["mark"] != nil || st["route_table"] != nil {
		t.Errorf("status mark/route_table must be null: %v", st)
	}
}

func TestAPIOffByDefaultAndSectionIgnored(t *testing.T) {
	fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	files.JWTKey = filepath.Join(t.TempDir(), "missing.key")
	log, _ := startAndStop(t, []string{"--config", apiConfig(t, files)})
	if strings.Contains(log, "api=") || strings.Contains(log, "api_cert_sha256") {
		t.Errorf("started line mentions the API with the flag absent: %s", log)
	}
}

func TestAPIListenValidationOpensNoTUN(t *testing.T) {
	s := fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files)
	for _, listen := range []string{"[::]:8443", "127.0.0.1:8443", "[::ffff:127.0.0.1]:8443", "[::1]"} {
		var out, errOut bytes.Buffer
		code := run(context.Background(), []string{"--config", cfg, "--api-listen", listen}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "--api-listen") {
			t.Errorf("%q: code=%d err=%q", listen, code, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--api-listen", "[::1]:0"}, &out, &errOut); code != 1 {
		t.Errorf("no api section: code=%d", code)
	}
	for _, f := range []string{"api.tls_cert", "api.tls_key", "api.jwt_key"} {
		if !strings.Contains(errOut.String(), f) {
			t.Errorf("error does not name %s: %q", f, errOut.String())
		}
	}
	if tunOpens, _, _, _ := s.snapshot(); tunOpens != 0 {
		t.Errorf("a failed API setup opened the TUN %d times", tunOpens)
	}
}

func TestAPIShortKeyIsStartupError(t *testing.T) {
	s := fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	if err := os.WriteFile(files.JWTKey, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := apiConfig(t, files)
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--config", cfg, "--api-listen", "[::1]:0"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "api.jwt_key") {
		t.Errorf("short key: code=%d err=%q", code, errOut.String())
	}
	errOut.Reset()
	if code := run(context.Background(), []string{"--issue-token", "--config", cfg}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "api.jwt_key") || out.Len() != 0 {
		t.Errorf("issue-token with a short key: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if tunOpens, _, _, _ := s.snapshot(); tunOpens != 0 {
		t.Errorf("TUN opened %d times", tunOpens)
	}
}

func TestIssueTokenNeedsConfigAndKeyAndNoRoot(t *testing.T) {
	s := fakeSeams(t, "linux", errNoRoot)
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--issue-token"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "--config") {
		t.Errorf("no config: code=%d err=%q", code, errOut.String())
	}
	cfg := filepath.Join(t.TempDir(), "c.cue")
	if err := os.WriteFile(cfg, []byte("log_level: \"info\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := run(context.Background(), []string{"--issue-token", "--config", cfg}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "api.jwt_key") || out.Len() != 0 {
		t.Errorf("no jwt_key: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	// The TUN seam fails as without root; minting must not reach it.
	files := apitest.Write(t, t.TempDir())
	tok := issueToken(t, "--config", apiConfig(t, files), "--token-ttl", "1h")
	if strings.Count(tok, ".") != 2 {
		t.Errorf("token = %q", tok)
	}
	if tunOpens, routes, _, _ := s.snapshot(); tunOpens != 0 || len(routes) != 0 {
		t.Errorf("--issue-token touched the host: tun opens %d, routes %v", tunOpens, routes)
	}
}

func TestIssuedTokenIsAcceptedByTheAPI(t *testing.T) {
	fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files)
	token := issueToken(t, "--config", cfg, "--token-ttl", "1h")
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0")
	if code, _ := r.get(t, "/v1/info", token); code != http.StatusOK {
		t.Errorf("minted token: %d", code)
	}
	other := apitest.Write(t, t.TempDir())
	foreign := issueToken(t, "--config", apiConfig(t, other))
	if code, _ := r.get(t, "/v1/info", foreign); code != http.StatusUnauthorized {
		t.Errorf("token of another key: %d", code)
	}
}

func TestParseAPIArgs(t *testing.T) {
	a, err := parseArgs(nil, &bytes.Buffer{})
	if err != nil || a.apiListen != "" || a.issueToken || a.tokenTTL != 8760*time.Hour {
		t.Errorf("defaults: %+v %v", a, err)
	}
	a, err = parseArgs([]string{"--api-listen", "[::1]:8443", "--issue-token", "--token-ttl", "90m"}, &bytes.Buffer{})
	if err != nil || a.apiListen != "[::1]:8443" || !a.issueToken || a.tokenTTL != 90*time.Minute {
		t.Errorf("flags: %+v %v", a, err)
	}
}

func (r *apiRun) put(t *testing.T, path, token, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, r.base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := apitest.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

func metricsOf(t *testing.T, r *apiRun, token string) [][2]string {
	t.Helper()
	code, body := r.get(t, "/v1/metrics", token)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/metrics: %d %s", code, body)
	}
	var m struct {
		Metrics []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	var out [][2]string
	for _, e := range m.Metrics {
		out = append(out, [2]string{e.Name, e.Type})
	}
	return out
}

func startRuntimeRun(t *testing.T, extra ...string) (*apiRun, string) {
	t.Helper()
	fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files)
	token := issueToken(t, "--config", cfg)
	return startAPIRun(t, append([]string{"--config", cfg, "--api-listen", "[::1]:0"}, extra...)...), token
}

func TestRuntimeGetAndLevelSwitch(t *testing.T) {
	r, token := startRuntimeRun(t)
	st := getJSON(t, r, "/v1/runtime", token)
	if st["log_level"] != "info" || st["log_flows"] != false || st["metrics"] != false {
		t.Errorf("state = %v", st)
	}
	if _, ok := st["log_queries"]; ok {
		t.Errorf("nat64 has no query log, log_queries present: %v", st)
	}
	code, body := r.put(t, "/v1/runtime", token, `{"log_level":"warn"}`)
	if code != http.StatusOK || !strings.Contains(string(body), `"log_level":"warn"`) {
		t.Fatalf("PUT: %d %s", code, body)
	}
	if !strings.Contains(r.out.String(), `msg="runtime changed" log_level=warn log_flows=false metrics=false`) {
		t.Errorf("runtime changed not logged: %s", r.out.String())
	}
	if got := getJSON(t, r, "/v1/runtime", token)["log_level"]; got != "warn" {
		t.Errorf("level after PUT = %v", got)
	}
	// The logger itself switched: back to info, then to error (written before the switch), after which
	// info lines are filtered.
	if code, _ := r.put(t, "/v1/runtime", token, `{"log_level":"info"}`); code != http.StatusOK {
		t.Fatal(code)
	}
	before := r.out.String()
	if code, _ := r.put(t, "/v1/runtime", token, `{"log_level":"error"}`); code != http.StatusOK {
		t.Fatal(code)
	}
	if !strings.Contains(strings.TrimPrefix(r.out.String(), before), "log_level=error") {
		t.Error("change to error is not logged")
	}
	before = r.out.String()
	if code, _ := r.put(t, "/v1/runtime", token, `{"metrics":true}`); code != http.StatusOK {
		t.Fatal(code)
	}
	if strings.Contains(strings.TrimPrefix(r.out.String(), before), "runtime changed") {
		t.Error("info line written at level error")
	}
}

func TestRuntimeRejectsLogQueries(t *testing.T) {
	r, token := startRuntimeRun(t)
	for _, body := range []string{`{"log_queries":true}`, `{"log_level":"debug","log_queries":false}`, `{"nope":1}`, `{"log_level":"loud"}`} {
		if code, b := r.put(t, "/v1/runtime", token, body); code != http.StatusBadRequest {
			t.Errorf("PUT %s = %d %s, want 400", body, code, b)
		}
	}
	if got := getJSON(t, r, "/v1/runtime", token)["log_level"]; got != "info" {
		t.Errorf("a rejected PUT changed the level: %v", got)
	}
}

func TestMetricsOffIs409ThenNamesAndTypes(t *testing.T) {
	r, token := startRuntimeRun(t)
	code, body := r.get(t, "/v1/metrics", token)
	if code != http.StatusConflict || !strings.Contains(string(body), "metrics disabled") {
		t.Fatalf("off: %d %s", code, body)
	}
	if code, b := r.put(t, "/v1/runtime", token, `{"metrics":true}`); code != http.StatusOK || !strings.Contains(string(b), `"metrics":true`) {
		t.Fatalf("PUT on: %d %s", code, b)
	}
	want := [][2]string{
		{"flows_tcp_live", "gauge"}, {"flows_udp_live", "gauge"}, {"flows_max", "gauge"}, {"pings_in_flight", "gauge"},
		{"flows_tcp_total", "counter"}, {"flows_udp_total", "counter"}, {"flows_refused_total", "counter"},
		{"flows_dial_failed_total", "counter"}, {"flows_cap_dropped_total", "counter"},
		{"bytes_to_ipv4_total", "counter"}, {"bytes_from_ipv4_total", "counter"},
		{"pings_total", "counter"}, {"pings_failed_total", "counter"},
	}
	if got := metricsOf(t, r, token); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("metrics = %v\nwant %v", got, want)
	}
	if code, b := r.put(t, "/v1/runtime", token, `{"metrics":false}`); code != http.StatusOK {
		t.Fatalf("PUT off: %d %s", code, b)
	}
	if code, _ := r.get(t, "/v1/metrics", token); code != http.StatusConflict {
		t.Errorf("off again: %d", code)
	}
}

func TestMetricsFlagStartsOn(t *testing.T) {
	a, err := parseArgs(nil, &bytes.Buffer{})
	if err != nil || a.o.Metrics != nil {
		t.Errorf("default must leave the override unset: %+v %v", a.o.Metrics, err)
	}
	a, err = parseArgs([]string{"--metrics=false"}, &bytes.Buffer{})
	if err != nil || a.o.Metrics == nil || *a.o.Metrics {
		t.Errorf("--metrics=false: %v %v", a.o.Metrics, err)
	}
	r, token := startRuntimeRun(t, "--metrics")
	if got := getJSON(t, r, "/v1/runtime", token)["metrics"]; got != true {
		t.Errorf("--metrics: runtime metrics = %v", got)
	}
	if len(metricsOf(t, r, token)) != 13 {
		t.Error("--metrics: metrics not served at start")
	}
}

func TestLiveStateAPI(t *testing.T) {
	fakeSeams(t, "linux", nil)
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files)
	token := issueToken(t, "--config", cfg)

	r := startAPIRun(t, "--config", cfg, "--prefix", "2001:db8:64::/96", "--mark", "0x1", "--route-table", "100", "--api-listen", "[::1]:0")
	code, flowsBody := r.get(t, "/v1/flows", token)
	if code != http.StatusOK {
		t.Fatalf("flows: %d %s", code, flowsBody)
	}
	t.Logf("LIVEJSON /v1/flows %s", flowsBody)
	var flows struct {
		TCPLive   float64         `json:"tcp_live"`
		UDPLive   float64         `json:"udp_live"`
		Max       float64         `json:"max"`
		Flows     json.RawMessage `json:"flows"`
		Truncated bool            `json:"truncated"`
	}
	if err := json.Unmarshal(flowsBody, &flows); err != nil {
		t.Fatal(err)
	}
	if flows.Max != float64(nat64.DefaultMaxFlows) || flows.TCPLive != 0 || flows.UDPLive != 0 || flows.Truncated || string(flows.Flows) != "[]" {
		t.Fatalf("flows body: %s", flowsBody)
	}

	code, histBody := r.get(t, "/v1/history", token)
	if code != http.StatusConflict || strings.TrimSpace(string(histBody)) != `{"error":"metrics disabled"}` {
		t.Fatalf("history off: %d %s", code, histBody)
	}
	if code, b := r.get(t, "/v1/history?minutes=0", token); code != http.StatusConflict {
		t.Fatalf("bad minutes while off: %d %s", code, b)
	}
	if code, b := r.put(t, "/v1/runtime", token, `{"metrics":true}`); code != http.StatusOK {
		t.Fatalf("metrics on: %d %s", code, b)
	}
	code, histBody = r.get(t, "/v1/history", token)
	if code != http.StatusOK {
		t.Fatalf("history: %d %s", code, histBody)
	}
	t.Logf("LIVEJSON /v1/history %s", histBody)
	var hist struct {
		Minutes int `json:"minutes"`
		Buckets []struct {
			Minute        string `json:"minute"`
			FlowsTCP      int64  `json:"flows_tcp"`
			FlowsUDP      int64  `json:"flows_udp"`
			BytesToIPv4   int64  `json:"bytes_to_ipv4"`
			BytesFromIPv4 int64  `json:"bytes_from_ipv4"`
			Refused       int64  `json:"refused"`
			DialFailed    int64  `json:"dial_failed"`
			CapDropped    int64  `json:"cap_dropped"`
			Pings         int64  `json:"pings"`
		} `json:"buckets"`
	}
	if err := json.Unmarshal(histBody, &hist); err != nil {
		t.Fatal(err)
	}
	if hist.Minutes != 60 || len(hist.Buckets) < 1 || len(hist.Buckets) > 2 {
		t.Fatalf("history window: %+v", hist)
	}
	last := hist.Buckets[len(hist.Buckets)-1]
	if last.FlowsTCP != 0 || last.FlowsUDP != 0 || last.BytesToIPv4 != 0 || last.Pings != 0 || last.Minute == "" {
		t.Fatalf("current bucket: %+v", last)
	}
	if code, b := r.get(t, "/v1/history?minutes=2", token); code != http.StatusOK || !strings.Contains(string(b), `"minutes":2`) {
		t.Fatalf("minutes=2: %d %s", code, b)
	}
	for _, q := range []string{"minutes=61", "minutes=abc", "minutes=0", "minutes=1.5", "minutes="} {
		code, b := r.get(t, "/v1/history?"+q, token)
		if code != http.StatusBadRequest || !strings.HasPrefix(string(b), `{"error":"minutes must be an integer in 1..60"}`) {
			t.Errorf("%s: %d %s", q, code, b)
		}
	}

	code, statusBody := r.get(t, "/v1/status", token)
	if code != http.StatusOK {
		t.Fatalf("status: %d %s", code, statusBody)
	}
	t.Logf("LIVEJSON /v1/status %s", statusBody)
	var st map[string]any
	if err := json.Unmarshal(statusBody, &st); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"prefix": "2001:db8:64::/96", "tun": "faketun7", "mark": "0x1", "route_table": float64(100)} {
		if st[k] != want {
			t.Errorf("status %s = %v, want %v", k, st[k], want)
		}
	}
	if _, ok := st["uptime_s"].(float64); !ok {
		t.Errorf("uptime_s = %v", st["uptime_s"])
	}
	assertLiveStatus(t, st, true)

	plain := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0")
	plainStatus := getJSON(t, plain, "/v1/status", token)
	if plainStatus["mark"] != nil || plainStatus["route_table"] != nil {
		t.Errorf("status mark/route_table must be null: %v %v", plainStatus["mark"], plainStatus["route_table"])
	}
	assertLiveStatus(t, plainStatus, false)
}

func assertLiveStatus(t *testing.T, st map[string]any, reassert bool) {
	t.Helper()
	flows, _ := st["flows"].(map[string]any)
	if flows["tcp_live"] != float64(0) || flows["udp_live"] != float64(0) || flows["max"] != float64(nat64.DefaultMaxFlows) || flows["pings_in_flight"] != float64(0) {
		t.Errorf("status flows: %v", flows)
	}
	if _, ok := flows["flows"]; ok {
		t.Errorf("status flows includes the flow list: %v", flows)
	}
	route, _ := st["route"].(map[string]any)
	if route["reassert"] != reassert || route["present"] != true || route["restored"] != float64(0) || route["failing"] != false {
		t.Errorf("route: %v", route)
	}
	for _, k := range []string{"checked_at", "last_restored_at", "last_error", "last_error_at"} {
		if v, ok := route[k]; !ok || v != nil {
			t.Errorf("route %s = %v (present %v)", k, v, ok)
		}
	}
	egress, _ := st["egress"].(map[string]any)
	if egress["minutes"] != float64(5) || egress["dials_ok"] != float64(0) || egress["dials_failed"] != float64(0) {
		t.Errorf("egress: %v", egress)
	}
	for _, k := range []string{"last_ok_at", "last_failed_at", "last_error"} {
		if v, ok := egress[k]; !ok || v != nil {
			t.Errorf("egress %s = %v (present %v)", k, v, ok)
		}
	}
	own, _ := st["own_addresses"].(map[string]any)
	if len(own) != 3 {
		t.Errorf("own_addresses: %v", own)
	}
	if _, ok := own["count"].(float64); !ok {
		t.Errorf("own_addresses.count: %v", own["count"])
	}
	if _, ok := own["refreshed_at"]; !ok {
		t.Error("own_addresses.refreshed_at missing")
	}
	if _, ok := own["error"]; !ok {
		t.Error("own_addresses.error missing")
	}
}

func TestRuntimeLogFlows(t *testing.T) {
	a, err := parseArgs(nil, &bytes.Buffer{})
	if err != nil || a.logFlows {
		t.Fatalf("default --log-flows: %v %v", a.logFlows, err)
	}
	a, err = parseArgs([]string{"--log-flows"}, &bytes.Buffer{})
	if err != nil || !a.logFlows {
		t.Fatalf("--log-flows: %v %v", a.logFlows, err)
	}
	a, err = parseArgs([]string{"--log-flows=false"}, &bytes.Buffer{})
	if err != nil || a.logFlows {
		t.Fatalf("--log-flows=false: %v %v", a.logFlows, err)
	}

	r, token := startRuntimeRun(t)
	code, body := r.get(t, "/v1/runtime", token)
	if code != http.StatusOK || strings.TrimSpace(string(body)) != `{"log_level":"info","log_flows":false,"metrics":false}` {
		t.Fatalf("GET runtime: %d %s", code, body)
	}
	t.Logf("BODY /v1/runtime %s", strings.TrimSpace(string(body)))
	for _, p := range []string{"/v1/errors", "/v1/top", "/v1/clients"} {
		code, body = r.get(t, p, token)
		if code != http.StatusConflict || strings.TrimSpace(string(body)) != `{"error":"metrics disabled"}` {
			t.Fatalf("off %s: %d %s", p, code, body)
		}
	}
	code, body = r.put(t, "/v1/runtime", token, `{"log_flows":true}`)
	if code != http.StatusOK || strings.TrimSpace(string(body)) != `{"log_level":"info","log_flows":true,"metrics":false}` {
		t.Fatalf("PUT log_flows: %d %s", code, body)
	}
	if !strings.Contains(r.out.String(), `msg="runtime changed" log_level=info log_flows=true metrics=false`) {
		t.Fatalf("change line: %s", r.out.String())
	}
	if code, b := r.put(t, "/v1/runtime", token, `{"log_flows":"yes"}`); code != http.StatusBadRequest {
		t.Fatalf("bad log_flows: %d %s", code, b)
	}
	if got := getJSON(t, r, "/v1/runtime", token)["log_flows"]; got != true {
		t.Fatalf("rejected PUT changed log_flows: %v", got)
	}
	// Warn while metrics are still off: the started line is info, so a process that begins at warn
	// never prints the address startAPIRun waits for. The body is checked here; the flag path below
	// only waits for the warning.
	code, body = r.put(t, "/v1/runtime", token, `{"log_level":"warn"}`)
	if code != http.StatusOK || strings.TrimSpace(string(body)) != `{"log_level":"warn","log_flows":true,"metrics":false}` {
		t.Fatalf("PUT warn: %d %s", code, body)
	}
	if !strings.Contains(r.out.String(), `level=WARN msg="log_flows is on but log_level hides the flow lines (logged at info)"`) {
		t.Fatalf("no warn: %s", r.out.String())
	}
	before := r.out.String()
	if code, _ := r.put(t, "/v1/runtime", token, `{"log_level":"error"}`); code != http.StatusOK {
		t.Fatal(code)
	}
	if !strings.Contains(strings.TrimPrefix(r.out.String(), before), `level=ERROR msg="log_flows is on but log_level hides the flow lines (logged at info)"`) {
		t.Fatalf("no error-level warning: %s", strings.TrimPrefix(r.out.String(), before))
	}
	if code, b := r.put(t, "/v1/runtime", token, `{"metrics":true}`); code != http.StatusOK {
		t.Fatalf("metrics on: %d %s", code, b)
	}
	for _, p := range []string{"/v1/errors", "/v1/top", "/v1/clients"} {
		code, body = r.get(t, p, token)
		if code != http.StatusOK {
			t.Fatalf("on %s: %d %s", p, code, body)
		}
		t.Logf("BODY %s %s", p, strings.TrimSpace(string(body)))
	}

	// Seams stay as startRuntimeRun left them. --log-level warn hides msg=started.
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut syncBuf
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--log-flows", "--log-level", "warn"}, &out, &errOut)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), `level=WARN msg="log_flows is on but log_level hides the flow lines (logged at info)"`) {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("startup warn missing: %q %q", out.String(), errOut.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("startup exit %d, err=%q", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Error("startup run did not shut down")
	}
}
