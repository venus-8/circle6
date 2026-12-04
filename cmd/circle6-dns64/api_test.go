package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/api/apitest"
	"github.com/venus-8/circle6/internal/upstream"
)

var (
	apiAddrRe = regexp.MustCompile(`\bapi="?(\[[^\s"]+\]:\d+)"?`)
	apiSumRe  = regexp.MustCompile(`\bapi_cert_sha256=([0-9a-f]{64})\b`)
)

// apiConfig writes a config with an object listen entry, one upstream and the api section, and returns its path.
func apiConfig(t *testing.T, files apitest.Files, extra string) string {
	t.Helper()
	src := fmt.Sprintf(`listen: ["[::1]:0", {address: "::1", port: %d, dns64: {enabled: false}}]
upstreams: [{address: "::1", port: 9}, {address: "::1", port: 9, protocol: "tls", tls_name: "dns.example"}]
api: {tls_cert: %q, tls_key: %q, jwt_key: %q}
%s`, freeUDPPort(t), files.TLSCert, files.TLSKey, files.JWTKey, extra)
	path := filepath.Join(t.TempDir(), "dns64.cue")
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

// apiRun is a running dns64 with the API on.
type apiRun struct {
	base    string
	sum     string
	started string
	stop    context.CancelFunc
	out     *syncBuf
}

// startAPIRun starts with metrics on (--metrics first, so a later --metrics=false wins); the counters
// are off by default (#110), and most API tests read them.
func startAPIRun(t *testing.T, args ...string) *apiRun {
	t.Helper()
	return startAPIRunRaw(t, append([]string{"--metrics"}, args...)...)
}

// startAPIRunRaw starts with exactly args.
func startAPIRunRaw(t *testing.T, args ...string) *apiRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut syncBuf
	done := make(chan int, 1)
	go func() { done <- run(ctx, args, &out, &errOut) }()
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
	return &apiRun{base: "https://" + addr[1], sum: sum[1], started: line, stop: cancel, out: &out}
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
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--dns64-prefix", "2001:db8:64::/96")

	if code, _ := r.get(t, "/v1/info", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	info := getJSON(t, r, "/v1/info", token)
	if info["service"] != "circle6-dns64" || fmt.Sprint(info["endpoints"]) != "[capture clients config errors info lists logs metrics routes runtime status top]" {
		t.Errorf("info = %v", info)
	}

	// The pin in the started line is the SHA-256 of the certificate the server presents.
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
	listen, _ := conf["listen"].([]any)
	if len(listen) != 2 {
		t.Fatalf("config listen = %v", conf["listen"])
	}
	if s, ok := listen[0].(string); !ok || s != "[::1]:0" {
		t.Errorf("string listen entry must stay a string: %v", listen[0])
	}
	if o, ok := listen[1].(map[string]any); !ok || o["address"] != "::1" || o["port"] == nil || o["dns64"].(map[string]any)["enabled"] != false {
		t.Errorf("object listen entry must stay an object: %v", listen[1])
	}
	if d, _ := conf["dns64"].(map[string]any); d["enabled"] != true || d["prefix"] != "2001:db8:64::/96" {
		t.Errorf("config dns64 is the merged value (flag over file over defaults): %v", conf["dns64"])
	}
	for k, want := range map[string]any{"timeout": "2s", "health_interval": "5m", "log_queries": false, "log_level": "info"} {
		if conf[k] != want {
			t.Errorf("config %s = %v, want %v", k, conf[k], want)
		}
	}
	if c, _ := conf["cache"].(map[string]any); c["max_mb"] != float64(8) {
		t.Errorf("config cache = %v", conf["cache"])
	}
	ups, _ := conf["upstreams"].([]any)
	if len(ups) != 2 {
		t.Errorf("config upstreams = %v", conf["upstreams"])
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
	ls, _ := st["listeners"].([]any)
	if len(ls) != 2 {
		t.Fatalf("status listeners = %v", st["listeners"])
	}
	if l := ls[0].(map[string]any); l["dns64"] != "2001:db8:64::/96" || !strings.HasPrefix(l["address"].(string), "[::1]:") {
		t.Errorf("listener 0 = %v", l)
	}
	if l := ls[1].(map[string]any); l["dns64"] != "off" {
		t.Errorf("listener 1 = %v", l)
	}
	us, _ := st["upstreams"].([]any)
	var names []string
	for _, u := range us {
		m := u.(map[string]any)
		if m["up"] != true {
			t.Errorf("upstream %v is not up", m)
		}
		names = append(names, m["upstream"].(string))
	}
	if len(names) != 2 {
		t.Errorf("upstreams = %v", names)
	}
	for _, want := range []string{"udp://[::1]:9", "tls://[::1]:9#dns.example"} {
		if !strings.Contains(strings.Join(names, ","), want) {
			t.Errorf("upstream names %v lack %q", names, want)
		}
		if !strings.Contains(r.started, want) {
			t.Errorf("started line lacks %q (flag form shared with status): %s", want, r.started)
		}
	}
	if c, _ := st["cache"].(map[string]any); c["entries"] != float64(0) || c["max_bytes"] != float64(8<<20) || c["bytes"] != float64(0) {
		t.Errorf("status cache = %v", st["cache"])
	}
	ch, _ := st["chain"].(map[string]any)
	if ch["state"] != "up" || ch["down_since"] != nil {
		t.Errorf("chain = %v", st["chain"])
	}
}

func TestAPIStatusCacheOff(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0", "--cache-mb=0")
	if st := getJSON(t, r, "/v1/status", token); st["cache"] != nil {
		t.Errorf("cache off must be null: %v", st["cache"])
	}
}

func TestAPIOffByDefaultAndSectionIgnored(t *testing.T) {
	// A broken api section with no --api-listen changes nothing.
	files := apitest.Write(t, t.TempDir())
	files.JWTKey = filepath.Join(t.TempDir(), "missing.key")
	cfg := apiConfig(t, files, "")
	out := runArgsUntilStarted(t, "--config", cfg)
	if strings.Contains(out, "api=") || strings.Contains(out, "api_cert_sha256") {
		t.Errorf("started line mentions the API with the flag absent: %s", out)
	}
}

func TestAPIListenValidation(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	for _, listen := range []string{"[::]:8443", "127.0.0.1:8443", "[::ffff:127.0.0.1]:8443", "[::1]"} {
		var out, errOut bytes.Buffer
		code := run(context.Background(), []string{"--config", cfg, "--api-listen", listen}, &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "--api-listen") {
			t.Errorf("%q: code=%d err=%q", listen, code, errOut.String())
		}
	}
}

func TestAPIMissingPathsAndShortKey(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"--listen", "[::1]:0", "--upstream", "udp://[::1]:9", "--api-listen", "[::1]:0"}, &out, &errOut)
	if code != 1 {
		t.Fatalf("code=%d", code)
	}
	for _, f := range []string{"api.tls_cert", "api.tls_key", "api.jwt_key"} {
		if !strings.Contains(errOut.String(), f) {
			t.Errorf("error does not name %s: %q", f, errOut.String())
		}
	}

	files := apitest.Write(t, t.TempDir())
	if err := os.WriteFile(files.JWTKey, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := apiConfig(t, files, "")
	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"--config", cfg, "--api-listen", "[::1]:0"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "api.jwt_key") {
		t.Errorf("short key: code=%d err=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"--issue-token", "--config", cfg}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "api.jwt_key") || out.Len() != 0 {
		t.Errorf("issue-token with a short key: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestIssueTokenNeedsConfigAndKey(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--issue-token"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "--config") {
		t.Errorf("no config: code=%d err=%q", code, errOut.String())
	}
	cfg := filepath.Join(t.TempDir(), "c.cue")
	if err := os.WriteFile(cfg, []byte("timeout: \"3s\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errOut.Reset()
	if code := run(context.Background(), []string{"--issue-token", "--config", cfg}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "api.jwt_key") || out.Len() != 0 {
		t.Errorf("no jwt_key: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	errOut.Reset()
	if code := run(context.Background(), []string{"--issue-token", "--config", cfg, "--token-ttl", "-1h"}, &out, &errOut); code != 1 {
		t.Errorf("negative ttl: code=%d", code)
	}
}

func TestIssuedTokenIsAcceptedAndHonoursTTL(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	// Needs no listen address and no upstream: the config has them, the flag path must not touch them.
	short := issueToken(t, "--config", cfg, "--token-ttl", "1h")
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0")
	if code, _ := r.get(t, "/v1/info", short); code != http.StatusOK {
		t.Errorf("minted token: %d", code)
	}
	other := apitest.Write(t, t.TempDir())
	foreign := issueToken(t, "--config", apiConfig(t, other, ""))
	if code, _ := r.get(t, "/v1/info", foreign); code != http.StatusUnauthorized {
		t.Errorf("token of another key: %d", code)
	}
}

// The log stream carries the lines the process writes to stdout and ends when the API shuts down.
func TestAPILogsStream(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	cfg := apiConfig(t, files, "")
	token := issueToken(t, "--config", cfg)
	r := startAPIRun(t, "--config", cfg, "--api-listen", "[::1]:0")

	req, err := http.NewRequest(http.MethodGet, r.base+"/v1/logs", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := apitest.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d, Content-Type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	r.stop()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("stream did not end cleanly: %v", err)
	}
	if !strings.Contains(string(b), "data: time=") || !strings.Contains(string(b), "msg=\"shutting down\"") {
		t.Errorf("stream = %q, want the stdout line shutting down", b)
	}
}

// flipEx is a stub exchanger. err is a transport failure; nil returns a matching NOERROR.
type flipEx struct {
	name string
	mu   sync.Mutex
	err  error
}

func (e *flipEx) String() string { return e.name }

func (e *flipEx) set(err error) {
	e.mu.Lock()
	e.err = err
	e.mu.Unlock()
}

func (e *flipEx) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	e.mu.Lock()
	err := e.err
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	r.SetReply(q)
	return r, nil
}

func statusChain(t *testing.T, srv *api.Server, token string) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://"+srv.Addr().String()+"/v1/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := apitest.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/status: %d %s", resp.StatusCode, body)
	}
	var st map[string]any
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("status: %v: %s", err, body)
	}
	ch, ok := st["chain"].(map[string]any)
	if !ok {
		t.Fatalf("chain = %v", st["chain"])
	}
	return ch
}

func TestAPIStatusChainDownSince(t *testing.T) {
	files := apitest.Write(t, t.TempDir())
	token, err := api.Mint(files.Key, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var logs syncBuf
	down := &net.OpError{Op: "dial", Net: "tcp6", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ENETUNREACH}}
	a := &flipEx{name: "udp://a", err: down}
	b := &flipEx{name: "udp://b", err: down}
	chain := upstream.NewChain(time.Second, slog.New(slog.NewTextHandler(&logs, nil)), a, b)
	q := new(dns.Msg)
	q.SetQuestion("example.test.", dns.TypeA)
	// 10 matches upstream.healthFailures (unexported).
	const failures = 10
	var failedWhileDown int
	for i := 0; i < failures; i++ {
		if _, err := chain.Exchange(context.Background(), q); err == nil {
			t.Fatalf("exchange %d: want the joined error", i)
		}
		if chain.Outage().State == "down" {
			failedWhileDown++
		}
	}
	if chain.Outage().State != "down" {
		t.Fatal("Outage().State is not down after 10 failures; 10 matches healthFailures")
	}
	srv, err := api.New(api.Options{
		Service: "circle6-dns64",
		Listen:  netip.MustParseAddrPort("[::1]:0"),
		TLSCert: files.TLSCert, TLSKey: files.TLSKey, JWTKey: files.JWTKey,
		Config: func() any { return map[string]any{} },
		Status: func() any { return map[string]any{"chain": chainStatus(chain)} },
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	ch := statusChain(t, srv, token)
	if ch["state"] != "down" || ch["cause"] != "no route" || ch["last_outage"] != nil {
		t.Fatalf("during outage chain = %v", ch)
	}
	ds, _ := ch["down_since"].(string)
	if _, err := time.Parse(time.RFC3339Nano, ds); err != nil || ds == "" {
		t.Fatalf("down_since = %v: %v", ch["down_since"], err)
	}
	b.set(nil)
	if _, err := chain.Exchange(context.Background(), q); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	ch = statusChain(t, srv, token)
	if ch["state"] != "up" || ch["down_since"] != nil {
		t.Fatalf("after recovery chain = %v", ch)
	}
	last, _ := ch["last_outage"].(map[string]any)
	if last == nil {
		t.Fatal("last_outage is null after recovery")
	}
	if last["cause"] != "no route" || last["failed_queries"] != float64(failedWhileDown) {
		t.Errorf("last_outage = %v, want cause no route and failed_queries %d", last, failedWhileDown)
	}
	if _, ok := last["duration_s"].(float64); !ok {
		t.Errorf("duration_s = %T %v, want a number", last["duration_s"], last["duration_s"])
	}
	if n := strings.Count(logs.String(), `msg="all down"`); n != 1 {
		t.Errorf("all down logged %d times: %s", n, logs.String())
	}
	if n := strings.Count(logs.String(), `msg="all up"`); n != 1 {
		t.Errorf("all up logged %d times: %s", n, logs.String())
	}
}
