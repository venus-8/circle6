package api

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/venus-8/circle6/internal/nat64/api/apitest"
	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

// fixture is a running server on [::1]:0 with generated cert and key files.
type fixture struct {
	srv     *Server
	key     []byte
	keyPath string
	cert    string
	certKey string
	url     string
	client  *http.Client
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	files := apitest.Write(t, dir)
	f := &fixture{cert: files.TLSCert, certKey: files.TLSKey, keyPath: files.JWTKey, key: files.Key}
	srv, err := New(Options{
		Service: "circle6-test",
		Listen:  netip.MustParseAddrPort("[::1]:0"),
		TLSCert: f.cert, TLSKey: f.certKey, JWTKey: f.keyPath,
		Config:  func() any { return map[string]any{"a": 1} },
		Status:  func() any { return map[string]any{"b": 2} },
		Started: time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = srv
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
	f.url = "https://" + srv.Addr().String()
	f.client = apitest.Client()
	return f
}

func (f *fixture) get(t *testing.T, method, path, authz string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, f.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, b
}

func (f *fixture) token(t *testing.T) string {
	t.Helper()
	tok, err := Mint(f.key, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func sign(t *testing.T, method jwt.SigningMethod, key any, claims jwt.MapClaims) string {
	t.Helper()
	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRejectedTokens(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	good := func() jwt.MapClaims {
		return jwt.MapClaims{"iss": "circle6", "sub": "app", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	}
	with := func(k string, v any) jwt.MapClaims {
		c := good()
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	other := []byte(strings.Repeat("x", 40))
	cases := []struct{ name, authz, msg string }{
		{"no header", "", "missing token"},
		{"malformed", "Bearer not.a.jwt", "invalid token"},
		{"not bearer", "Basic abc", "invalid token"},
		{"empty bearer", "Bearer ", "invalid token"},
		{"wrong signature", "Bearer " + sign(t, jwt.SigningMethodHS256, other, good()), "invalid token"},
		{"alg none", "Bearer " + sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, good()), "invalid token"},
		{"hs384", "Bearer " + sign(t, jwt.SigningMethodHS384, f.key, good()), "invalid token"},
		{"expired", "Bearer " + sign(t, jwt.SigningMethodHS256, f.key, with("exp", now.Add(-time.Hour).Unix())), "invalid token"},
		{"missing exp", "Bearer " + sign(t, jwt.SigningMethodHS256, f.key, with("exp", nil)), "invalid token"},
		{"wrong iss", "Bearer " + sign(t, jwt.SigningMethodHS256, f.key, with("iss", "someone")), "invalid token"},
		{"missing iss", "Bearer " + sign(t, jwt.SigningMethodHS256, f.key, with("iss", nil)), "invalid token"},
	}
	for _, c := range cases {
		resp, body := f.get(t, http.MethodGet, "/v1/info", c.authz)
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: status %d, WWW-Authenticate %q", c.name, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
		var e map[string]string
		if err := json.Unmarshal(body, &e); err != nil || e["error"] != c.msg {
			t.Errorf("%s: body %q, want error %q", c.name, body, c.msg)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s: Content-Type %q", c.name, ct)
		}
	}
	// Every route is behind the check, unknown paths included.
	if resp, _ := f.get(t, http.MethodGet, "/v1/nothing", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated unknown path: %d", resp.StatusCode)
	}
}

func TestInfo(t *testing.T) {
	f := newFixture(t)
	resp, body := f.get(t, http.MethodGet, "/v1/info", "Bearer "+f.token(t))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, Content-Type %q, body %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	var info map[string]any
	if err := json.Unmarshal(body, &info); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"service", "version", "build", "commit", "ref", "built_at", "go", "started_at", "endpoints"} {
		if _, ok := info[k]; !ok {
			t.Errorf("info lacks %q: %s", k, body)
		}
	}
	if info["service"] != "circle6-test" || info["started_at"] != "2026-11-14T10:00:00Z" {
		t.Errorf("service/started_at: %s", body)
	}
	if got := toStrings(info["endpoints"]); strings.Join(got, ",") != "config,info,status" {
		t.Errorf("endpoints = %v", got)
	}

	f.srv.Handle("logs", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) }))
	_, body = f.get(t, http.MethodGet, "/v1/info", "Bearer "+f.token(t))
	if err := json.Unmarshal(body, &info); err != nil {
		t.Fatal(err)
	}
	if got := toStrings(info["endpoints"]); strings.Join(got, ",") != "config,info,logs,status" {
		t.Errorf("endpoints after Handle = %v", got)
	}
	if resp, _ := f.get(t, http.MethodGet, "/v1/logs", "Bearer "+f.token(t)); resp.StatusCode != http.StatusOK {
		t.Errorf("registered endpoint: %d", resp.StatusCode)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

func TestConfigAndStatusProviders(t *testing.T) {
	f := newFixture(t)
	for path, want := range map[string]string{"/v1/config": `{"a":1}`, "/v1/status": `{"b":2}`} {
		resp, body := f.get(t, http.MethodGet, path, "Bearer "+f.token(t))
		if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != want {
			t.Errorf("%s: %d %q, want %s", path, resp.StatusCode, body, want)
		}
	}
}

func TestMetricsHandler(t *testing.T) {
	f := newFixture(t)
	f.srv.Handle("metrics", Metrics(func() []Metric {
		return []Metric{
			{Name: "queries", Value: 3, Type: MetricCounter},
			{Name: "cache_hit_share", Value: 0.5, Type: MetricRatio},
			{Name: "upstreams_up", Value: 1, Type: MetricGauge},
		}
	}))
	auth := "Bearer " + f.token(t)
	resp, body := f.get(t, http.MethodGet, "/v1/metrics", auth)
	want := `{"metrics":[{"name":"queries","value":3,"type":"counter"},{"name":"cache_hit_share","value":0.5,"type":"ratio"},{"name":"upstreams_up","value":1,"type":"gauge"}]}`
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != want {
		t.Errorf("metrics: %d %s, want %s", resp.StatusCode, body, want)
	}
	if resp, _ := f.get(t, http.MethodGet, "/v1/metrics", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
	if resp, _ := f.get(t, http.MethodPost, "/v1/metrics", auth); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}

func TestNotFoundAndMethodNotAllowed(t *testing.T) {
	f := newFixture(t)
	auth := "Bearer " + f.token(t)
	for _, p := range []string{"/", "/v1/", "/v1/nothing", "/v2/info", "/v1/info/x"} {
		resp, body := f.get(t, http.MethodGet, p, auth)
		if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), `"error"`) {
			t.Errorf("GET %s: %d %q", p, resp.StatusCode, body)
		}
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		resp, body := f.get(t, m, "/v1/info", auth)
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET" || !strings.Contains(string(body), `"error"`) {
			t.Errorf("%s: %d allow=%q body=%q", m, resp.StatusCode, resp.Header.Get("Allow"), body)
		}
	}
}

func TestTLS12IsRefused(t *testing.T) {
	f := newFixture(t)
	conn, err := tls.Dial("tcp6", f.srv.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // generated in-test cert
		MaxVersion:         tls.VersionTLS12,
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("TLS 1.2 handshake succeeded")
	}
	conn, err = tls.Dial("tcp6", f.srv.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // generated in-test cert
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

func TestCertSHA256(t *testing.T) {
	f := newFixture(t)
	conn, err := tls.Dial("tcp6", f.srv.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // generated in-test cert
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	if got := f.srv.CertSHA256(); got != hex.EncodeToString(sum[:]) || strings.ContainsAny(got, ":ABCDEF") {
		t.Errorf("CertSHA256 = %q, want lowercase hex of %x", got, sum)
	}
}

func TestLoadKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key32 := strings.Repeat("k", 32)
	if k, err := LoadKey(write("ok", key32+" \n\t\r\n")); err != nil || string(k) != key32 {
		t.Errorf("trimmed key = %q, %v", k, err)
	}
	if _, err := LoadKey(write("short", strings.Repeat("k", 31)+"\n")); err == nil || !strings.Contains(err.Error(), "api.jwt_key") {
		t.Errorf("31 bytes: %v", err)
	}
	if _, err := LoadKey(write("padded", strings.Repeat("k", 20)+strings.Repeat("\n", 20))); err == nil {
		t.Error("whitespace must not count toward the length")
	}
	if _, err := LoadKey(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "api.jwt_key") {
		t.Errorf("missing file: %v", err)
	}
}

func TestMintClaims(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	now := time.Unix(1_800_000_000, 0)
	s, err := Mint(key, 2*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	var c jwt.RegisteredClaims
	tok, err := jwt.ParseWithClaims(s, &c, func(*jwt.Token) (any, error) { return key, nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || !tok.Valid {
		t.Fatal(err)
	}
	if c.Issuer != "circle6" || c.Subject != "app" || c.IssuedAt.Unix() != now.Unix() || c.ExpiresAt.Unix() != now.Add(2*time.Hour).Unix() {
		t.Errorf("claims = %+v", c)
	}
	if _, err := Mint(key, 0, now); err == nil {
		t.Error("zero ttl accepted")
	}
}

func TestNewErrors(t *testing.T) {
	dir := t.TempDir()
	files := apitest.Write(t, dir)
	cert, certKey := files.TLSCert, files.TLSKey
	ok := Options{Listen: netip.MustParseAddrPort("[::1]:0"), TLSCert: cert, TLSKey: certKey, JWTKey: files.JWTKey}
	short := filepath.Join(dir, "short.key")
	if err := os.WriteFile(short, []byte("tiny"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mod  func(*Options)
		want string
	}{
		{"short key", func(o *Options) { o.JWTKey = short }, "api.jwt_key"},
		{"missing key", func(o *Options) { o.JWTKey = filepath.Join(dir, "none") }, "api.jwt_key"},
		{"missing cert", func(o *Options) { o.TLSCert = filepath.Join(dir, "none") }, "api.tls_cert"},
		{"cert and key swapped", func(o *Options) { o.TLSCert, o.TLSKey = certKey, cert }, "api.tls_cert"},
	} {
		o := ok
		c.mod(&o)
		if s, err := New(o); err == nil || !strings.Contains(err.Error(), c.want) {
			if s != nil {
				_ = s.Close()
			}
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	first, err := New(ok)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	busy := ok
	busy.Listen = first.Addr()
	if s, err := New(busy); err == nil || !strings.Contains(err.Error(), "--api-listen") {
		if s != nil {
			_ = s.Close()
		}
		t.Errorf("bind error: %v", err)
	}
}
