// Package api is circle6-dns64's read-only HTTPS API: a TLS 1.3 listener on one IPv6
// address, a Bearer JWT check on every route, and /v1 endpoints registered by name. It imports no
// dns64 or nat64 internals: config and status come from providers the main passes in.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/version"
)

const (
	// Issuer is the required `iss` claim.
	Issuer = "circle6"
	// Subject is the `sub` claim of minted tokens.
	Subject = "app"
	// DefaultTokenTTL is the --token-ttl default.
	DefaultTokenTTL = 8760 * time.Hour
	// MinKeyBytes is the shortest accepted HS256 key.
	MinKeyBytes = 32

	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	prefix            = "/v1/"
)

// connCtxKey is the context key of the accepted connection. New stores it and does not
// enable TCP keepalive; a handler that needs keepalive sets it on this conn only.
type connCtxKey struct{}

// Conn returns the accepted connection for this request, or nil when the request did not
// come through Server.
func Conn(ctx context.Context) net.Conn {
	c, _ := ctx.Value(connCtxKey{}).(net.Conn)
	return c
}

// Options configure New. Config and Status return the JSON-encodable trees of /v1/config and /v1/status.
type Options struct {
	Service string // circle6-dns64
	Listen  netip.AddrPort
	TLSCert string
	TLSKey  string
	JWTKey  string
	Config  func() any
	Status  func() any
	Started time.Time // zero: now
}

// Server is the API: bound at New, serving after Serve.
type Server struct {
	opts    Options
	key     []byte
	certSum string
	ln      net.Listener
	http    *http.Server

	mu       sync.RWMutex
	handlers map[string]http.Handler
}

// LoadKey reads a JWT key file: trailing whitespace trimmed, at least MinKeyBytes bytes.
func LoadKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("api.jwt_key: %w", err)
	}
	b = bytes.TrimRight(b, " \t\r\n")
	if len(b) < MinKeyBytes {
		return nil, fmt.Errorf("api.jwt_key: key is %d bytes after trimming, need at least %d", len(b), MinKeyBytes)
	}
	return b, nil
}

// Mint returns an HS256 token: iss=circle6, sub=app, iat=now, exp=now+ttl.
func Mint(key []byte, ttl time.Duration, now time.Time) (string, error) {
	if ttl <= 0 {
		return "", errors.New("--token-ttl must be positive")
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Issuer:    Issuer,
		Subject:   Subject,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
	}).SignedString(key)
}

// IssueToken is --issue-token: it mints a token signed with api.jwt_key of the config file. It reads
// nothing else of the config, so it needs no listen address, upstream or root.
func IssueToken(configPath string, ttl time.Duration, now time.Time) (string, error) {
	if configPath == "" {
		return "", errors.New("--issue-token needs --config with api.jwt_key")
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return "", err
	}
	if cfg.API.JWTKey == "" {
		return "", errors.New("api.jwt_key: required for --issue-token")
	}
	key, err := LoadKey(cfg.API.JWTKey)
	if err != nil {
		return "", err
	}
	return Mint(key, ttl, now)
}

// New loads the key and the certificate and binds the listener (tcp6); a failure leaves nothing open.
// It registers info, config and status. Register further endpoints with Handle before Serve.
func New(o Options) (*Server, error) {
	key, err := LoadKey(o.JWTKey)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(o.TLSCert, o.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("api.tls_cert/api.tls_key: %w", err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	ln, err := net.Listen("tcp6", o.Listen.String())
	if err != nil {
		return nil, fmt.Errorf("--api-listen: %w", err)
	}
	if o.Started.IsZero() {
		o.Started = time.Now()
	}
	s := &Server{opts: o, key: key, certSum: hex.EncodeToString(sum[:]), ln: ln, handlers: map[string]http.Handler{}}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connCtxKey{}, c)
		},
	}
	s.Handle("info", http.HandlerFunc(s.info))
	s.Handle("config", provider(o.Config))
	s.Handle("status", provider(o.Status))
	return s, nil
}

// Addr is the bound address.
func (s *Server) Addr() netip.AddrPort { return s.ln.Addr().(*net.TCPAddr).AddrPort() }

// CertSHA256 is the lowercase hex SHA-256 of the leaf certificate's DER, no colons.
func (s *Server) CertSHA256() string { return s.certSum }

// Handle registers /v1/<name> and lists name in info.endpoints. The route is behind the JWT check
// and GET only (RuntimeName also takes PUT); call it before Serve.
func (s *Server) Handle(name string, h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[name] = h
}

// OnShutdown registers fn to run when Shutdown begins. dns64 uses it to close the capture
// hub without this package importing capture.
func (s *Server) OnShutdown(fn func()) {
	s.http.RegisterOnShutdown(fn)
}

// Serve serves until Shutdown or Close; it returns nil then.
func (s *Server) Serve() error {
	if err := s.http.ServeTLS(s.ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Shutdown stops accepting and waits for requests in flight until ctx is done.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.http.Shutdown(ctx)
	_ = s.ln.Close()
	return err
}

// Close closes the listener and every connection; safe after Shutdown and when Serve never ran.
func (s *Server) Close() error {
	err := s.http.Close()
	if e := s.ln.Close(); err == nil && !errors.Is(e, net.ErrClosed) {
		err = e
	}
	return err
}

// ServeHTTP checks the token on every request, then routes: unknown path 404, non-GET 405 (runtime also
// takes PUT; /v1/lists/<name> takes PUT and DELETE only).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if msg := s.authorize(r); msg != "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, msg)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, prefix)
	name, item, hasItem := strings.Cut(rest, "/")
	s.mu.RLock()
	h := s.handlers[name]
	s.mu.RUnlock()
	if !ok || h == nil || (hasItem && (name != ListsName || item == "")) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	allow := http.MethodGet
	switch {
	case name == RuntimeName:
		allow = "GET, PUT"
	case hasItem: // /v1/lists/...
		if allow, ok = listAllow(item); !ok {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
	}
	if !slices.Contains(strings.Split(allow, ", "), r.Method) {
		w.Header().Set("Allow", allow)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	h.ServeHTTP(w, r)
}

// authorize returns "" for a valid token, else the error message for the 401 body.
func (s *Server) authorize(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "missing token"
	}
	scheme, tok, found := strings.Cut(h, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(tok) == "" {
		return "invalid token"
	}
	_, err := jwt.Parse(strings.TrimSpace(tok), func(*jwt.Token) (any, error) { return s.key, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuer(Issuer))
	if err != nil {
		return "invalid token"
	}
	return ""
}

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	names := make([]string, 0, len(s.handlers))
	for n := range s.handlers {
		names = append(names, n)
	}
	s.mu.RUnlock()
	sort.Strings(names)
	writeJSON(w, http.StatusOK, map[string]any{
		"service":    s.opts.Service,
		"version":    version.Version,
		"build":      version.Build,
		"commit":     version.Commit,
		"ref":        version.Ref,
		"built_at":   version.BuiltAt,
		"go":         version.GoVersion(),
		"started_at": s.opts.Started.UTC().Format(time.RFC3339),
		"endpoints":  names,
	})
}

// provider serves the value fn returns as JSON.
func provider(fn func() any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, fn())
	})
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// writeJSON encodes before writing, so an encoding failure is a clean 500.
func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code, b = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(b, '\n'))
}
