// Package acme obtains dns64 DoT certificates with ACME HTTP-01 and serves them
// to later handshakes. It is dns64-only: the API keeps file certificates, and
// nat64 does not import this package. The CUE file is never written.
package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	xacme "golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// Config is the validated acme section plus the host whitelist.
type Config struct {
	Email     string
	Directory string
	Cache     string
	Listen    string
	Names     []string
}

// Manager is the process-wide certificate source for listeners with tls.acme.
// get is the handshake callback: Start sets it to autocert, tests set it and
// do not call Start.
type Manager struct {
	get func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	srv *http.Server
}

// GetCertificate is the tls.Config hook. server.Listen clones the config and
// keeps this func; it adds ALPN dot and the minimum version itself.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if m == nil || m.get == nil {
		return nil, errors.New("acme: no certificate source")
	}
	return m.get(hello)
}

// Close shuts the HTTP-01 challenge server. A nil server (a test stub) is fine.
func (m *Manager) Close() error {
	if m == nil || m.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return m.srv.Shutdown(ctx)
}

// Start creates the cache directory, listens for HTTP-01, and requests an
// ECDSA and an RSA certificate per name before returning. The caller defers Close. A failure
// here is fatal: the DNS listeners are not opened.
func Start(ctx context.Context, cfg Config) (*Manager, error) {
	names := whitelist(cfg.Names)
	if cfg.Email == "" || cfg.Cache == "" || cfg.Listen == "" || len(names) == 0 {
		return nil, errors.New("acme: email, cache, listen and at least one name are required")
	}
	if err := os.MkdirAll(cfg.Cache, 0o700); err != nil {
		return nil, fmt.Errorf("acme cache: %w", err)
	}
	// The directory holds the account key. 0700 even when the directory already existed.
	if err := os.Chmod(cfg.Cache, 0o700); err != nil {
		return nil, fmt.Errorf("acme cache: %w", err)
	}
	am := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.Cache),
		HostPolicy: autocert.HostWhitelist(names...),
		Email:      cfg.Email,
	}
	if cfg.Directory != "" && cfg.Directory != autocert.DefaultACMEDirectory {
		am.Client = &xacme.Client{DirectoryURL: cfg.Directory}
	}
	// HTTPHandler turns http-01 on. autocert still tries tls-alpn-01 first and
	// has no switch to skip it; this process never advertises acme-tls/1 (the
	// DoT listener's ALPN is dot), so that attempt cannot be answered here and
	// the library continues with http-01.
	srv, ln, err := ListenChallenge(cfg.Listen, am.HTTPHandler(http.HandlerFunc(notFound)))
	if err != nil {
		return nil, err
	}
	m := &Manager{get: am.GetCertificate, srv: srv}
	go func() { _ = srv.Serve(ln) }()
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			_ = m.Close()
			return nil, err
		}
		// autocert keys its cache on the hello's ECDSA support: one entry per key
		// type. Warm both, so no client's first handshake runs an order.
		for _, hello := range []*tls.ClientHelloInfo{ecdsaHello(name), rsaHello(name)} {
			got := make(chan error, 1)
			go func() {
				_, err := m.GetCertificate(hello)
				got <- err
			}()
			select {
			case <-ctx.Done():
				_ = m.Close()
				return nil, ctx.Err()
			case err := <-got:
				if err != nil {
					_ = m.Close()
					return nil, fmt.Errorf("acme obtain %s: %w", name, err)
				}
			}
		}
	}
	return m, nil
}

// ecdsaHello is the hello of a client that offers ECDSA: autocert then asks
// for the cache key `<name>`.
func ecdsaHello(name string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:       name,
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:  []tls.CurveID{tls.CurveP256},
	}
}

// rsaHello is a hello with no ECDSA support: autocert asks for `<name>+rsa`.
func rsaHello(name string) *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{ServerName: name}
}

func notFound(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "not found", http.StatusNotFound)
}

func whitelist(names []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

// ListenChallenge binds the HTTP-01 server on tcp6 and sets IPV6_V6ONLY.
// The socket is not an IPv4 listener. The caller serves srv on ln.
func ListenChallenge(addr string, handler http.Handler) (*http.Server, net.Listener, error) {
	var lc net.ListenConfig
	lc.Control = func(network, _ string, c syscall.RawConn) error {
		if network != "tcp6" {
			return fmt.Errorf("acme listen: %s is not tcp6", network)
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			// Before bind. Linux rejects IPV6_V6ONLY after listen.
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1)
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("set IPV6_V6ONLY: %w", sockErr)
		}
		return nil
	}
	ln, err := lc.Listen(context.Background(), "tcp6", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("acme listen %s: %w", addr, err)
	}
	if err := requireV6Only(ln); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
	}
	return srv, ln, nil
}

func requireV6Only(ln net.Listener) error {
	v, err := v6Only(ln)
	if err != nil {
		return err
	}
	if v != 1 {
		return fmt.Errorf("socket IPV6_V6ONLY is %d, want 1", v)
	}
	return nil
}

func v6Only(ln net.Listener) (int, error) {
	tcp, ok := ln.(*net.TCPListener)
	if !ok {
		return 0, fmt.Errorf("acme listen: %T is not a TCP listener", ln)
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("acme listen: %w", err)
	}
	var v int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		v, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
	}); err != nil {
		return 0, fmt.Errorf("acme listen: %w", err)
	}
	if sockErr != nil {
		return 0, fmt.Errorf("get IPV6_V6ONLY: %w", sockErr)
	}
	return v, nil
}
