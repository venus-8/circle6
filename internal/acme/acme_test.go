package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/server"
	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

func TestListenChallengeIPv6Only(t *testing.T) {
	hit := make(chan struct{}, 1)
	srv, ln, err := ListenChallenge("[::1]:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	v, err := v6Only(ln)
	if err != nil {
		t.Fatal(err)
	}
	if v != 1 {
		t.Fatalf("IPV6_V6ONLY = %d, want 1", v)
	}
	ip := ln.Addr().(*net.TCPAddr).IP
	if ip.To4() != nil {
		t.Fatalf("listener IP %v is IPv4", ip)
	}

	resp, err := http.Get("http://" + ln.Addr().String() + "/probe")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	select {
	case <-hit:
	case <-time.After(2 * time.Second):
		t.Fatal("challenge listener accepted no request")
	}
}

func TestGetCertificateServesDoT(t *testing.T) {
	leaf := testLeaf(t, "dns.example")
	var gotName string
	mgr := &Manager{get: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		gotName = hello.ServerName
		return leaf, nil
	}}
	s, err := server.Listen([]server.Bind{{
		Addr: netip.MustParseAddrPort("[::1]:0"),
		Res:  emptyResolver{},
		TLS:  &tls.Config{GetCertificate: mgr.GetCertificate},
	}}, false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		<-done
	})

	conn, err := tls.Dial("tcp6", s.Addrs()[0].String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // generated in-test cert; the assertion is the leaf bytes
		ServerName:         "dns.example",
		NextProtos:         []string{"dot"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != "dot" {
		t.Errorf("ALPN = %q, want dot", state.NegotiatedProtocol)
	}
	if len(state.PeerCertificates) != 1 || !bytes.Equal(state.PeerCertificates[0].Raw, leaf.Certificate[0]) {
		t.Errorf("peer cert = %v, want the stub leaf", state.PeerCertificates)
	}
	if gotName != "dns.example" {
		t.Errorf("ServerName = %q", gotName)
	}
}

func testLeaf(t *testing.T, name string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type emptyResolver struct{}

func (emptyResolver) Resolve(context.Context, *dns.Msg) (*dns.Msg, bool, error) {
	return new(dns.Msg), false, nil
}
