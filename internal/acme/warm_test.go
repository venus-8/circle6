package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// seed writes one autocert DirCache entry: private key PEM, then the certificate.
func seed(t *testing.T, dir, file, name string, key crypto.Signer) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		b, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		_ = pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
	case *rsa.PrivateKey:
		_ = pem.Encode(&buf, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	}
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, file), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func ecdsaKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// startSeeded runs Start over a cache holding the given entries. The CA
// directory is an unreachable loopback port: any order fails fast.
func startSeeded(t *testing.T, entries map[string]crypto.Signer) (*Manager, error) {
	t.Helper()
	dir := t.TempDir()
	for file, key := range entries {
		seed(t, dir, file, "dns.example", key)
	}
	m, err := Start(context.Background(), Config{
		Email: "a@example.com", Directory: "https://[::1]:1/directory",
		Cache: dir, Listen: "[::1]:0", Names: []string{"dns.example"},
	})
	if m != nil {
		t.Cleanup(func() { _ = m.Close() })
	}
	return m, err
}

// A modern DoT client offers ECDSA; autocert keys its cache on that.
func clientECDSAHello() *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:       "dns.example",
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		SupportedCurves:  []tls.CurveID{tls.CurveP256},
	}
}

func TestStartWarmsECDSACertificate(t *testing.T) {
	_, err := startSeeded(t, map[string]crypto.Signer{
		"dns.example":     ecdsaKey(t),
		"dns.example+rsa": rsaKey(t),
	})
	if err != nil {
		t.Fatalf("Start with cached ECDSA and RSA certificates must not order again: %v", err)
	}
}

// The warm-up really asks for both entries: a cache holding only one of them
// is not enough while the CA is unreachable.
func TestStartNeedsECDSACertificate(t *testing.T) {
	if _, err := startSeeded(t, map[string]crypto.Signer{"dns.example+rsa": rsaKey(t)}); err == nil {
		t.Fatal("Start succeeded without a cached ECDSA certificate and an unreachable CA")
	}
}

func TestStartNeedsRSACertificate(t *testing.T) {
	if _, err := startSeeded(t, map[string]crypto.Signer{"dns.example": ecdsaKey(t)}); err == nil {
		t.Fatal("Start succeeded without a cached RSA certificate and an unreachable CA")
	}
}

func TestGetCertificateAfterStartNeedsNoOrder(t *testing.T) {
	m, err := startSeeded(t, map[string]crypto.Signer{
		"dns.example":     ecdsaKey(t),
		"dns.example+rsa": rsaKey(t),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	for name, hello := range map[string]*tls.ClientHelloInfo{
		"ecdsa": clientECDSAHello(),
		"rsa":   {ServerName: "dns.example"},
	} {
		cert, err := m.GetCertificate(hello)
		if err != nil {
			t.Fatalf("%s handshake after Start ordered or failed: %v", name, err)
		}
		if cert == nil || len(cert.Certificate) == 0 {
			t.Fatalf("%s handshake got no certificate", name)
		}
	}
}
