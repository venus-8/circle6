// Package apitest generates API fixtures for tests: a self-signed ECDSA P-256 certificate, its key
// and a random JWT key, written to a test directory. Test-only; nothing here touches the network.
package apitest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Files holds the paths of the generated files and the JWT key's content.
type Files struct {
	TLSCert string
	TLSKey  string
	JWTKey  string
	Key     []byte // JWT key content, as the server trims it
}

// Write generates the three files into dir. The JWT key file ends with a newline and a space, which
// the server trims.
func Write(t testing.TB, dir string) Files {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "circle6"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 48)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	f := Files{
		TLSCert: filepath.Join(dir, "api.crt"),
		TLSKey:  filepath.Join(dir, "api.key"),
		JWTKey:  filepath.Join(dir, "api-jwt.key"),
		Key:     []byte(hex.EncodeToString(raw)),
	}
	for path, content := range map[string][]byte{
		f.TLSCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		f.TLSKey:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		f.JWTKey:  append(append([]byte(nil), f.Key...), '\n', ' '),
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// Client is an HTTPS client that skips verification: the certificate is generated in the test and
// nothing public is reachable from it.
func Client() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // generated in-test cert
	}}
}
