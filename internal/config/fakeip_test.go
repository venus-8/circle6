package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeMaterial(t *testing.T) (jwtPath, caPath string) {
	t.Helper()
	dir := t.TempDir()
	jwtPath = filepath.Join(dir, "jwt.key")
	if err := os.WriteFile(jwtPath, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		IPAddresses:           []net.IP{net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return jwtPath, caPath
}

func fakeSrc(prefix, ttl, apiURL, ca, jwt string) string {
	ttlLine := ""
	if ttl != "" {
		ttlLine = "\t\tttl: " + ttl + "\n"
	}
	return "upstreams: [{address: \"2001:db8::53\"}]\n" +
		"dns64: {\n\tfakeip: {\n\t\tprefix: " + prefix + "\n" + ttlLine +
		"\t\tnat64: {api: " + apiURL + ", ca: " + ca + "}\n\t}\n}\n" +
		"api: {jwt_key: " + jwt + "}\n"
}

func TestFakeIPAbsentIsOff(t *testing.T) {
	c, err := Parse("t.cue", []byte("upstreams: [{address: \"2001:db8::53\"}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.FakeIP != nil {
		t.Fatalf("absent block decoded as %#v", c.DNS64.FakeIP)
	}
	rt := mustValidate(t, c)
	if rt.FakeIP != nil {
		t.Fatalf("runtime %#v", rt.FakeIP)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fakeip") {
		t.Fatalf("config JSON has fakeip: %s", b)
	}
}

func TestFakeIPDefaultsAndView(t *testing.T) {
	jwt, ca := fakeMaterial(t)
	src := fakeSrc(`"2001:db8:f::/64"`, "", `"https://[2001:0db8:0000::0064]:8443/"`, quote(ca), quote(jwt))
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.FakeIP == nil || c.DNS64.FakeIP.TTL != "10m" || c.DNS64.FakeIP.Prefix != "2001:db8:f::/64" || c.DNS64.FakeIP.DualStack {
		t.Fatalf("decoded %#v", c.DNS64.FakeIP)
	}
	rt := mustValidate(t, c)
	if rt.FakeIP == nil || rt.FakeIP.Prefix != netip.MustParsePrefix("2001:db8:f::/64") || rt.FakeIP.TTL != 10*time.Minute || rt.FakeIP.DualStack {
		t.Fatalf("runtime %#v", rt.FakeIP)
	}
	if rt.FakeIP.API != "https://[2001:db8::64]:8443" || rt.FakeIP.CA != ca || rt.FakeIP.Roots == nil {
		t.Fatalf("api %q ca %q roots %v", rt.FakeIP.API, rt.FakeIP.CA, rt.FakeIP.Roots != nil)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"fakeip"`, `"prefix":"2001:db8:f::/64"`, `"ttl":"10m"`, `"dual_stack":false`, `"api":"https://[2001:0db8:0000::0064]:8443/"`, ca} {
		if !strings.Contains(s, want) {
			t.Errorf("JSON missing %s in %s", want, s)
		}
	}
	if strings.Contains(s, "BEGIN CERTIFICATE") || strings.Contains(s, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("secret bytes in config JSON: %s", s)
	}
}

func TestFakeIPExampleLoads(t *testing.T) {
	c, err := Load("../../examples/fakeip-dns64.cue")
	if err != nil {
		t.Fatal(err)
	}
	f := c.DNS64.FakeIP
	if f == nil || f.Prefix != "2001:db8:f::/64" || f.TTL != "10m" || !f.DualStack || f.NAT64.API != "https://[2001:db8::64]:8443" || f.NAT64.CA != "nat64-ca.pem" {
		t.Fatalf("example %#v", f)
	}
	if !c.DNS64.IgnoreNative {
		t.Fatal("example leaves ignore_native off")
	}
}

func TestFakeIPRejects(t *testing.T) {
	jwt, ca := fakeMaterial(t)
	okAPI := `"https://[2001:db8::64]:8443"`
	okPrefix := `"2001:db8:f::/64"`
	valid := func(prefix, ttl, apiURL, caPath, jwtPath string) string {
		return fakeSrc(prefix, ttl, apiURL, caPath, jwtPath)
	}
	rejects := []struct {
		name string
		src  string
		want string
	}{
		{"short", valid(`"2001:db8::/63"`, `"10m"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.prefix"},
		{"long", valid(`"2001:db8::/121"`, `"10m"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.prefix"},
		{"dns64", valid(`"2001:db8::/32"`, `"10m"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.prefix"},
		{"host", valid(`"2001:db8:f::1/64"`, `"10m"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.prefix"},
		{"v4", valid(`"192.0.2.0/24"`, `"10m"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.prefix"},
		{"mapped", valid(`"::ffff:192.0.2.0/96"`, `"10m"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.prefix"},
		{"http", valid(okPrefix, `"10m"`, `"http://[2001:db8::64]:8443"`, quote(ca), quote(jwt)), "dns64.fakeip.nat64.api"},
		{"name", valid(okPrefix, `"10m"`, `"https://example.test:443"`, quote(ca), quote(jwt)), "dns64.fakeip.nat64.api"},
		{"noport", valid(okPrefix, `"10m"`, `"https://[2001:db8::64]"`, quote(ca), quote(jwt)), "dns64.fakeip.nat64.api"},
		{"path", valid(okPrefix, `"10m"`, `"https://[2001:db8::64]:8443/v1"`, quote(ca), quote(jwt)), "dns64.fakeip.nat64.api"},
		{"user", valid(okPrefix, `"10m"`, `"https://u@[2001:db8::64]:8443"`, quote(ca), quote(jwt)), "dns64.fakeip.nat64.api"},
		{"query", valid(okPrefix, `"10m"`, `"https://[2001:db8::64]:8443?x=1"`, quote(ca), quote(jwt)), "dns64.fakeip.nat64.api"},
		{"zone", valid(okPrefix, `"10m"`, `"https://[fe80::1%25lo0]:8443"`, quote(ca), quote(jwt)), "dns64.fakeip.nat64.api"},
		{"ttl", valid(okPrefix, `"soon"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.ttl"},
		{"zero", valid(okPrefix, `"0s"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.ttl"},
		{"neg", valid(okPrefix, `"-1s"`, okAPI, quote(ca), quote(jwt)), "dns64.fakeip.ttl"},
		{"nojwt", valid(okPrefix, `"10m"`, okAPI, quote(ca), `""`), "api.jwt_key: required with dns64.fakeip"},
		{"nocert", valid(okPrefix, `"10m"`, okAPI, `""`, quote(jwt)), "dns64.fakeip.nat64.ca"},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t.cue", []byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate err %v, want %q", err, tc.want)
			}
		})
	}

	short := filepath.Join(t.TempDir(), "short.key")
	if err := os.WriteFile(short, []byte("0123456789abcdef0123456789abcde"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Parse("t.cue", []byte(valid(okPrefix, `"10m"`, okAPI, quote(ca), quote(short))))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Validate()
	if err == nil || !strings.Contains(err.Error(), "need at least 32") {
		t.Fatalf("short key: %v", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Parse("t.cue", []byte(valid(okPrefix, `"10m"`, okAPI, quote(bad), quote(jwt))))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Validate()
	if err == nil || !strings.Contains(err.Error(), "dns64.fakeip.nat64.ca") {
		t.Fatalf("bad pem: %v", err)
	}

	missing := filepath.Join(t.TempDir(), "missing.pem")
	c, err = Parse("t.cue", []byte(valid(okPrefix, `"10m"`, okAPI, quote(missing), quote(jwt))))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Validate()
	if err == nil || !strings.Contains(err.Error(), "dns64.fakeip.nat64.ca") {
		t.Fatalf("missing ca: %v", err)
	}

	if _, err := Parse("t.cue", []byte("upstreams: [{address: \"2001:db8::53\"}]\ndns64: {fakeip: {prefix: \"2001:db8:f::/64\"}}\n")); err == nil {
		t.Fatal("schema accepted fakeip without nat64")
	}
	if _, err := Parse("t.cue", []byte("upstreams: [{address: \"2001:db8::53\"}]\ndns64: {fakeip: {prefix: \"2001:db8:f::/64\", ttl: \"10m\", nat64: {api: \"https://[2001:db8::64]:8443\", ca: \"c.pem\"}, extra: 1}}\n")); err == nil {
		t.Fatal("schema accepted an unknown fakeip field")
	}
	if _, err := Parse("t.cue", []byte("upstreams: [{address: \"2001:db8::53\"}]\nlisten: [{address: \"::1\", port: 5300, dns64: {fakeip: {prefix: \"2001:db8:f::/64\"}}}]\n")); err == nil {
		t.Fatal("schema accepted fakeip on a listener")
	}
}

func TestFakeIPDualStack(t *testing.T) {
	jwt, ca := fakeMaterial(t)
	src := fakeSrc(`"2001:db8:f::/64"`, `"10m"`, `"https://[2001:db8::64]:8443"`, quote(ca), quote(jwt))
	src = strings.Replace(src, "prefix:", "dual_stack: true\n\t\tprefix:", 1)
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.FakeIP == nil || !c.DNS64.FakeIP.DualStack {
		t.Fatalf("decoded %#v", c.DNS64.FakeIP)
	}
	rt := mustValidate(t, c)
	if rt.FakeIP == nil || !rt.FakeIP.DualStack {
		t.Fatalf("runtime %#v", rt.FakeIP)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"dual_stack":true`) {
		t.Fatalf("config JSON %s", b)
	}
	for _, bad := range []string{"dual_stack: \"yes\"", "dual_stack: 1"} {
		rej := strings.Replace(src, "dual_stack: true", bad, 1)
		if _, err := Parse("t.cue", []byte(rej)); err == nil {
			t.Fatalf("schema accepted %s", bad)
		}
	}
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
