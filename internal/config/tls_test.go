package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/venus-8/circle6/internal/api/apitest"
)

func tlsListenRuntime(t *testing.T, tlsObj string, extra string) (*Runtime, error) {
	t.Helper()
	src := fmt.Sprintf("listen: [{address: \"::1\", %s%s}]\nupstreams: [{address: \"2001:db8::53\"}]\n", extra, tlsObj)
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		return nil, err
	}
	return c.Validate()
}

func TestListenTLSAccepted(t *testing.T) {
	f := apitest.Write(t, t.TempDir())
	rt, err := tlsListenRuntime(t, fmt.Sprintf("tls: {cert: %q, key: %q, name: \"DNS.Example\"}", f.TLSCert, f.TLSKey), "")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	l := rt.Listen[0]
	if l.Addr != netip.MustParseAddrPort("[::1]:853") {
		t.Errorf("addr = %v, want port 853 default", l.Addr)
	}
	if l.TLS == nil || l.TLS.Name != "dns.example." || !l.TLS.DDR || l.TLS.Config == nil || len(l.TLS.Config.Certificates) != 1 {
		t.Errorf("tls = %+v", l.TLS)
	}
}

func TestListenTLSExplicitPortAndDDROff(t *testing.T) {
	f := apitest.Write(t, t.TempDir())
	rt, err := tlsListenRuntime(t, fmt.Sprintf("tls: {cert: %q, key: %q, name: \"dns.example\", ddr: false}", f.TLSCert, f.TLSKey), "port: 8853, ")
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if rt.Listen[0].Addr.Port() != 8853 || rt.Listen[0].TLS.DDR {
		t.Errorf("listener = %+v", rt.Listen[0])
	}
}

func TestListenTLSRejected(t *testing.T) {
	f := apitest.Write(t, t.TempDir())
	garbage := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(garbage, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := apitest.Write(t, t.TempDir())
	tests := []struct {
		name, tls, want string
	}{
		{"missing cert", fmt.Sprintf("tls: {key: %q, name: \"dns.example\"}", f.TLSKey), "tls"},
		{"missing key", fmt.Sprintf("tls: {cert: %q, name: \"dns.example\"}", f.TLSCert), "tls"},
		{"missing name", fmt.Sprintf("tls: {cert: %q, key: %q}", f.TLSCert, f.TLSKey), "tls"},
		{"empty name", fmt.Sprintf("tls: {cert: %q, key: %q, name: \"\"}", f.TLSCert, f.TLSKey), "listen[0].tls.name"},
		{"bad name", fmt.Sprintf("tls: {cert: %q, key: %q, name: \"bad name!\"}", f.TLSCert, f.TLSKey), "listen[0].tls.name"},
		{"root name", fmt.Sprintf("tls: {cert: %q, key: %q, name: \".\"}", f.TLSCert, f.TLSKey), "listen[0].tls.name"},
		{"garbage pair", fmt.Sprintf("tls: {cert: %q, key: %q, name: \"dns.example\"}", garbage, garbage), "listen[0].tls"},
		{"mismatched pair", fmt.Sprintf("tls: {cert: %q, key: %q, name: \"dns.example\"}", f.TLSCert, other.TLSKey), "listen[0].tls"},
		{"missing file", "tls: {cert: \"/nonexistent/c.pem\", key: \"/nonexistent/k.pem\", name: \"dns.example\"}", "listen[0].tls"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tlsListenRuntime(t, tt.tls, "")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to name %q", err, tt.want)
			}
		})
	}
}

func TestListenTLSIPv4Rejected(t *testing.T) {
	f := apitest.Write(t, t.TempDir())
	src := fmt.Sprintf("listen: [{address: \"127.0.0.1\", tls: {cert: %q, key: %q, name: \"dns.example\"}}]\nupstreams: [{address: \"2001:db8::53\"}]\n", f.TLSCert, f.TLSKey)
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Validate(); err == nil || !strings.Contains(err.Error(), "listen[0].address") {
		t.Errorf("err = %v", err)
	}
}

func TestListenStringFormStaysPlain(t *testing.T) {
	rt, err := listenRuntime(t, `listen: ["[::1]:5300", {address: "::1"}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Listen[0].TLS != nil || rt.Listen[1].TLS != nil || rt.Listen[1].Addr.Port() != 53 {
		t.Errorf("listen = %+v", rt.Listen)
	}
}

func TestDoTExampleParses(t *testing.T) {
	c, err := Load("../../examples/dot.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.Listen) != 2 || c.Listen[0].TLS != nil || c.Listen[1].TLS == nil || !c.Listen[1].TLS.DDR || c.Listen[1].TLS.Name != "dns.example" {
		t.Errorf("listen = %+v", c.Listen)
	}
}

const acmeSection = `acme: {email: "admin@example.com", cache: "/var/lib/circle6/acme"}`

func TestACMEHappyPath(t *testing.T) {
	src := "listen: [{address: \"::1\", tls: {name: \"DNS.Example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\n" + acmeSection
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if c.ACME == nil || c.ACME.Directory != defaultACMEDirectory || c.ACME.Listen != defaultACMEListen || c.ACME.Cache != "/var/lib/circle6/acme" {
		t.Fatalf("acme = %+v", c.ACME)
	}
	rt, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	l := rt.Listen[0]
	if l.Addr != netip.MustParseAddrPort("[::1]:853") || l.TLS == nil || !l.TLS.ACME || l.TLS.Config != nil || l.TLS.Name != "dns.example." || !l.TLS.DDR {
		t.Fatalf("listener = %+v", l)
	}
	if rt.ACME == nil || rt.ACME.Directory != defaultACMEDirectory || rt.ACME.Cache != "/var/lib/circle6/acme" || rt.ACME.Listen != defaultACMEListen || len(rt.ACME.Names) != 1 || rt.ACME.Names[0] != "dns.example" {
		t.Fatalf("runtime acme = %+v", rt.ACME)
	}
}

func TestACMENamesDedupedInOrder(t *testing.T) {
	src := `listen: [
		{address: "::1", port: 853, tls: {name: "b.example", acme: true}},
		{address: "::1", port: 8853, tls: {name: "a.example", acme: true}},
		{address: "::1", port: 8854, tls: {name: "B.Example", acme: true}},
	]
	upstreams: [{address: "2001:db8::53"}]
	` + acmeSection
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"b.example", "a.example"}
	if rt.ACME == nil || len(rt.ACME.Names) != len(want) || rt.ACME.Names[0] != want[0] || rt.ACME.Names[1] != want[1] {
		t.Fatalf("names = %+v", rt.ACME)
	}
}

func TestACMERejected(t *testing.T) {
	tests := []struct {
		name, src, want string
	}{
		{"no section", "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\n", "acme"},
		{"with cert and key", "listen: [{address: \"::1\", tls: {cert: \"c.pem\", key: \"k.pem\", name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\n" + acmeSection, "forbidden"},
		{"empty email", "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\nacme: {email: \"\", cache: \"/var/lib/circle6/acme\"}\n", "acme.email"},
		{"empty cache", "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\nacme: {email: \"admin@example.com\", cache: \"\"}\n", "acme.cache"},
		{"ipv4 loopback", "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\nacme: {email: \"admin@example.com\", cache: \"/var/lib/circle6/acme\", listen: \"127.0.0.1:80\"}\n", "acme.listen"},
		{"ipv4 any", "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\nacme: {email: \"admin@example.com\", cache: \"/var/lib/circle6/acme\", listen: \"0.0.0.0:80\"}\n", "acme.listen"},
		{"hostname", "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\nacme: {email: \"admin@example.com\", cache: \"/var/lib/circle6/acme\", listen: \"dns.example:80\"}\n", "acme.listen"},
		{"mapped ipv4", "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\nacme: {email: \"admin@example.com\", cache: \"/var/lib/circle6/acme\", listen: \"[::ffff:127.0.0.1]:80\"}\n", "acme.listen"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse("t.cue", []byte(tt.src))
			if err != nil {
				if strings.Contains(err.Error(), tt.want) {
					return
				}
				t.Fatalf("Parse: %v", err)
			}
			_, err = c.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want it to name %q", err, tt.want)
			}
		})
	}
}

func TestACMEFieldsMissingAtSchema(t *testing.T) {
	tests := []struct{ src, want string }{
		{"acme: {cache: \"/var/lib/circle6/acme\"}\n", "email"},
		{"acme: {email: \"admin@example.com\"}\n", "cache"},
	}
	for _, tt := range tests {
		body := "listen: [{address: \"::1\", tls: {name: \"dns.example\", acme: true}}]\nupstreams: [{address: \"2001:db8::53\"}]\n" + tt.src
		_, err := Parse("t.cue", []byte(body))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("Parse(%q) = %v, want it to name %q", tt.src, err, tt.want)
		}
	}
}

func TestACMESectionWithoutOptInKeepsFileCert(t *testing.T) {
	f := apitest.Write(t, t.TempDir())
	src := fmt.Sprintf("listen: [{address: \"::1\", tls: {cert: %q, key: %q, name: \"dns.example\", acme: false}}]\nupstreams: [{address: \"2001:db8::53\"}]\n%s", f.TLSCert, f.TLSKey, acmeSection)
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if rt.ACME != nil || rt.Listen[0].TLS == nil || rt.Listen[0].TLS.ACME || rt.Listen[0].TLS.Config == nil || len(rt.Listen[0].TLS.Config.Certificates) != 1 {
		t.Fatalf("listener = %+v acme = %+v", rt.Listen[0].TLS, rt.ACME)
	}
}

func TestACMEExampleParses(t *testing.T) {
	c, err := Load("../../examples/acme.cue")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if rt.ACME == nil || rt.ACME.Email != "admin@example.com" || rt.ACME.Cache != "/var/lib/circle6/acme" || rt.Listen[1].TLS == nil || !rt.Listen[1].TLS.ACME || rt.Listen[1].TLS.Config != nil || rt.Listen[1].TLS.Name != "dns.example." {
		t.Fatalf("acme = %+v listen = %+v", rt.ACME, rt.Listen)
	}
}

func TestListenTLSMarshalRoundTrip(t *testing.T) {
	src := `listen: ["[::1]:5300", {address: "::1", tls: {cert: "c.pem", key: "k.pem", name: "dns.example", ddr: false}}]
upstreams: [{address: "2001:db8::53"}]
`
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c.Listen)
	if err != nil {
		t.Fatal(err)
	}
	want := `["[::1]:5300",{"address":"::1","tls":{"cert":"c.pem","key":"k.pem","name":"dns.example","ddr":false}}]`
	if string(b) != want {
		t.Errorf("marshal = %s, want %s", b, want)
	}
}
