package config

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestParseAPIListen(t *testing.T) {
	for _, s := range []string{"[::1]:8443", "[2001:db8::1]:443", "[::1]:0"} {
		if ap, err := ParseAPIListen(s); err != nil || ap != netip.MustParseAddrPort(s) {
			t.Errorf("%q: %v %v", s, ap, err)
		}
	}
	for _, s := range []string{"", "[::]:8443", "0.0.0.0:8443", "127.0.0.1:8443", "[::ffff:127.0.0.1]:8443", "[::1]", "::1:8443", "[::1]:x", "localhost:8443", ":8443"} {
		if _, err := ParseAPIListen(s); err == nil || !strings.Contains(err.Error(), "--api-listen") {
			t.Errorf("%q: err = %v, want a --api-listen error", s, err)
		}
	}
}

func TestValidateAPI(t *testing.T) {
	c := Default()
	if rt, err := c.ValidateAPI(""); rt != nil || err != nil {
		t.Errorf("no --api-listen: %v %v, want nil nil even with an empty api section", rt, err)
	}
	_, err := c.ValidateAPI("[::1]:8443")
	for _, f := range []string{"api.tls_cert", "api.tls_key", "api.jwt_key"} {
		if err == nil || !strings.Contains(err.Error(), f) {
			t.Errorf("missing %s not named: %v", f, err)
		}
	}
	c.API = API{TLSCert: "c.pem", TLSKey: "k.pem"}
	if _, err := c.ValidateAPI("[::1]:8443"); err == nil || !strings.Contains(err.Error(), "api.jwt_key") || strings.Contains(err.Error(), "api.tls_") {
		t.Errorf("only jwt_key is missing: %v", err)
	}
	c.API.JWTKey = "j.key"
	rt, err := c.ValidateAPI("[::1]:8443")
	if err != nil || rt.Listen != netip.MustParseAddrPort("[::1]:8443") || rt.TLSCert != "c.pem" || rt.TLSKey != "k.pem" || rt.JWTKey != "j.key" {
		t.Errorf("good: %+v %v", rt, err)
	}
	if _, err := c.ValidateAPI("[::]:8443"); err == nil || !strings.Contains(err.Error(), "--api-listen") {
		t.Errorf("[::]: %v", err)
	}
}

func TestAPISectionParsesAndStaysOptional(t *testing.T) {
	c, err := Parse("t", []byte("api: {tls_cert: \"/c.pem\", tls_key: \"/k.pem\", jwt_key: \"/j.key\"}\n"))
	if err != nil || c.API != (API{TLSCert: "/c.pem", TLSKey: "/k.pem", JWTKey: "/j.key"}) {
		t.Errorf("api section: %+v %v", c, err)
	}
	if c = Default(); c.API != (API{}) {
		t.Errorf("default api section: %+v", c.API)
	}
	if _, err := Parse("t", []byte("api: {unknown: 1}\n")); err == nil {
		t.Error("unknown api field accepted")
	}
}

func TestListenMarshalKeepsForm(t *testing.T) {
	c, err := Parse("t", []byte("listen: [\"[::1]:5300\", {address: \"::1\", port: 5301, dns64: {enabled: false}}, {address: \"::1\"}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c.Listen)
	if err != nil {
		t.Fatal(err)
	}
	want := `["[::1]:5300",{"address":"::1","port":5301,"dns64":{"enabled":false}},{"address":"::1"}]`
	if string(b) != want {
		t.Errorf("listen = %s, want %s", b, want)
	}
}

func TestAPITree(t *testing.T) {
	tree := API{TLSCert: "/c.pem"}.Tree("[::1]:8443")
	if tree["listen"] != "[::1]:8443" || tree["tls_cert"] != "/c.pem" || tree["tls_key"] != nil || tree["jwt_key"] != nil {
		t.Errorf("tree = %v", tree)
	}
}
