package config

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

const hostsUp = `upstreams: [{address: "2001:db8::53"}]` + "\n"

func TestHostsNormalized(t *testing.T) {
	c, err := Parse("t.cue", []byte(hostsUp+`hosts: {
	"Router.Home.ARPA": ["2001:db8::1", "192.0.2.1"]
	"nas.example.":     ["2001:db8::10"]
}`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Hosts) != 2 {
		t.Fatalf("hosts = %v", rt.Hosts)
	}
	got := rt.Hosts["router.home.arpa."]
	if len(got) != 2 || got[0] != netip.MustParseAddr("2001:db8::1") || got[1] != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("router.home.arpa. = %v", got)
	}
	if _, ok := rt.Hosts["nas.example."]; !ok {
		t.Errorf("trailing dot name missing: %v", rt.Hosts)
	}
}

func TestHostsAbsentIsNil(t *testing.T) {
	c, err := Parse("t.cue", []byte(hostsUp))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Validate()
	if err != nil || rt.Hosts != nil {
		t.Fatalf("hosts = %v, err %v", rt.Hosts, err)
	}
	b, _ := json.Marshal(c)
	if strings.Contains(string(b), `"hosts"`) {
		t.Errorf("empty hosts is in the JSON tree: %s", b)
	}
}

func TestHostsInConfigTree(t *testing.T) {
	c, err := Parse("t.cue", []byte(hostsUp+`hosts: "a.example": ["2001:db8::1"]`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	if !strings.Contains(string(b), `"hosts":{"a.example":["2001:db8::1"]}`) {
		t.Errorf("tree = %s", b)
	}
}

func TestHostsRejected(t *testing.T) {
	tests := []struct{ name, src, key string }{
		{"empty name", `hosts: "": ["2001:db8::1"]`, `hosts[""]`},
		{"root name", `hosts: ".": ["2001:db8::1"]`, `hosts["."]`},
		{"bad char", `hosts: "a b.example": ["2001:db8::1"]`, `hosts["a b.example"]`},
		{"not an address", `hosts: "a.example": ["nas"]`, `hosts["a.example"][0]`},
		{"second bad", `hosts: "a.example": ["2001:db8::1", "2001:db8::zz"]`, `hosts["a.example"][1]`},
		{"zone", `hosts: "a.example": ["fe80::1%en0"]`, `hosts["a.example"][0]`},
		{"v4-mapped", `hosts: "a.example": ["::ffff:192.0.2.1"]`, `hosts["a.example"][0]`},
		{"empty list", `hosts: "a.example": []`, `hosts["a.example"]`},
		{"duplicate after normalizing", `hosts: {"a.example": ["2001:db8::1"], "A.example.": ["2001:db8::2"]}`, `hosts["a.example"]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Parse("t.cue", []byte(hostsUp+tt.src))
			if err == nil {
				_, err = c.Validate()
			}
			if err == nil {
				t.Fatalf("accepted %q", tt.src)
			}
			if !strings.Contains(err.Error(), tt.key) {
				t.Errorf("error %q does not name %q", err, tt.key)
			}
		})
	}
}

func TestSchemaRejectsHostsShape(t *testing.T) {
	for _, src := range []string{`hosts: "a.example": "2001:db8::1"`, `hosts: "a.example": [1]`, `hosts: ["a.example"]`} {
		if _, err := Parse("t.cue", []byte(hostsUp+src)); err == nil {
			t.Errorf("accepted %q", src)
		}
	}
}

func TestExampleHostsLoads(t *testing.T) {
	c, err := Load("../../examples/hosts.cue")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Hosts) == 0 {
		t.Error("example has no hosts")
	}
}

func TestPrefixUOctetMustBeZero(t *testing.T) {
	for _, tt := range []struct {
		prefix string
		ok     bool
	}{
		{"64:ff9b::/96", true},
		{"2001:db8:0:0:1::/96", true}, // byte 9 set, u octet (byte 8) zero
		{"2001:db8:0:0:100::/96", false},
		{"2001:db8:0:0:ff00::/96", false},
	} {
		_, err := parsePrefix(tt.prefix)
		if (err == nil) != tt.ok {
			t.Errorf("parsePrefix(%q): err = %v, want ok = %v", tt.prefix, err, tt.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "u octet") {
			t.Errorf("parsePrefix(%q): error %q does not name the u octet", tt.prefix, err)
		}
	}
	c, err := Parse("t.cue", []byte(hostsUp+`dns64: prefix: "2001:db8:0:0:100::/96"`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Validate(); err == nil || !strings.Contains(err.Error(), "dns64.prefix") {
		t.Errorf("Validate err = %v", err)
	}
}
