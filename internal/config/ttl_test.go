package config

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestTTLSchemaRejects(t *testing.T) {
	const up = `upstreams: [{address: "2001:db8::53"}]`
	for _, src := range []string{
		`dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: -1}]`,
		`dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: 604801}]`,
		`dns64: negative_max_ttl: -1`,
		`dns64: negative_max_ttl: 604801`,
		`listen: [{address: "::1", dns64: {negative_max_ttl: -1}}]`,
		`listen: [{address: "::1", dns64: {negative_max_ttl: 604801}}]`,
	} {
		if _, err := Parse("t.cue", []byte(up+"\n"+src)); err == nil {
			t.Errorf("schema accepted %q", src)
		}
	}
}

func TestTTLSchemaBounds(t *testing.T) {
	for _, n := range []int{0, 1, 604800} {
		src := fmt.Sprintf(`upstreams: [{address: "2001:db8::53"}]
dns64: {
	negative_max_ttl: %d
	rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: %d}]
}
listen: [{address: "::1", dns64: {negative_max_ttl: %d}}]
`, n, n, n)
		c, err := Parse("t.cue", []byte(src))
		if err != nil {
			t.Fatalf("Parse %d: %v", n, err)
		}
		rt := mustValidate(t, c)
		if rt.Listen[0].NegativeMaxTTL != uint32(n) || rt.Listen[0].Rules[0].MaxTTL != uint32(n) {
			t.Errorf("bound %d: listener %+v", n, rt.Listen[0])
		}
	}
}

func TestTTLListenerOverride(t *testing.T) {
	src := `upstreams: [{address: "2001:db8::53"}]
dns64: {
	negative_max_ttl: 300
	rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: 60}]
}
listen: [
	"[::1]:5300",
	{address: "2001:db8::53", port: 5301, dns64: {enabled: false, negative_max_ttl: 15}},
	{address: "2001:db8::54", port: 5302, dns64: {negative_max_ttl: 30}},
]
`
	c, err := Parse("t.cue", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) != 3 {
		t.Fatalf("listen = %+v", rt.Listen)
	}
	if rt.Listen[0].NegativeMaxTTL != 300 || len(rt.Listen[0].Rules) != 1 || rt.Listen[0].Rules[0].MaxTTL != 60 {
		t.Errorf("inherit = %+v", rt.Listen[0])
	}
	if rt.Listen[1].NegativeMaxTTL != 15 || rt.Listen[1].Prefix.IsValid() || rt.Listen[1].Rules != nil {
		t.Errorf("dns64 off = %+v, want neg 15 and no rules", rt.Listen[1])
	}
	if rt.Listen[2].NegativeMaxTTL != 30 || len(rt.Listen[2].Rules) != 1 || rt.Listen[2].Rules[0].MaxTTL != 60 {
		t.Errorf("override = %+v", rt.Listen[2])
	}
}

func TestTTLExampleLoads(t *testing.T) {
	c, err := Load("../../examples/ttl.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) != 2 || rt.Listen[0].NegativeMaxTTL != 300 || rt.Listen[1].NegativeMaxTTL != 30 {
		t.Fatalf("listen = %+v", rt.Listen)
	}
	if len(rt.Listen[0].Rules) != 2 || rt.Listen[0].Rules[0].MaxTTL != 60 || rt.Listen[0].Rules[1].MaxTTL != 120 {
		t.Errorf("rules = %+v", rt.Listen[0].Rules)
	}
}

func TestTTLConfigJSON(t *testing.T) {
	c, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
dns64: {
	negative_max_ttl: 300
	rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: 60}]
}
listen: [{address: "2001:db8::53", port: 5300, dns64: {negative_max_ttl: 30}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"max_ttl":60`) || !strings.Contains(s, `"negative_max_ttl":300`) || !strings.Contains(s, `"negative_max_ttl":30`) {
		t.Errorf("config JSON = %s", s)
	}
	plain, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]`+"\n"+`listen: ["[::1]:5300"]`))
	if err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"negative_max_ttl":60`) {
		t.Errorf("default negative cap missing from %s", b)
	}
	if strings.Contains(string(b), `"max_ttl"`) {
		t.Errorf("no rule, so max_ttl must not appear in %s", b)
	}
	off, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
dns64: {
	negative_max_ttl: 0
	rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", max_ttl: 0}]
}
listen: [{address: "2001:db8::53", port: 5300, dns64: {negative_max_ttl: 0}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(off)
	if err != nil {
		t.Fatal(err)
	}
	s = string(b)
	if !strings.Contains(s, `"max_ttl":0`) || strings.Count(s, `"negative_max_ttl":0`) != 2 {
		t.Errorf("off caps hidden in %s", s)
	}
}

// TestTTLDefaultsWithoutCUE is a Config built in Go, not through the schema. Absent caps are
// still defaultTTLCap, and an explicit 0 on a listener stays off.
func TestTTLDefaultsWithoutCUE(t *testing.T) {
	port := 5301
	off := 0
	c := &Config{
		Listen: []Listen{
			{Raw: "[::1]:5300"},
			{Address: "::1", Port: &port, DNS64: &ListenDNS64{NegativeMaxTTL: &off}, object: true},
		},
		Upstreams:      []Upstream{{Address: "2001:db8::53", Protocol: "udp"}},
		DNS64:          DNS64{Enabled: true, Prefix: "64:ff9b::/96", Rules: []Rule{{Domains: []string{"example.ru"}, Prefix: "2001:db8:a::/96"}}},
		Timeout:        "2s",
		HealthInterval: "5m",
		LogLevel:       "info",
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) != 2 || rt.Listen[0].NegativeMaxTTL != defaultTTLCap || len(rt.Listen[0].Rules) != 1 || rt.Listen[0].Rules[0].MaxTTL != defaultTTLCap {
		t.Fatalf("hand-built defaults = %+v", rt.Listen[0])
	}
	if rt.Listen[1].NegativeMaxTTL != 0 || len(rt.Listen[1].Rules) != 1 || rt.Listen[1].Rules[0].MaxTTL != defaultTTLCap {
		t.Errorf("listener 0 = %+v", rt.Listen[1])
	}
}
