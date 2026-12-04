package config

import (
	"net/netip"
	"strings"
	"testing"
)

const (
	ruleA = "2001:db8:a::/96"
	ruleB = "2001:db8:b::/96"
)

func TestRulesGlobalAccepted(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [{domains: ["Example.RU", "sub.example.net."], prefix: "`+ruleA+`", ignore_native: true}]`+"\n"+
		`listen: ["[::1]:5300", "[::1]:5301"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	for i, l := range rt.Listen {
		if len(l.Rules) != 1 {
			t.Fatalf("listener %d rules = %+v, want the global one", i, l.Rules)
		}
		r := l.Rules[0]
		if got := strings.Join(r.Domains, ","); got != "example.ru.,sub.example.net." {
			t.Errorf("domains = %q, want lower-case FQDNs", got)
		}
		if r.Prefix != netip.MustParsePrefix(ruleA) || r.IgnoreNative == nil || !*r.IgnoreNative {
			t.Errorf("rule = %+v", r)
		}
	}
}

func TestRulesAbsentUnchanged(t *testing.T) {
	rt, err := listenRuntime(t, `listen: ["[::1]:5300"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Listen[0].Rules != nil {
		t.Errorf("rules = %+v, want nil", rt.Listen[0].Rules)
	}
}

func TestRulesListenerReplacesGlobal(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`"}]`+"\n"+
		`listen: [`+
		`{address: "::1", port: 5300, dns64: {rules: [{domains: ["example.net"], prefix: "`+ruleB+`"}]}},`+
		`{address: "::1", port: 5301, dns64: {rules: []}},`+
		`"[::1]:5302"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if r := rt.Listen[0].Rules; len(r) != 1 || r[0].Domains[0] != "example.net." || r[0].Prefix != netip.MustParsePrefix(ruleB) {
		t.Errorf("listener rules = %+v, want only the listener's own", r)
	}
	if r := rt.Listen[1].Rules; len(r) != 0 {
		t.Errorf("empty listener rules = %+v, want none", r)
	}
	if r := rt.Listen[2].Rules; len(r) != 1 || r[0].Domains[0] != "example.ru." {
		t.Errorf("string entry rules = %+v, want the global list", r)
	}
}

func TestRulesDoNotTurnDNS64On(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: {enabled: false, rules: [{domains: ["example.ru"], prefix: "`+ruleA+`"}]}`+"\n"+
		`listen: ["[::1]:5300"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if l := rt.Listen[0]; l.Prefix.IsValid() || l.Rules != nil {
		t.Errorf("disabled listener = %+v, want no prefix and no rules", l)
	}
}

func TestRulesRejected(t *testing.T) {
	for _, tc := range []struct{ src, field string }{
		{`dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/64"}]`, "dns64.rules[0].prefix"},
		{`dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96"}, {domains: ["x.ru"], prefix: "nope"}]`, "dns64.rules[1].prefix"},
		{`dns64: rules: [{domains: ["example.ru", "ok.ru", "bad name.ru"], prefix: "` + ruleA + `"}]`, "dns64.rules[0].domains[2]"},
		{`dns64: rules: [{domains: [""], prefix: "` + ruleA + `"}]`, "dns64.rules[0].domains[0]"},
		{`dns64: rules: [{domains: ["."], prefix: "` + ruleA + `"}]`, "dns64.rules[0].domains[0]"},
		{`dns64: rules: [{domains: [], prefix: "` + ruleA + `"}]`, "dns64.rules[0].domains"},
		{`dns64: rules: [{prefix: "` + ruleA + `"}]`, "dns64.rules[0].domains"}, // an absent list is the empty one
		{`listen: [{address: "::1", dns64: {rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/48"}]}}]`, "listen[0].dns64.rules[0].prefix"},
		{`listen: ["[::1]:5300", {address: "::1", port: 5301, dns64: {rules: [{domains: ["a.ru", "b..ru"], prefix: "` + ruleA + `"}]}}]`, "listen[1].dns64.rules[0].domains[1]"},
	} {
		_, err := listenRuntime(t, tc.src, Overrides{})
		if err == nil || !strings.Contains(err.Error(), tc.field+":") {
			t.Errorf("%s: err = %v, want one naming %s", tc.src, err, tc.field)
		}
	}
}

func TestRulesSchemaRejects(t *testing.T) {
	for _, src := range []string{
		`dns64: rules: [{domains: ["example.ru"]}]`,
		`dns64: rules: [{domains: ["example.ru"], prefix: "` + ruleA + `", extra: 1}]`,
		`dns64: rules: [{domains: "example.ru", prefix: "` + ruleA + `"}]`,
		`listen: [{address: "::1", dns64: {rules: [{domains: ["a.ru"]}]}}]`,
	} {
		if _, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]`+"\n"+src)); err == nil {
			t.Errorf("schema accepted %q", src)
		}
	}
}

func TestRulesExampleLoads(t *testing.T) {
	c, err := Load("../../examples/rules.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) == 0 || len(rt.Listen[0].Rules) == 0 {
		t.Errorf("example has no rules on its first listener: %+v", rt.Listen)
	}
}
