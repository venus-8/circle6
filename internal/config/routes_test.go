package config

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRouteParsedAndValidated(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [`+
		`{domains: ["example.ru"], prefix: "`+ruleA+`", ignore_native: true, route: {table: 100, dev: "tun0", via: "2001:db8::fe"}},`+
		`{domains: ["example.net"], prefix: "`+ruleB+`", route: {table: 4294967295, dev: "tun1"}},`+
		`{domains: ["example.org"], prefix: "`+ruleB+`"}]`+"\n"+`listen: ["[::1]:5300"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	rules := rt.Listen[0].Rules
	if len(rules) != 3 {
		t.Fatalf("rules = %+v", rules)
	}
	if r := rules[0].Route; r == nil || r.Table != 100 || r.Dev != "tun0" || r.Via != netip.MustParseAddr("2001:db8::fe") {
		t.Errorf("route 0 = %+v", r)
	}
	if r := rules[1].Route; r == nil || r.Table != 4294967295 || r.Dev != "tun1" || r.Via.IsValid() {
		t.Errorf("route 1 = %+v", r)
	}
	if rules[2].Route != nil {
		t.Errorf("route 2 = %+v, want nil", rules[2].Route)
	}
}

func TestRouteOnListenerRule(t *testing.T) {
	rt, err := listenRuntime(t, `listen: [{address: "::1", port: 5300, dns64: {rules: [`+
		`{domains: ["example.ru"], prefix: "`+ruleA+`", route: {table: 7, dev: "tun0"}}]}}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if r := rt.Listen[0].Rules[0].Route; r == nil || r.Table != 7 {
		t.Errorf("route = %+v", r)
	}
}

func TestRouteSchemaRejects(t *testing.T) {
	const pre = `upstreams: [{address: "2001:db8::53"}]` + "\n"
	for _, route := range []string{
		`{table: 0, dev: "tun0"}`,
		`{table: -1, dev: "tun0"}`,
		`{table: 4294967296, dev: "tun0"}`,
		`{table: 100}`,
		`{table: 100, dev: ""}`,
		`{table: "100", dev: "tun0"}`,
		`{dev: "tun0"}`,
		`{table: 100, dev: "tun0", extra: 1}`,
	} {
		src := pre + `dns64: rules: [{domains: ["example.ru"], prefix: "` + ruleA + `", route: ` + route + `}]`
		if _, err := Parse("t.cue", []byte(src)); err == nil {
			t.Errorf("schema accepted route %s", route)
		}
	}
}

func TestRouteViaMustBeIPv6(t *testing.T) {
	for _, via := range []string{"192.0.2.1", "::ffff:192.0.2.1", "not-an-address", "2001:db8::/64"} {
		_, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`", route: {table: 100, dev: "tun0", via: "`+via+`"}}]`+"\n"+
			`listen: ["[::1]:5300"]`, Overrides{})
		if err == nil || !strings.Contains(err.Error(), "dns64.rules[0].route.via:") {
			t.Errorf("via %q: err = %v, want one naming dns64.rules[0].route.via", via, err)
		}
	}
}

func TestRouteReservedTablesRejected(t *testing.T) {
	for _, table := range []string{"253", "254", "255"} {
		_, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`", route: {table: `+table+`, dev: "tun0"}}]`+"\n"+
			`listen: ["[::1]:5300"]`, Overrides{})
		if err == nil || !strings.Contains(err.Error(), "dns64.rules[0].route.table:") {
			t.Errorf("table %s: err = %v, want one naming dns64.rules[0].route.table", table, err)
		}
	}
	if _, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`", route: {table: 252, dev: "tun0"}}]`+"\n"+
		`listen: ["[::1]:5300"]`, Overrides{}); err != nil {
		t.Errorf("table 252: %v", err)
	}
}

func TestRulesSharingATableMustShareDevAndVia(t *testing.T) {
	rule := func(domain, route string) string {
		return `{domains: ["` + domain + `"], prefix: "` + ruleA + `", route: ` + route + `}`
	}
	ok := `dns64: rules: [` + rule("a.ru", `{table: 100, dev: "tun0"}`) + `,` + rule("b.ru", `{table: 100, dev: "tun0"}`) + `,` +
		rule("c.ru", `{table: 101, dev: "tun1", via: "2001:db8::1"}`) + `,` + rule("d.ru", `{table: 101, dev: "tun1", via: "2001:db8::1"}`) + `]`
	if _, err := listenRuntime(t, ok+"\n"+`listen: ["[::1]:5300", "[::1]:5301"]`, Overrides{}); err != nil {
		t.Errorf("identical sharing rejected: %v", err)
	}
	for _, bad := range []string{
		rule("a.ru", `{table: 100, dev: "tun0"}`) + `,` + rule("b.ru", `{table: 100, dev: "tun1"}`),
		rule("a.ru", `{table: 100, dev: "tun0"}`) + `,` + rule("b.ru", `{table: 100, dev: "tun0", via: "2001:db8::1"}`),
	} {
		_, err := listenRuntime(t, `dns64: rules: [`+bad+`]`+"\n"+`listen: ["[::1]:5300"]`, Overrides{})
		if err == nil || !strings.Contains(err.Error(), "must share dev and via") {
			t.Errorf("rules %s: err = %v", bad, err)
		}
	}
}

func TestRouteExampleLoads(t *testing.T) {
	c, err := Load("../../examples/routes.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rt := mustValidate(t, c)
	found := false
	for _, l := range rt.Listen {
		for _, r := range l.Rules {
			found = found || r.Route != nil
		}
	}
	if !found {
		t.Error("example has no rule with a route")
	}
}
