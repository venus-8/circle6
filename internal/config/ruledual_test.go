package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRuleDualStackAccepted(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`", dual_stack: false}]`+"\n"+
		`listen: ["[::1]:5300", {address: "::1", port: 5301, dns64: {rules: [{domains: ["example.net"], prefix: "`+ruleB+`", dual_stack: true}]}}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	off := rt.Listen[0].Rules
	if len(off) != 1 || off[0].DualStack == nil || *off[0].DualStack {
		t.Fatalf("global rule = %+v, want dual_stack false", off)
	}
	on := rt.Listen[1].Rules
	if len(on) != 1 || on[0].DualStack == nil || !*on[0].DualStack {
		t.Fatalf("listener rule = %+v, want dual_stack true", on)
	}
}

func TestRuleDualStackAbsent(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`"}]`+"\n"+
		`listen: ["[::1]:5300"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Listen) != 1 || len(rt.Listen[0].Rules) != 1 || rt.Listen[0].Rules[0].DualStack != nil {
		t.Fatalf("absent dual_stack: %+v", rt.Listen[0].Rules)
	}
}

func TestRuleDualStackRejects(t *testing.T) {
	for _, bad := range []string{`dual_stack: "yes"`, "dual_stack: 1"} {
		src := `upstreams: [{address: "2001:db8::53"}]` + "\n" +
			`dns64: rules: [{domains: ["example.ru"], prefix: "` + ruleA + `", ` + bad + `}]`
		if _, err := Parse("t.cue", []byte(src)); err == nil {
			t.Fatalf("schema accepted %s", bad)
		}
	}
}

func TestRuleDualStackConfigJSON(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string // empty: the key must be absent
	}{
		{"true", `dual_stack: true`, `"dual_stack":true`},
		{"false", `dual_stack: false`, `"dual_stack":false`},
		{"absent", ``, ``},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			field := ""
			if tc.src != "" {
				field = ", " + tc.src
			}
			c, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
dns64: rules: [{domains: ["example.test"], prefix: "2001:db8:a::/96"`+field+`}]
`))
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			s := string(b)
			if tc.want == "" {
				if strings.Contains(s, `"dual_stack"`) {
					t.Fatalf("absent dual_stack appeared in %s", s)
				}
				return
			}
			if !strings.Contains(s, tc.want) {
				t.Fatalf("config JSON = %s, want %s", s, tc.want)
			}
		})
	}
}

func TestRuleDualStackExample(t *testing.T) {
	c, err := Load("../../examples/fakeip-dns64.cue")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.DNS64.Rules) != 1 {
		t.Fatalf("rules %#v", c.DNS64.Rules)
	}
	ru := c.DNS64.Rules[0]
	if ru.DualStack == nil || *ru.DualStack {
		t.Fatalf("dual_stack %#v, want false", ru.DualStack)
	}
	if len(ru.Domains) != 1 || (ru.Domains[0] != "example.test" && ru.Domains[0] != "example.test.") {
		t.Fatalf("domains %#v", ru.Domains)
	}
}
