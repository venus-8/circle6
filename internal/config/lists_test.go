package config

import (
	"net/netip"
	"strings"
	"testing"
)

func TestListsAccepted(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [`+
		`{lists: ["ru-direct", "a1", "ru-direct"], prefix: "`+ruleA+`"},`+
		`{domains: ["example.ru"], lists: ["x"], prefix: "`+ruleB+`"}]`+"\n"+
		`listen: ["[::1]:5300"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	rules := rt.Listen[0].Rules
	if len(rules) != 2 {
		t.Fatalf("rules = %+v", rules)
	}
	if got := strings.Join(rules[0].Lists, ","); got != "ru-direct,a1" {
		t.Errorf("lists = %q, want duplicates dropped, order kept", got)
	}
	if len(rules[0].Domains) != 0 || rules[0].Prefix != netip.MustParsePrefix(ruleA) {
		t.Errorf("list-only rule = %+v", rules[0])
	}
	if got := strings.Join(rules[1].Lists, ","); got != "x" || len(rules[1].Domains) != 1 {
		t.Errorf("mixed rule = %+v", rules[1])
	}
}

func TestListsOnListenerRule(t *testing.T) {
	rt, err := listenRuntime(t, `listen: [{address: "::1", port: 5300, dns64: {rules: [{lists: ["ru-direct"], prefix: "`+ruleA+`"}]}}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if r := rt.Listen[0].Rules; len(r) != 1 || r[0].Lists[0] != "ru-direct" {
		t.Errorf("rules = %+v", r)
	}
}

func TestListsRejected(t *testing.T) {
	for _, tc := range []struct{ src, field string }{
		{`dns64: rules: [{lists: ["Ru"], prefix: "` + ruleA + `"}]`, "dns64.rules[0].lists[0]"},
		{`dns64: rules: [{domains: ["a.ru"], lists: ["ok", "-x"], prefix: "` + ruleA + `"}]`, "dns64.rules[0].lists[1]"},
		{`dns64: rules: [{lists: ["a/b"], prefix: "` + ruleA + `"}]`, "dns64.rules[0].lists[0]"},
		{`dns64: rules: [{lists: [""], prefix: "` + ruleA + `"}]`, "dns64.rules[0].lists[0]"},
		{`dns64: rules: [{lists: ["` + strings.Repeat("a", 64) + `"], prefix: "` + ruleA + `"}]`, "dns64.rules[0].lists[0]"},
		{`dns64: rules: [{lists: [], prefix: "` + ruleA + `"}]`, "dns64.rules[0].domains"},
		{`dns64: rules: [{domains: [], lists: [], prefix: "` + ruleA + `"}]`, "dns64.rules[0].domains"},
		{`listen: [{address: "::1", dns64: {rules: [{lists: ["BAD"], prefix: "` + ruleA + `"}]}}]`, "listen[0].dns64.rules[0].lists[0]"},
	} {
		_, err := listenRuntime(t, tc.src, Overrides{})
		if err == nil || !strings.Contains(err.Error(), tc.field+":") {
			t.Errorf("%s: err = %v, want one naming %s", tc.src, err, tc.field)
		}
	}
}

func TestListsNameBoundary(t *testing.T) {
	name := "a" + strings.Repeat("b", 62) // 63 characters
	if _, err := listenRuntime(t, `dns64: rules: [{lists: ["`+name+`"], prefix: "`+ruleA+`"}]`, Overrides{}); err != nil {
		t.Errorf("63-character name rejected: %v", err)
	}
}

func TestListsExampleLoads(t *testing.T) {
	c, err := Load("../../examples/lists.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rt := mustValidate(t, c)
	found := false
	for _, l := range rt.Listen {
		for _, r := range l.Rules {
			found = found || len(r.Lists) > 0
		}
	}
	if !found {
		t.Errorf("example names no list: %+v", rt.Listen)
	}
}
