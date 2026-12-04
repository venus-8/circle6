package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNoADefaultOff(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`"}]`+"\n"+
		`listen: ["[::1]:5300"]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Listen) != 1 || len(rt.Listen[0].Rules) != 1 || rt.Listen[0].Rules[0].NoA {
		t.Fatalf("absent no_a: %+v", rt.Listen[0].Rules)
	}
}

func TestNoAAccepted(t *testing.T) {
	rt, err := listenRuntime(t, `dns64: rules: [{domains: ["example.ru"], prefix: "`+ruleA+`", no_a: true}]`+"\n"+
		`listen: ["[::1]:5300", {address: "::1", port: 5301, dns64: {rules: [{domains: ["example.net"], prefix: "`+ruleB+`", no_a: false}]}}]`, Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	if r := rt.Listen[0].Rules; len(r) != 1 || !r[0].NoA {
		t.Fatalf("global rule = %+v, want no_a", r)
	}
	if r := rt.Listen[1].Rules; len(r) != 1 || r[0].NoA {
		t.Fatalf("listener rule = %+v, want no_a false", r)
	}
}

func TestNoASchemaRejects(t *testing.T) {
	src := `upstreams: [{address: "2001:db8::53"}]` + "\n" +
		`dns64: rules: [{domains: ["example.ru"], prefix: "` + ruleA + `", no_a: "yes"}]`
	if _, err := Parse("t.cue", []byte(src)); err == nil {
		t.Fatal("schema accepted no_a: string")
	}
}

func TestNoAConfigJSON(t *testing.T) {
	on, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", no_a: true}]
`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(on)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"no_a":true`) {
		t.Errorf("config JSON = %s, want no_a true", b)
	}
	off, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96"}]
`))
	if err != nil {
		t.Fatal(err)
	}
	b, err = json.Marshal(off)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"no_a"`) {
		t.Errorf("absent no_a appeared in %s", b)
	}
}

func TestNoAExampleLoads(t *testing.T) {
	c, err := Load("../../examples/noa.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rt := mustValidate(t, c)
	if len(rt.Listen) == 0 || len(rt.Listen[0].Rules) != 2 {
		t.Fatalf("rules = %+v", rt.Listen)
	}
	if !rt.Listen[0].Rules[0].NoA || rt.Listen[0].Rules[1].NoA {
		t.Fatalf("rules = %+v, want no_a only on the first", rt.Listen[0].Rules)
	}
}
