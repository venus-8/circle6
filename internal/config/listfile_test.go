package config

import (
	"strings"
	"testing"
)

func TestListFileAccepted(t *testing.T) {
	c, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
dns64: lists: {
	"ru-direct": {file: "lists/ru-direct.txt"}
	open: {file: "/var/lib/circle6/open.txt"}
}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.ListFiles["ru-direct"].File != "lists/ru-direct.txt" || c.DNS64.ListFiles["open"].File != "/var/lib/circle6/open.txt" {
		t.Fatalf("lists = %+v", c.DNS64.ListFiles)
	}
	if _, err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestListFileAbsent(t *testing.T) {
	c, err := Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
dns64: rules: [{lists: ["direct"], prefix: "`+ruleA+`"}]
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS64.ListFiles != nil {
		t.Fatalf("absent lists = %+v", c.DNS64.ListFiles)
	}
	rt := mustValidate(t, c)
	if len(rt.Listen[0].Rules) != 1 || rt.Listen[0].Rules[0].Lists[0] != "direct" {
		t.Fatalf("rules = %+v", rt.Listen[0].Rules)
	}
}

func TestListFileRejected(t *testing.T) {
	for _, tc := range []struct{ src, field string }{
		{`dns64: lists: {"Ru": {file: "a.txt"}}`, "dns64.lists.Ru"},
		{`dns64: lists: {"-x": {file: "a.txt"}}`, "dns64.lists.-x"},
		{`dns64: lists: {"a/b": {file: "a.txt"}}`, "dns64.lists.a/b"},
		{`dns64: lists: {"": {file: "a.txt"}}`, "dns64.lists."},
		{`dns64: lists: {"` + strings.Repeat("a", 64) + `": {file: "a.txt"}}`, "dns64.lists." + strings.Repeat("a", 64)},
		{`dns64: lists: {"direct": {file: ""}}`, "dns64.lists.direct.file"},
	} {
		_, err := listenRuntime(t, tc.src, Overrides{})
		if err == nil || !strings.Contains(err.Error(), tc.field+":") {
			t.Errorf("%s: err = %v, want one naming %s", tc.src, err, tc.field)
		}
	}
}

func TestListFileSchemaClosed(t *testing.T) {
	for _, src := range []string{
		`dns64: lists: {direct: {path: "a.txt"}}`,
		`dns64: lists: {direct: {file: "a.txt", extra: 1}}`,
	} {
		if _, err := Parse("t.cue", []byte("upstreams: [{address: \"2001:db8::53\"}]\n"+src+"\n")); err == nil {
			t.Errorf("%s: schema accepted a bad lists object", src)
		}
	}
}

func TestListFileExampleLoads(t *testing.T) {
	c, err := Load("../../examples/lists-file.cue")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.DNS64.ListFiles["direct"].File != "lists-direct.txt" {
		t.Fatalf("file = %+v", c.DNS64.ListFiles)
	}
	rt := mustValidate(t, c)
	found := false
	for _, l := range rt.Listen {
		for _, r := range l.Rules {
			for _, n := range r.Lists {
				found = found || n == "direct"
			}
		}
	}
	if !found {
		t.Errorf("example rule does not name direct: %+v", rt.Listen)
	}
}
