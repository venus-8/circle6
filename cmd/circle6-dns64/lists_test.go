package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/dns64"
)

func TestListNamesFromActiveListeners(t *testing.T) {
	ls := []config.Listener{
		{Rules: []config.RuntimeRule{{Lists: []string{"b", "a"}}, {Lists: []string{"a"}}}},
		{Rules: []config.RuntimeRule{{Lists: []string{"c", "b"}}}},
		{},
	}
	if got := strings.Join(listNames(ls), ","); got != "b,a,c" {
		t.Errorf("listNames = %q, want b,a,c", got)
	}
}

func TestListControlLoadAndClear(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	lists := dns64.NewLists([]string{"ru-direct"})
	lists.AddRule("ru-direct", "[::1]:5300", netip.MustParsePrefix("2001:db8:a::/96"))
	c := listControl(lists, log)

	if !c.Has("ru-direct") || c.Has("nope") {
		t.Fatal("Has")
	}
	if c.MaxBody != dns64.MaxListBody {
		t.Errorf("MaxBody = %d", c.MaxBody)
	}
	loaded, lerr := c.Load("ru-direct", []byte("yandex.ru\nfull:mail.ru\nru\n10.0.0.0/8\nexample.net\n"))
	if lerr != nil {
		t.Fatalf("Load: %+v", lerr)
	}
	b, _ := json.Marshal(loaded)
	var shape map[string]any
	if err := json.Unmarshal(b, &shape); err != nil {
		t.Fatal(err)
	}
	if shape["name"] != "ru-direct" || shape["domains"] != float64(2) || shape["exact"] != float64(1) {
		t.Errorf("loaded = %s", b)
	}
	if sk, _ := shape["skipped"].(map[string]any); sk["tld"] != float64(1) || sk["cidr"] != float64(1) {
		t.Errorf("skipped = %v", shape["skipped"])
	}
	if at, _ := shape["loaded_at"].(string); !strings.HasSuffix(at, "Z") || len(at) != len("2026-11-25T10:00:00Z") {
		t.Errorf("loaded_at = %q, want RFC 3339 UTC to the second", at)
	}
	if out := logs.String(); !strings.Contains(out, "list loaded") || !strings.Contains(out, "name=ru-direct") ||
		!strings.Contains(out, "domains=2") || !strings.Contains(out, "exact=1") || !strings.Contains(out, "skipped=2") {
		t.Errorf("log = %q", out)
	}

	items := c.List()
	if len(items) != 1 || items[0].Domains != 2 || items[0].LoadedAt == nil || len(items[0].Rules) != 1 ||
		items[0].Rules[0].Listener != "[::1]:5300" || items[0].Rules[0].Prefix != "2001:db8:a::/96" {
		t.Errorf("List = %+v", items)
	}

	logs.Reset()
	it := c.Clear("ru-direct")
	if it.Domains != 0 || it.Exact != 0 || it.LoadedAt != nil || len(it.Rules) != 1 {
		t.Errorf("Clear = %+v", it)
	}
	if !strings.Contains(logs.String(), "list cleared") {
		t.Errorf("log = %q", logs.String())
	}
}

func TestListControlRefusals(t *testing.T) {
	lists := dns64.NewLists([]string{"x"})
	c := listControl(lists, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))

	_, lerr := c.Load("x", []byte("# nothing\n1.1.1.1\n"))
	if lerr == nil || lerr.Status != http.StatusUnprocessableEntity || lerr.Skipped["ip"] != 1 {
		t.Errorf("zero domains: %+v", lerr)
	}
	_, lerr = c.Load("x", []byte("a.ru\n1.1.1.1\n2.2.2.2\n"))
	if lerr == nil || lerr.Status != http.StatusUnprocessableEntity {
		t.Errorf("mostly skipped: %+v", lerr)
	}
	// A refused load leaves the previous content alone.
	if _, lerr = c.Load("x", []byte("a.ru\n")); lerr != nil {
		t.Fatal(lerr)
	}
	if _, lerr = c.Load("x", []byte("1.1.1.1\n")); lerr == nil {
		t.Fatal("want a refusal")
	}
	if in, _ := lists.Info("x"); in.Domains != 1 {
		t.Errorf("after a refused load domains = %d, want 1", in.Domains)
	}
	if _, lerr = c.Load("nope", []byte("a.ru\n")); lerr == nil || lerr.Status != http.StatusNotFound {
		t.Errorf("unknown name: %+v", lerr)
	}
}
