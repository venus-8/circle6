package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/dns64"
	"github.com/venus-8/circle6/internal/dns64/route"
)

func routedRuntime(t *testing.T) *config.Runtime {
	t.Helper()
	c, err := config.Parse("t.cue", []byte(`upstreams: [{address: "2001:db8::53"}]
listen: ["[::1]:5300"]
dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", route: {table: 100, dev: "tun0"}}]`))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := c.Validate()
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func TestRouteOffLinuxIsStartupErrorNamingTheRule(t *testing.T) {
	rt := routedRuntime(t)
	err := checkRoutesSupported(rt, "darwin")
	if err == nil || !strings.Contains(err.Error(), "rule 0") || !strings.Contains(err.Error(), "2001:db8:a::/96") || !strings.Contains(err.Error(), "Linux only") {
		t.Errorf("err = %v, want one naming the rule", err)
	}
	if err := checkRoutesSupported(rt, "linux"); err != nil {
		t.Errorf("linux: %v", err)
	}
	rt.Listen[0].Rules[0].Route = nil
	if err := checkRoutesSupported(rt, "darwin"); err != nil {
		t.Errorf("no route on darwin: %v", err)
	}
}

func TestRouteConfigRefusedByRunOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("on Linux the config is valid and would start")
	}
	f := filepath.Join(t.TempDir(), "routes.cue")
	src := `upstreams: [{address: "::1", port: 9}]
listen: ["[::1]:0"]
dns64: rules: [{domains: ["example.ru"], prefix: "2001:db8:a::/96", route: {table: 100, dev: "tun0"}}]`
	if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"--config", f}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "Linux only") {
		t.Errorf("code=%d err=%q", code, errOut.String())
	}
}

func TestRoutesReportEmptyWithoutManager(t *testing.T) {
	if rep := routesReport(nil); len(rep.Rules) != 0 || len(rep.Routes) != 0 || rep.Truncated {
		t.Errorf("report = %+v", rep)
	}
}

type nopRouter struct{}

func (nopRouter) Add(route.Route) error                  { return nil }
func (nopRouter) Del(route.Route) error                  { return nil }
func (nopRouter) List() (map[uint32][]netip.Addr, error) { return nil, nil }

func TestRoutesReportAndListReeval(t *testing.T) {
	m := route.New(nopRouter{}, slog.New(slog.DiscardHandler), nil)
	r := m.NewRule("[::1]:5300", netip.MustParsePrefix("2001:db8:a::/96"), route.Spec{Table: 100, Dev: "tun0", Via: netip.MustParseAddr("2001:db8::fe")})
	lists := dns64.NewLists([]string{"l"})
	lists.SetOnChange(m.Reeval)
	ctl := listControl(lists, slog.New(slog.DiscardHandler))
	r.SetMatch(func(name string) bool {
		_, entries, _ := lists.Entries("l")
		return slices.Contains(entries, strings.TrimSuffix(name, "."))
	})
	if _, err := ctl.Load("l", []byte("a.example.ru\nb.example.ru\n")); err != nil {
		t.Fatal(err)
	}
	r.Ensure("a.example.ru.", []route.Answer{{Addr: netip.MustParseAddr("2001:db8:1::1"), TTL: 60}})
	r.Ensure("b.example.ru.", []route.Answer{{Addr: netip.MustParseAddr("2001:db8:1::2"), TTL: 60}})

	rep := routesReport(m)
	if len(rep.Rules) != 1 || rep.Rules[0] != (api.RouteRule{Listener: "[::1]:5300", Prefix: "2001:db8:a::/96", Table: 100, Dev: "tun0", Via: "2001:db8::fe", Routes: 2}) {
		t.Errorf("rules = %+v", rep.Rules)
	}
	if len(rep.Routes) != 2 || rep.Routes[0].ExpiresAt.Before(time.Now()) {
		t.Fatalf("routes = %+v", rep.Routes)
	}

	// DELETE of one domain drops only that name's route.
	if _, lerr := ctl.Remove("l", "a.example.ru"); lerr != nil {
		t.Fatal(lerr)
	}
	rep = routesReport(m)
	if len(rep.Routes) != 1 || rep.Routes[0].Name != "b.example.ru." || rep.Routes[0].Addr != "2001:db8:1::2" {
		t.Errorf("routes after removing one domain: %+v", rep.Routes)
	}

	// Add re-evaluates too: the route that is still claimed stays.
	if _, lerr := ctl.Add("l", []byte("c.example.ru\n")); lerr != nil {
		t.Fatal(lerr)
	}
	if rep := routesReport(m); len(rep.Routes) != 1 {
		t.Errorf("routes after an add: %+v", rep.Routes)
	}

	ctl.Clear("l")
	if rep := routesReport(m); len(rep.Routes) != 0 {
		t.Errorf("routes after a list clear: %+v", rep.Routes)
	}
}
