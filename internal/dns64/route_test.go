package dns64

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/cache"
	"github.com/venus-8/circle6/internal/dns64/route"
)

// fakeRouter is an in-memory route.Router that records the order of its calls.
type fakeRouter struct {
	mu     sync.Mutex
	have   map[string]route.Route
	events []string
	addErr error
}

func rkey(table uint32, a netip.Addr) string { return fmt.Sprintf("%d/%s", table, a) }

func (f *fakeRouter) event(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, s)
}

func (f *fakeRouter) Add(r route.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addErr != nil {
		return f.addErr
	}
	if f.have == nil {
		f.have = map[string]route.Route{}
	}
	f.have[rkey(r.Table, r.Addr)] = r
	f.events = append(f.events, "add "+r.Addr.String())
	return nil
}

func (f *fakeRouter) Del(r route.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.have, rkey(r.Table, r.Addr))
	f.events = append(f.events, "del "+r.Addr.String())
	return nil
}

func (f *fakeRouter) List() (map[uint32][]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uint32][]netip.Addr{}
	for _, r := range f.have {
		out[r.Table] = append(out[r.Table], r.Addr)
	}
	return out, nil
}

func (f *fakeRouter) has(table uint32, addr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.have[rkey(table, netip.MustParseAddr(addr))]
	return ok
}

func (f *fakeRouter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.have)
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

const routeTable = 100

// routeZone: v6only.example.ru has AAAA only (behind a CNAME for cdn.example.ru); dual.example.ru has
// A and AAAA; a.example.ru has A only.
func routeZone() *fakeUp {
	z := zone{
		"v6only.example.ru./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("v6only.example.ru", "2001:db8:1::1", 60)})
		},
		"v6only.example.ru./A": func(q *dns.Msg) *dns.Msg { return nodata(q) },
		"cdn.example.ru./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{
				cnameRR("cdn.example.ru", "edge.example.net", 60),
				aaaaRR("edge.example.net", "2001:db8:1::2", 60),
				aaaaRR("edge.example.net", "2001:db8:1::3", 60),
			})
		},
		"cdn.example.ru./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{cnameRR("cdn.example.ru", "edge.example.net", 60)}, soaRR("example.net", 30))
		},
		"dual.example.ru./AAAA": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aaaaRR("dual.example.ru", "2001:db8:1::4", 60)})
		},
		"dual.example.ru./A": func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR("dual.example.ru", "93.184.216.34", 120)})
		},
	}
	return z.up()
}

type routeEnv struct {
	r  *Resolver
	fr *fakeRouter
	m  *route.Manager
	ck *clock
	ru *route.Rule
}

func newRouteEnv(t *testing.T, up upstreamExchanger, ignoreNative, withRoute bool, lists *Lists, domains, listNames []string) *routeEnv {
	t.Helper()
	env := &routeEnv{fr: &fakeRouter{}, ck: &clock{t: time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)}}
	env.m = route.New(env.fr, slog.New(slog.DiscardHandler), env.ck.Now)
	rule := Rule{Domains: domains, Lists: listNames, Prefix: rulePrefA, IgnoreNative: &ignoreNative}
	if withRoute {
		env.ru = env.m.NewRule("[::1]:53", rulePrefA, route.Spec{Table: routeTable, Dev: "tun0"})
		rule.Route = env.ru
	}
	env.r = NewWithLists(up, wkp, false, []Rule{rule}, lists)
	return env
}

type upstreamExchanger interface {
	Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}

func (e *routeEnv) ask(t *testing.T, name string) (*dns.Msg, bool) {
	t.Helper()
	resp, synth, err := e.r.Resolve(context.Background(), query(name, dns.TypeAAAA))
	if err != nil {
		t.Fatalf("Resolve %s: %v", name, err)
	}
	e.fr.event("write")
	return resp, synth
}

var exRu = []string{"example.ru."}

func TestRouteV6OnlyIgnoreNativeGetsNativeAndRoute(t *testing.T) {
	env := newRouteEnv(t, routeZone(), true, true, nil, exRu, nil)
	resp, synth := env.ask(t, "v6only.example.ru")
	eq(t, aaaaStrings(resp), []string{"2001:db8:1::1"})
	if synth {
		t.Error("native answer reported as synthesized")
	}
	if !env.fr.has(routeTable, "2001:db8:1::1") {
		t.Error("no route installed for the native AAAA")
	}
	// The route is installed before the answer is written.
	eq(t, env.fr.events, []string{"add 2001:db8:1::1", "write"})
}

func TestRouteDualStackIgnoreNativeIsSynthesisWithoutRoute(t *testing.T) {
	env := newRouteEnv(t, routeZone(), true, true, nil, exRu, nil)
	resp, synth := env.ask(t, "dual.example.ru")
	eq(t, aaaaStrings(resp), []string{synthD})
	if !synth {
		t.Error("synth = false")
	}
	if n := env.fr.count(); n != 0 {
		t.Errorf("%d routes installed for a synthesized answer", n)
	}
}

func TestRouteWithoutIgnoreNativeRoutesNativeAnswer(t *testing.T) {
	env := newRouteEnv(t, routeZone(), false, true, nil, exRu, nil)
	resp, _ := env.ask(t, "dual.example.ru")
	eq(t, aaaaStrings(resp), []string{"2001:db8:1::4"})
	if !env.fr.has(routeTable, "2001:db8:1::4") {
		t.Error("native AAAA not routed")
	}
}

func TestRuleWithoutRouteKeepsEmptyAnswer(t *testing.T) {
	env := newRouteEnv(t, routeZone(), true, false, nil, exRu, nil)
	resp, synth := env.ask(t, "v6only.example.ru")
	if len(resp.Answer) != 0 || synth {
		t.Errorf("answer = %v synth=%v, want empty", resp.Answer, synth)
	}
	if n := env.fr.count(); n != 0 {
		t.Errorf("%d routes without a route object", n)
	}
}

func TestRouteCNAMEChainRoutesEveryAAAA(t *testing.T) {
	env := newRouteEnv(t, routeZone(), true, true, nil, exRu, nil)
	resp, _ := env.ask(t, "cdn.example.ru")
	eq(t, aaaaStrings(resp), []string{"2001:db8:1::2", "2001:db8:1::3"})
	for _, a := range []string{"2001:db8:1::2", "2001:db8:1::3"} {
		if !env.fr.has(routeTable, a) {
			t.Errorf("%s not routed", a)
		}
	}
	_, routes, _ := env.m.Snapshot(10)
	for _, ri := range routes {
		if ri.Name != "cdn.example.ru." {
			t.Errorf("route %s recorded for %q, want the question name", ri.Addr, ri.Name)
		}
	}
}

func TestRouteNameOutsideRuleIsNotRouted(t *testing.T) {
	env := newRouteEnv(t, routeZone(), true, true, nil, []string{"other.test."}, nil)
	env.ask(t, "v6only.example.ru")
	if n := env.fr.count(); n != 0 {
		t.Errorf("%d routes for a name no rule matches", n)
	}
}

func TestRouteCacheHitRefreshesExpiry(t *testing.T) {
	up := routeZone()
	env := newRouteEnv(t, cache.New(up, 1<<20, nil), true, true, nil, exRu, nil)
	env.ask(t, "v6only.example.ru")
	_, first, _ := env.m.Snapshot(10)
	calls := up.count()
	env.ck.advance(200 * time.Second)
	env.ask(t, "v6only.example.ru")
	if up.count() != calls {
		t.Fatalf("second query reached the upstream (%d -> %d): not a cache hit", calls, up.count())
	}
	_, second, _ := env.m.Snapshot(10)
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("routes: %d then %d, want 1", len(first), len(second))
	}
	if got := second[0].ExpiresAt.Sub(first[0].ExpiresAt); got != 200*time.Second {
		t.Errorf("expiry moved by %v, want 200s", got)
	}
}

func TestRouteInstallFailureStillAnswersAndCounts(t *testing.T) {
	env := newRouteEnv(t, routeZone(), true, true, nil, exRu, nil)
	env.fr.addErr = errors.New("boom")
	resp, _ := env.ask(t, "v6only.example.ru")
	eq(t, aaaaStrings(resp), []string{"2001:db8:1::1"})
	rules, _, _ := env.m.Snapshot(10)
	if len(rules) != 1 || rules[0].Errors != 1 {
		t.Errorf("rules = %+v, want one error counted", rules)
	}
}

func TestRouteListClearPrunesRoutes(t *testing.T) {
	lists := NewLists([]string{"v6"})
	loadAt(t, lists, "v6", "example.ru\n")
	env := newRouteEnv(t, routeZone(), true, true, lists, nil, []string{"v6"})
	env.ask(t, "v6only.example.ru")
	if !env.fr.has(routeTable, "2001:db8:1::1") {
		t.Fatal("route not installed")
	}
	lists.Clear("v6")
	env.m.Reeval()
	if env.fr.has(routeTable, "2001:db8:1::1") {
		t.Error("route survived the list being cleared")
	}
	if _, routes, _ := env.m.Snapshot(10); len(routes) != 0 {
		t.Errorf("routes after clear: %v", routes)
	}
}

// TestRouteLifetimeUsesCappedTTL: the route clock uses the TTL the client was sent. max_ttl 30 floors
// at 300 s; max_ttl 600 is used as itself.
func TestRouteLifetimeUsesCappedTTL(t *testing.T) {
	now := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	up := &fakeUp{handler: func(q *dns.Msg) (*dns.Msg, error) {
		return reply(q, 0, []dns.RR{aaaaRR(q.Question[0].Name, "2001:db8:1::9", 3600)}), nil
	}}
	for _, tc := range []struct {
		max  uint32
		life time.Duration
	}{
		{max: 30, life: 300 * time.Second},
		{max: 600, life: 600 * time.Second},
	} {
		t.Run(fmt.Sprintf("max_%d", tc.max), func(t *testing.T) {
			fr := &fakeRouter{}
			ck := &clock{t: now}
			m := route.New(fr, slog.New(slog.DiscardHandler), ck.Now)
			ru := m.NewRule("[::1]:53", rulePrefA, route.Spec{Table: routeTable, Dev: "tun0"})
			r := NewWithRules(up, wkp, false, []Rule{{
				Domains: exRu, Prefix: rulePrefA, Route: ru, MaxTTL: tc.max,
			}})
			resp, _, err := r.Resolve(context.Background(), query("v6.example.ru", dns.TypeAAAA))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if len(resp.Answer) != 1 || resp.Answer[0].Header().Ttl != tc.max {
				t.Fatalf("answer TTL = %v, want %d", resp.Answer, tc.max)
			}
			_, routes, _ := m.Snapshot(10)
			if len(routes) != 1 {
				t.Fatalf("%d routes, want 1", len(routes))
			}
			if got := routes[0].ExpiresAt.Sub(now); got != tc.life {
				t.Errorf("route lifetime %v, want %v", got, tc.life)
			}
		})
	}
}
