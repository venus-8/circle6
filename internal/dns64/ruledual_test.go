package dns64

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/dns64/route"
)

const (
	ruleDualReal = "2001:db8:9::1"
	ruleDualA    = "93.184.216.34"
)

// ruleDualUp answers each name with one native AAAA and, when a is set, one A.
// An empty aaaa or a is NODATA for that type.
func ruleDualUp(names []string, aaaa, a string) *fakeUp {
	z := zone{}
	for _, n := range names {
		name := n
		if aaaa != "" {
			z[name+"./AAAA"] = func(q *dns.Msg) *dns.Msg {
				return reply(q, 0, []dns.RR{aaaaRR(name, aaaa, 100)})
			}
		} else {
			z[name+"./AAAA"] = func(q *dns.Msg) *dns.Msg { return nodata(q) }
		}
		if a != "" {
			z[name+"./A"] = func(q *dns.Msg) *dns.Msg {
				return reply(q, 0, []dns.RR{aRR(name, a, 120)})
			}
		} else {
			z[name+"./A"] = func(q *dns.Msg) *dns.Msg { return nodata(q) }
		}
	}
	return z.up()
}

func ruleDualTable(t *testing.T, on bool) (*FakeTable, *putLog) {
	t.Helper()
	rec := &putLog{}
	ts := startNAT(t, rec)
	tab := natTable(t, ts, poolOf(t, ts), 10*time.Minute, 0, nil, nil, nil)
	tab.SetDualStack(on)
	return tab, rec
}

func ruleDualResolver(up *fakeUp, tab *FakeTable, domain string, flag *bool, lists *Lists, listNames []string) *Resolver {
	rule := Rule{Prefix: rulePrefA, DualStack: flag, Lists: listNames}
	if domain != "" {
		rule.Domains = []string{domain}
	}
	return attach(NewWithLists(up, wkp, true, []Rule{rule}, lists), tab)
}

func assertSynthD(t *testing.T, resp *dns.Msg, synth bool) {
	t.Helper()
	eq(t, aaaaStrings(resp), []string{synthD})
	if !synth {
		t.Fatal("want synthesized")
	}
}

func assertRuleFake(t *testing.T, resp *dns.Msg, synth bool, want netip.Addr) {
	t.Helper()
	got := aaaaStrings(resp)
	if !synth || len(got) != 1 || got[0] != want.String() {
		t.Fatalf("synth=%v answer=%v want fake %s", synth, got, want)
	}
	if !netip.MustParsePrefix("2001:db8:f::/64").Contains(want) {
		t.Fatalf("fake %s outside the fake prefix", want)
	}
}

// Global dual_stack on, rule false: a matched dual-stack name is synthesized into
// the rule prefix and nothing is PUT. The same name with no rule is faked.
func TestRuleDualStackFalseSynthesizesMatched(t *testing.T) {
	tab, rec := ruleDualTable(t, true)
	real := netip.MustParseAddr(ruleDualReal)
	wantFake := tab.addrAt(tab.start(real))
	up := ruleDualUp([]string{"cdn.example.test"}, ruleDualReal, ruleDualA)
	no := false
	matched := ruleDualResolver(up, tab, "example.test.", &no, nil, nil)
	resp, synth := resolveWith(t, matched, "cdn.example.test", dns.TypeAAAA)
	assertSynthD(t, resp, synth)
	if rec.n() != 0 || tab.View().Count != 0 {
		t.Fatalf("matched puts=%d rows=%d answer=%v", rec.n(), tab.View().Count, aaaaStrings(resp))
	}
	open := attach(NewIgnoringNative(up, wkp), tab)
	resp, synth = resolveWith(t, open, "cdn.example.test", dns.TypeAAAA)
	assertRuleFake(t, resp, synth, wantFake)
	if rec.n() != 1 {
		t.Fatalf("unlisted puts=%d, want 1", rec.n())
	}
}

// Rule false does not change an AAAA-only name: there is no A to synthesize from.
func TestRuleDualStackFalseAAAAOnlyFakes(t *testing.T) {
	tab, rec := ruleDualTable(t, true)
	real := netip.MustParseAddr("2001:db8:9::7")
	want := tab.addrAt(tab.start(real))
	up := ruleDualUp([]string{"v6.example.test"}, "2001:db8:9::7", "")
	no := false
	r := ruleDualResolver(up, tab, "example.test.", &no, nil, nil)
	resp, synth := resolveWith(t, r, "v6.example.test", dns.TypeAAAA)
	assertRuleFake(t, resp, synth, want)
	if rec.n() != 1 {
		t.Fatalf("puts %d, want 1", rec.n())
	}
}

// Rule true fakes a dual-stack name even when the global key is off.
// A name the rule does not match stays synthesized.
func TestRuleDualStackTrueOverridesGlobalOff(t *testing.T) {
	tab, rec := ruleDualTable(t, false)
	real := netip.MustParseAddr(ruleDualReal)
	want := tab.addrAt(tab.start(real))
	up := ruleDualUp([]string{"cdn.example.test", "other.example"}, ruleDualReal, ruleDualA)
	yes := true
	r := ruleDualResolver(up, tab, "example.test.", &yes, nil, nil)
	resp, synth := resolveWith(t, r, "cdn.example.test", dns.TypeAAAA)
	assertRuleFake(t, resp, synth, want)
	if rec.n() != 1 {
		t.Fatalf("matched puts %d, want 1", rec.n())
	}
	resp, synth = resolveWith(t, r, "other.example", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{synthDual})
	if !synth || rec.n() != 1 {
		t.Fatalf("unlisted synth=%v puts=%d answer=%v", synth, rec.n(), aaaaStrings(resp))
	}
}

// An absent rule field inherits the global flag, both values. On still fakes.
// Off still synthesizes into the rule prefix and does not PUT.
func TestRuleDualStackAbsentInheritsGlobal(t *testing.T) {
	up := ruleDualUp([]string{"cdn.example.test"}, ruleDualReal, ruleDualA)
	t.Run("on", func(t *testing.T) {
		tab, rec := ruleDualTable(t, true)
		want := tab.addrAt(tab.start(netip.MustParseAddr(ruleDualReal)))
		r := ruleDualResolver(up, tab, "example.test.", nil, nil, nil)
		resp, synth := resolveWith(t, r, "cdn.example.test", dns.TypeAAAA)
		assertRuleFake(t, resp, synth, want)
		if rec.n() != 1 {
			t.Fatalf("puts %d, want 1", rec.n())
		}
	})
	t.Run("off", func(t *testing.T) {
		tab, rec := ruleDualTable(t, false)
		r := ruleDualResolver(up, tab, "example.test.", nil, nil, nil)
		resp, synth := resolveWith(t, r, "cdn.example.test", dns.TypeAAAA)
		assertSynthD(t, resp, synth)
		if rec.n() != 0 || tab.View().Count != 0 {
			t.Fatalf("puts=%d rows=%d", rec.n(), tab.View().Count)
		}
	})
}

// A list entry added after start is the match that turns dual_stack false on.
func TestRuleDualStackRuntimeList(t *testing.T) {
	tab, rec := ruleDualTable(t, true)
	want := tab.addrAt(tab.start(netip.MustParseAddr(ruleDualReal)))
	up := ruleDualUp([]string{"later.example.test", "a.later.example.test"}, ruleDualReal, ruleDualA)
	lists := NewLists([]string{"stay-v4"})
	no := false
	r := ruleDualResolver(up, tab, "", &no, lists, []string{"stay-v4"})
	resp, synth := resolveWith(t, r, "later.example.test", dns.TypeAAAA)
	assertRuleFake(t, resp, synth, want)
	if rec.n() != 1 {
		t.Fatalf("before load puts %d, want 1", rec.n())
	}
	loadAt(t, lists, "stay-v4", "later.example.test\n")
	resp, synth = resolveWith(t, r, "later.example.test", dns.TypeAAAA)
	assertSynthD(t, resp, synth)
	resp, synth = resolveWith(t, r, "a.later.example.test", dns.TypeAAAA)
	assertSynthD(t, resp, synth)
	if rec.n() != 1 {
		t.Fatalf("after load puts %d, want no new PUT", rec.n())
	}
}

// A rule with route keeps today's answer whether its dual_stack is false or true.
func TestRuleDualStackRouteUnchanged(t *testing.T) {
	for _, on := range []bool{false, true} {
		t.Run(fmt.Sprintf("%v", on), func(t *testing.T) {
			var puts int
			tab := stubTable(t, "2001:db8:f::/64", time.Minute, 0, nil, nil, func(context.Context, netip.Addr, netip.Addr, int64) error {
				puts++
				return nil
			})
			tab.SetDualStack(true)
			env := &routeEnv{fr: &fakeRouter{}, ck: &clock{t: time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)}}
			env.m = route.New(env.fr, slog.New(slog.DiscardHandler), env.ck.Now)
			ru := env.m.NewRule("[::1]:53", rulePrefA, route.Spec{Table: routeTable, Dev: "tun0"})
			yes := true
			flag := on
			env.r = attach(NewWithRules(routeZone(), wkp, false, []Rule{{
				Domains: exRu, Prefix: rulePrefA, IgnoreNative: &yes, Route: ru, DualStack: &flag,
			}}), tab)
			resp, synth := env.ask(t, "v6only.example.ru")
			eq(t, aaaaStrings(resp), []string{"2001:db8:1::1"})
			if synth || puts != 0 || !env.fr.has(routeTable, "2001:db8:1::1") {
				t.Fatalf("v6only synth=%v puts=%d routed=%v", synth, puts, env.fr.has(routeTable, "2001:db8:1::1"))
			}
			resp, synth = env.ask(t, "dual.example.ru")
			eq(t, aaaaStrings(resp), []string{synthD})
			if !synth || puts != 0 || env.fr.count() != 1 {
				t.Fatalf("dual synth=%v puts=%d routes=%d answer=%v", synth, puts, env.fr.count(), aaaaStrings(resp))
			}
		})
	}
}
