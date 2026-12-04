package dns64

import (
	"context"
	"net/netip"
	"testing"

	"github.com/miekg/dns"

	"github.com/venus-8/circle6/internal/cache"
)

var (
	rulePrefA = netip.MustParsePrefix("2001:db8:a::/96")
	rulePrefB = netip.MustParsePrefix("2001:db8:b::/96")
)

// ruleZone answers A 93.184.216.34 for every name used below and no native AAAA, except
// native.example.ru which also has AAAA 2001:db8::1.
func ruleZone() *fakeUp {
	z := zone{}
	for _, n := range []string{"example.ru", "a.b.example.ru", "badexample.ru", "deep.sub.example.ru", "sub.example.ru", "example.net", "native.example.ru"} {
		z[n+"./A"] = func(q *dns.Msg) *dns.Msg {
			return reply(q, 0, []dns.RR{aRR(q.Question[0].Name, "93.184.216.34", 120)})
		}
		z[n+"./AAAA"] = func(q *dns.Msg) *dns.Msg { return nodata(q) }
	}
	z["native.example.ru./AAAA"] = func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{aaaaRR("native.example.ru", "2001:db8::1", 60)})
	}
	return z.up()
}

func resolveWith(t *testing.T, r *Resolver, name string, qtype uint16) (*dns.Msg, bool) {
	t.Helper()
	resp, synth, err := r.Resolve(context.Background(), query(name, qtype))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return resp, synth
}

func TestRulesMatchedNameUsesRulePrefix(t *testing.T) {
	r := NewWithRules(ruleZone(), wkp, false, []Rule{{Domains: []string{"example.ru."}, Prefix: rulePrefA}})
	for _, name := range []string{"example.ru", "EXAMPLE.ru", "a.b.example.ru"} {
		resp, synth := resolveWith(t, r, name, dns.TypeAAAA)
		eq(t, aaaaStrings(resp), []string{"2001:db8:a::5db8:d822"})
		if !synth {
			t.Errorf("%s: synth = false", name)
		}
	}
}

func TestRulesNonMatchingUsesListenerPrefix(t *testing.T) {
	r := NewWithRules(ruleZone(), wkp, false, []Rule{{Domains: []string{"example.ru."}, Prefix: rulePrefA}})
	for _, name := range []string{"badexample.ru", "example.net"} {
		resp, _ := resolveWith(t, r, name, dns.TypeAAAA)
		eq(t, aaaaStrings(resp), []string{"64:ff9b::5db8:d822"})
	}
}

func TestRulesLongestSuffixWins(t *testing.T) {
	rules := []Rule{
		{Domains: []string{"example.ru."}, Prefix: rulePrefA},
		{Domains: []string{"sub.example.ru."}, Prefix: rulePrefB},
	}
	r := NewWithRules(ruleZone(), wkp, false, rules)
	for name, want := range map[string]string{
		"deep.sub.example.ru": "2001:db8:b::5db8:d822",
		"sub.example.ru":      "2001:db8:b::5db8:d822",
		"example.ru":          "2001:db8:a::5db8:d822",
		"a.b.example.ru":      "2001:db8:a::5db8:d822",
	} {
		resp, _ := resolveWith(t, r, name, dns.TypeAAAA)
		eq(t, aaaaStrings(resp), []string{want})
	}
	// The order of the list does not decide.
	r = NewWithRules(ruleZone(), wkp, false, []Rule{rules[1], rules[0]})
	resp, _ := resolveWith(t, r, "deep.sub.example.ru", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8:b::5db8:d822"})
}

func TestRulesIgnoreNativeOnlyForMatchedName(t *testing.T) {
	yes := true
	r := NewWithRules(ruleZone(), wkp, false, []Rule{{Domains: []string{"native.example.ru."}, Prefix: rulePrefA, IgnoreNative: &yes}})
	// Matched: the native AAAA is dropped and the name is synthesized from A.
	resp, synth := resolveWith(t, r, "native.example.ru", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8:a::5db8:d822"})
	if !synth {
		t.Error("matched name: synth = false")
	}
	// Not matched: the resolver's own ignore_native (off) keeps a native AAAA elsewhere.
	up := zone{"other.test./AAAA": func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{aaaaRR("other.test", "2001:db8::2", 60)})
	}}.up()
	r = NewWithRules(up, wkp, false, []Rule{{Domains: []string{"native.example.ru."}, Prefix: rulePrefA, IgnoreNative: &yes}})
	resp, synth = resolveWith(t, r, "other.test", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8::2"})
	if synth {
		t.Error("unmatched name: synth = true")
	}
}

func TestRulesUnsetIgnoreNativeKeepsResolversValue(t *testing.T) {
	rules := []Rule{{Domains: []string{"native.example.ru."}, Prefix: rulePrefA}}
	resp, synth := resolveWith(t, NewWithRules(ruleZone(), wkp, false, rules), "native.example.ru", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8::1"})
	if synth {
		t.Error("resolver off, rule unset: native AAAA must pass")
	}
	resp, synth = resolveWith(t, NewWithRules(ruleZone(), wkp, true, rules), "native.example.ru", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8:a::5db8:d822"})
	if !synth {
		t.Error("resolver on, rule unset: want synthesis")
	}
	// A rule may also switch it off for its names while the resolver has it on.
	no := false
	rules[0].IgnoreNative = &no
	resp, _ = resolveWith(t, NewWithRules(ruleZone(), wkp, true, rules), "native.example.ru", dns.TypeAAAA)
	eq(t, aaaaStrings(resp), []string{"2001:db8::1"})
}

func TestRulesDoNotTurnDNS64On(t *testing.T) {
	r := NewWithRules(ruleZone(), netip.Prefix{}, false, []Rule{{Domains: []string{"example.ru."}, Prefix: rulePrefA}})
	resp, synth := resolveWith(t, r, "example.ru", dns.TypeAAAA)
	if synth || len(aaaaStrings(resp)) != 0 {
		t.Errorf("synth=%v answer=%v, want the plain upstream reply", synth, resp.Answer)
	}
}

func TestRulesNoRulesSameAsNew(t *testing.T) {
	a, as := resolveWith(t, NewWithRules(ruleZone(), wkp, false, nil), "example.ru", dns.TypeAAAA)
	b, bs := resolveWith(t, New(ruleZone(), wkp), "example.ru", dns.TypeAAAA)
	eq(t, aaaaStrings(a), aaaaStrings(b))
	if as != bs {
		t.Errorf("synth %v vs %v", as, bs)
	}
}

func TestRulesPTRUnderRulePrefix(t *testing.T) {
	up := zone{"34.216.184.93.in-addr.arpa./PTR": func(q *dns.Msg) *dns.Msg {
		return reply(q, 0, []dns.RR{&dns.PTR{Hdr: hdr("34.216.184.93.in-addr.arpa", dns.TypePTR, 300), Ptr: "host.example."}})
	}}.up()
	r := NewWithRules(up, wkp, false, []Rule{{Domains: []string{"example.ru."}, Prefix: rulePrefA}})
	for _, addr := range []string{"2001:db8:a::5db8:d822", "64:ff9b::5db8:d822"} {
		name := ptrName(t, addr)
		resp, _ := resolveWith(t, r, name, dns.TypePTR)
		if len(resp.Answer) != 2 {
			t.Fatalf("%s: answer = %v", addr, resp.Answer)
		}
		if c, ok := resp.Answer[0].(*dns.CNAME); !ok || c.Target != "34.216.184.93.in-addr.arpa." {
			t.Errorf("%s: answer[0] = %v", addr, resp.Answer[0])
		}
	}
	// An address under neither prefix still goes upstream untouched.
	before := up.count()
	resolveWith(t, r, ptrName(t, "2001:db8:c::5db8:d822"), dns.TypePTR)
	if got := up.last().Question[0].Name; got != ptrName(t, "2001:db8:c::5db8:d822") || up.count() != before+1 {
		t.Errorf("foreign prefix PTR was rewritten: upstream asked %q", got)
	}
}

// A shared answer cache sits under the resolvers and is keyed by the upstream question, so a
// synthesized answer built with one listener's rules is never stored in it.
func TestRulesCacheDoesNotLeakAcrossListeners(t *testing.T) {
	c := cache.New(ruleZone(), 1<<20, nil)
	withRule := NewWithRules(c, wkp, false, []Rule{{Domains: []string{"example.ru."}, Prefix: rulePrefA}})
	plain := New(c, wkp)
	otherRule := NewWithRules(c, wkp, false, []Rule{{Domains: []string{"example.ru."}, Prefix: rulePrefB}})
	for i := 0; i < 2; i++ { // second pass is served from the cache
		resp, _ := resolveWith(t, withRule, "example.ru", dns.TypeAAAA)
		eq(t, aaaaStrings(resp), []string{"2001:db8:a::5db8:d822"})
		resp, _ = resolveWith(t, plain, "example.ru", dns.TypeAAAA)
		eq(t, aaaaStrings(resp), []string{"64:ff9b::5db8:d822"})
		resp, _ = resolveWith(t, otherRule, "example.ru", dns.TypeAAAA)
		eq(t, aaaaStrings(resp), []string{"2001:db8:b::5db8:d822"})
	}
}
