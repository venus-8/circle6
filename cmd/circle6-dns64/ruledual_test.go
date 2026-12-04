package main

import (
	"net/netip"
	"testing"

	"github.com/venus-8/circle6/internal/config"
)

func TestRuleDualStackRuleCopy(t *testing.T) {
	yes := true
	no := false
	got := dns64Rule(config.RuntimeRule{
		Domains:      []string{"example.test."},
		Lists:        []string{"stay-v4"},
		Prefix:       netip.MustParsePrefix("2001:db8:a::/96"),
		IgnoreNative: &yes,
		MaxTTL:       30,
		NoA:          true,
		DualStack:    &no,
	})
	if got.DualStack == nil || *got.DualStack || !got.NoA || got.MaxTTL != 30 ||
		got.IgnoreNative == nil || !*got.IgnoreNative ||
		got.Prefix.String() != "2001:db8:a::/96" || len(got.Domains) != 1 || got.Domains[0] != "example.test." ||
		len(got.Lists) != 1 || got.Lists[0] != "stay-v4" {
		t.Fatalf("%+v", got)
	}
	on := dns64Rule(config.RuntimeRule{
		Prefix:    netip.MustParsePrefix("64:ff9b::/96"),
		DualStack: &yes,
	})
	if on.DualStack == nil || !*on.DualStack {
		t.Fatal("true dual_stack dropped")
	}
	if absent := dns64Rule(config.RuntimeRule{Prefix: netip.MustParsePrefix("64:ff9b::/96")}); absent.DualStack != nil {
		t.Fatal("absent dual_stack copied as set")
	}
}
