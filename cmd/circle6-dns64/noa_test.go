package main

import (
	"net/netip"
	"testing"

	"github.com/venus-8/circle6/internal/config"
)

func TestNoARuleCopy(t *testing.T) {
	yes := true
	got := dns64Rule(config.RuntimeRule{
		Domains:      []string{"example.ru."},
		Lists:        []string{"ru-direct"},
		Prefix:       netip.MustParsePrefix("2001:db8:a::/96"),
		IgnoreNative: &yes,
		MaxTTL:       30,
		NoA:          true,
	})
	if !got.NoA || got.MaxTTL != 30 || got.IgnoreNative == nil || !*got.IgnoreNative ||
		got.Prefix.String() != "2001:db8:a::/96" || len(got.Domains) != 1 || got.Domains[0] != "example.ru." ||
		len(got.Lists) != 1 || got.Lists[0] != "ru-direct" {
		t.Fatalf("%+v", got)
	}
	if off := dns64Rule(config.RuntimeRule{Prefix: netip.MustParsePrefix("64:ff9b::/96")}); off.NoA {
		t.Fatal("absent no_a copied as true")
	}
}
