package main

import (
	"log/slog"
	"time"

	"github.com/venus-8/circle6/internal/api"
	"github.com/venus-8/circle6/internal/config"
	"github.com/venus-8/circle6/internal/dns64"
)

// fakeTokenTTL is the bearer token dns64 mints for each PUT to the nat64 API.
// The nat64 process checks it with the same api.jwt_key.
const fakeTokenTTL = time.Minute

// startFakeIP builds the fake-address table when dns64.fakeip is set. The token is signed with
// api.Mint, the same signer as --issue-token. Nil when the block is absent.
func startFakeIP(cfg *config.Config, rt *config.Runtime, log *slog.Logger) (*dns64.FakeTable, error) {
	if rt.FakeIP == nil {
		return nil, nil
	}
	key, err := api.LoadKey(cfg.API.JWTKey)
	if err != nil {
		return nil, err
	}
	client := dns64.NewFakeClient(rt.FakeIP.API, rt.FakeIP.Roots, func(now time.Time) (string, error) {
		return api.Mint(key, fakeTokenTTL, now)
	})
	tab, err := dns64.NewFakeTable(rt.FakeIP.Prefix, rt.FakeIP.TTL, 0, log, nil, client.Push)
	if err != nil {
		return nil, err
	}
	tab.SetDualStack(rt.FakeIP.DualStack)
	return tab, nil
}

func fakeIPReport(t *dns64.FakeTable) api.FakeIPReport {
	v := t.View()
	rep := api.FakeIPReport{Prefix: v.Prefix, Count: v.Count, Entries: make([]api.FakeIPEntry, len(v.Entries))}
	for i, e := range v.Entries {
		rep.Entries[i] = api.FakeIPEntry{Fake: e.Fake, Real: e.Real, ExpiresInS: e.ExpiresIn}
	}
	return rep
}
