# Docs index

> Status: living · Last verified: 2026-12-04 · [AI - grok-4.5]

Product docs inside `circle6/` are **AI for AI**: facts an agent needs to understand and change the code. Humans reading the published tree get `README.md` and `LICENSE` for now (#339). Workshop notes (handoff, live-chain, changelog fragments, owner Russian README) live above this folder and are not copied.

Routing: find the question in the map, open that one doc, stop. A new doc gets a row here in the same PR.

## Doc map

| Question | Doc |
|---|---|
| What is this project for, what is in and out of each stage | `reference/goal.md` |
| Same goal, short | `../README.md` |
| Where is the code for X, which function owns which rule | `codemap/README.md` |
| How to build the macOS app, add a server, where URL, pin and token come from | `reference/macos-app.md` |
| Read-only HTTPS API: flags, `api` config section, setup commands | `reference/api.md` |
| `/v1` endpoint bodies | `reference/api-endpoints.md`, `reference/api-endpoints-dns64.md`, `reference/api-endpoints-nat64.md` |
| What each circle6-nat64 flag and config key does, per mode | `reference/nat64-modes.md` |
| What each circle6-dns64 flag and config key does | `reference/dns64-config.md` |

## Fact owners

| Class of fact | Owner |
|---|---|
| Goal, stage scope, out-of-scope list | `docs/reference/goal.md` (same goal in `README.md`) |
| circle6-nat64 modes, flags and config keys | `docs/reference/nat64-modes.md` |
| circle6-dns64 flags and config keys | `docs/reference/dns64-config.md` |
| How to build | `README.md` |
| Where the code lives | `docs/codemap/` |
| Public release notes | tag / GitHub Release on the public repo (not this tree) |
| Workshop change fragments | repo-root `docs/work/changelog.d/` (not copied) |
