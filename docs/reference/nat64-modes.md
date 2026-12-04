# circle6-nat64 modes and keys

> Status: draft · Last verified: 2026-11-26 · [AI - grok-4.7]

Keys for `circle6-nat64`. Packet behaviour past a key is [goal.md](goal.md). HTTP bodies are [api-endpoints-nat64.md](api-endpoints-nat64.md).

The binary loads `internal/nat64/config/schema.cue`. That schema is open: a field it does not name is ignored, so one file can also hold circle6-dns64 keys. `nat64.fakeip` is closed: an unknown field inside it fails startup. The process never writes the file. A flag replaces the file for that run only when the flag is present. Needs root or `CAP_NET_ADMIN`, except `--help`, `--version` and `--issue-token`.

## Modes

`proxy` (default). Userspace TCP, UDP and ICMPv6 echo. Each admitted flow is a socket to the IPv4 embedded in the /96. `--mark` is `SO_MARK` on those sockets. ICMP errors are not translated.

`translate`. Packet rewrite, one goroutine, a session table. No per-flow socket. Requires `nat64.pool`. TCP, UDP, ICMP echo, and ICMP errors that quote a known session. Pool ports are 1024–65535. A TCP MSS is clamped to 1440. A non-zero `--mark` is a startup error.

`translate` with `nat64.fakeip` (#233). The same path also rewrites IPv6 to IPv6: a packet for an address in `nat64.fakeip.prefix` leaves as an address in `nat64.fakeip.source` toward the mapped address. The IPv4 path stays. The block is an error in `proxy`. circle6-dns64 fills the table from `dns64.fakeip`. Neither process checks that the two prefixes are the same.

## Process and operator

The process opens a TUN (MTU 1500) and installs the NAT64 /96 on that device. Main table: once, no metric. `--route-table N`: metric 1 in table N, checked every 5s, added again when absent. The route is removed on SIGINT or SIGTERM. No route is installed for the pool, for `nat64.fakeip.prefix`, or for `nat64.fakeip.source`.

| Mode | Process | Operator |
|---|---|---|
| `proxy` | Dials IPv4 TCP and UDP and sends ICMPv4 echo. Sets `--mark` on those sockets. | IPv4 egress for those sockets. A mark needs a policy that picks egress by that mark. |
| `translate` | Rewrites between the /96 and `nat64.pool`. | Routes the pool back to the TUN, SNATs egress, and owns firewall rules and any IPv4 address on the TUN. |
| `fakeip` | Rewrites between `prefix` and `source`. | Routes `nat64.fakeip.prefix` and `nat64.fakeip.source` to the TUN. |

## Flags

`--help` lists every flag. An omitted flag keeps the file or the schema default.

| Flag | Type | Default | Modes |
|---|---|---|---|
| `--config` | path | none | both. CUE file, optional. |
| `--prefix` | IPv6 /96 | `dns64.prefix`, else `64:ff9b::/96` | both. Replaces `dns64.prefix`. /96 only, no bits past /96, bits 64–71 zero (RFC 6052). A listener prefix is not read. `dns64.enabled` is not read. |
| `--mode` | `proxy` or `translate` | `nat64.mode`, else `proxy` | both. Selects the path. |
| `--tun` | string | OS-assigned | both. On darwin the name is `utun` plus a number. |
| `--mark` | uint32, hex or decimal | none | `proxy`. Error in `translate`. Error off Linux. `SO_MARK` on every egress socket. A socket that cannot take the mark is not opened. |
| `--route-table` | decimal 1..4294967295 | main table | both. Error off Linux. Prefix route only. See above. |
| `--max-flows` | decimal, `0` = no cap | `4096` | both. Live TCP+UDP. At the cap a new TCP flow gets RST and a new UDP flow is dropped. In `translate` the cap also counts ICMP echo sessions and fakeip sessions; a new echo at the cap is dropped. |
| `--log-level` | `debug`, `info`, `warn`, `error` | file, else `info` | both. In `translate` there is no `/v1/runtime`, so the level stays. In `proxy`, `/v1/runtime` can change it. |
| `--log-flows` | bool | off | `proxy`: one `flow` line at info (refusals and cap drops included); off, that line is debug. `translate`: WARN when true; `=false` is silent. On above info warns that the info lines are hidden. |
| `--metrics` | bool | `stats.enabled`, else off | `proxy`: start state of the counters. `/v1/metrics`, `/v1/history`, `/v1/errors`, `/v1/top` and `/v1/clients` are 409 while off. `/v1/flows`, `/v1/logs`, and status `flows`, `route`, `egress`, `own_addresses` are not gated. `translate`: WARN when true; `=false` is silent; those counter routes are not registered (404). `--help` names only `/v1/metrics`. |
| `--api-listen` | `[ipv6]:port` | off | both. One address, not `[::]`, not IPv4. Requires the three `api` paths. |
| `--issue-token` | bool | false | both. Print one JWT from `--config`'s `api.jwt_key` and exit. No TUN. |
| `--token-ttl` | duration | `8760h` | both. Lifetime of that JWT. `--help` prints `8760h0m0s`. |
| `--version` | bool | false | both. Print version, commit and build time, and exit. |

## Config keys

| Key | Type | Default | Modes |
|---|---|---|---|
| `dns64.prefix` | string | `64:ff9b::/96` | both. The /96. Overridden by `--prefix`. |
| `nat64.mode` | `proxy` or `translate` | `proxy` | both. Overridden by `--mode` when that flag is present. |
| `nat64.pool` | string | absent | Required in `translate`. Ignored in `proxy`, no warning. One IPv4 address or an inclusive `start-end` (example `192.0.2.1-192.0.2.8`). Empty, IPv6, a CIDR or a reversed range is an error in `translate`. |
| `nat64.fakeip.prefix` | IPv6 CIDR | required in the block | `translate` only. /64 to /120, no host bits, no zone. Must not overlap the NAT64 prefix or `source`. |
| `nat64.fakeip.source` | string | required in the block | `translate` only. One IPv6 unicast or an inclusive `start-end` (example `2001:db8:f::1`). Not a CIDR, not multicast, loopback, `::`, or zoned. Must not overlap either prefix. The range must fit the port window. |
| `nat64.fakeip.ttl` | duration | `10m` | `translate` only. At least `1s`. A mapping expires at the smaller of the PUT `ttl_s` and this value, in whole seconds. |
| `nat64.fakeip.max_entries` | int | `65536` | `translate` only. Positive. A new fake at the cap is rejected; an update of an existing fake is kept. |
| `stats.enabled` | bool | `false` | `proxy` start state of `--metrics`. WARN in `translate` when true. `stats.clients` is not read. |
| `log_level` | enum | `info` | both. Same four words as `--log-level`. The flag wins when set. |
| `api.tls_cert` | path | absent | both. PEM certificate. Required with `--api-listen`. |
| `api.tls_key` | path | absent | both. PEM key. Required with `--api-listen`. |
| `api.jwt_key` | path | absent | both. HMAC key file. Required with `--api-listen` or `--issue-token`. Shared with circle6-dns64 when that process signs fakeip pushes. |

## Ignored, warned, rejected

| Input | Result |
|---|---|
| DNS-only keys (`listen`, `upstreams`, `hosts`, `cache`, `acme`, `dns64.rules`, `dns64.fakeip`, and the rest) | Ignored. |
| `nat64.pool` in `proxy` | Ignored. No warning. |
| `stats.enabled: true`, `--metrics`, or `--log-flows` in `translate` | One WARN each at start when the value is on. |
| `--mark` other than 0 in `translate` | Error: `--mark` cannot be used with mode translate. |
| `--mark` or `--route-table` off Linux | Error naming the flag and the OS, before the TUN opens. |
| `nat64.fakeip` in `proxy` | Error: valid only with mode translate. |
| `nat64.pool` missing or invalid in `translate` | Error on `nat64.pool`. |
| `nat64.fakeip.prefix` overlaps the NAT64 prefix, or `source` overlaps either prefix | Error. |
| Unknown field inside `nat64.fakeip` | Startup error. |
| Unknown field elsewhere | Ignored. |

## `/v1/fakeip`

Registered only in `translate` when `nat64.fakeip` is set. Otherwise 404.

| Method | Path |
|---|---|
| GET | `/v1/fakeip` returns `prefix`, `source`, `entries`, `count`. |
| PUT | `/v1/fakeip` upserts `{fake, real, ttl_s}`. `fake` must sit in `prefix`. |
| DELETE | `/v1/fakeip/<fake>` removes one mapping. |

While the block is set, `/v1/status` adds `fakeip` (`entries`, `no_fakeip_mapping`, `no_session`) and `/v1/config` adds `fakeip` (`prefix`, `source`, `ttl`, `max_entries`).

The circle6-dns64 side is `dns64.fakeip`: `prefix` (/64 to /120), `ttl` (default `10m`), `nat64.api` (`https://[ipv6]:port` of this API), `nat64.ca` (PEM that verifies this API certificate). dns64 signs each push with `api.jwt_key`. Those keys are [dns64-config.md](dns64-config.md).
