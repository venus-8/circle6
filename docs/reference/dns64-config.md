# circle6-dns64 flags and config keys

> Status: draft · Last verified: 2026-11-26 · [AI - grok-4.7]

Keys for `circle6-dns64`. Synthesis past a key is [goal.md](goal.md). Endpoint bodies are [api.md](api.md) and [api-endpoints-dns64.md](api-endpoints-dns64.md).

The binary loads the closed schema `internal/config/schema.cue`. An unknown field fails startup, except the open `nat64` block, which this process does not read. The process never writes the file. A flag replaces the file for that run only when the flag is present. Listen and upstream addresses are IPv6. An IPv4 address there is a startup error. IPv4 is accepted only as record data (`hosts`, A records).

With no file, `listen` is `[::1]:5300` and `upstreams` is empty, so `--upstream` is required before the process serves.

## Flags

| Flag | Type | Default | Effect |
|---|---|---|---|
| `--config` | path | none | CUE file. Optional. |
| `--listen` | `[ipv6]:port`, repeatable | file, else `[::1]:5300` | Replaces the whole `listen` list. String form only. An object with per-listener `dns64` or `tls` is file-only. |
| `--upstream` | URL, repeatable | file | Replaces the whole `upstreams` list. At least one upstream is required. |
| `--dns64` | bool | on | Global DNS64 for this run. `--dns64=false` turns it off. A listener field in the file wins. |
| `--dns64-prefix` | IPv6 /96 | `64:ff9b::/96` | Sets the global prefix and turns global DNS64 on, unless `--dns64=false` is also set. |
| `--timeout` | duration | `2s` | Per upstream attempt. Must be positive. |
| `--health-interval` | duration | `5m` | How often every upstream is probed. Must be positive. |
| `--cache-mb` | int | `8` | Answer-cache limit in MiB. `0` disables it. Applied only when the flag is present; `--help` does not print `8`. |
| `--client-stats` | bool | on | Per-client counts and `/v1/clients`. `--client-stats=false` turns them off. Counts only while metrics are on. |
| `--metrics` | bool | `stats.enabled`, else off | Start state of `/v1/metrics`, `/v1/top`, `/v1/errors`, `/v1/clients` and the debug `stats` line. `/v1/runtime` can switch it. |
| `--log-queries` | bool | off | One `query` line per query, at info. A level above info hides the lines and warns. |
| `--log-level` | `debug`, `info`, `warn`, `error` | `info` | `--log-level` wins over the file when set. `/v1/runtime` can change it. |
| `--api-listen` | `[ipv6]:port` | off | HTTPS API. One address, not `[::]`, not IPv4. Requires the three `api` paths. |
| `--issue-token` | bool | false | Print one JWT from `--config`'s `api.jwt_key` and exit. |
| `--token-ttl` | duration | `8760h` | Lifetime of that JWT. `--help` prints `8760h0m0s`. |
| `--version` | bool | false | Print version, commit and build time, and exit. |

## `listen`

Global. A list. Each entry is a string `"[ipv6]:port"` or an object. The same address and port twice is an error. A zone inside the literal is allowed (`[fe80::1%zone]:5300`).

| Key | Where | Type | Default | Effect |
|---|---|---|---|---|
| `address` | object | IPv6 literal | required | Brackets optional. |
| `port` | object | 1..65535 | `53`, or `853` when `tls` is set | |
| `dns64.enabled` | listener | bool | inherits global | Explicit false wins over a listener `prefix`. |
| `dns64.prefix` | listener | IPv6 /96 | inherits global | Alone turns DNS64 on for this listener. Same /96 rules as the global prefix. |
| `dns64.ignore_native` | listener | bool | inherits global | Does not turn DNS64 on. Applies only while DNS64 is on. |
| `dns64.negative_max_ttl` | listener | int seconds | inherits global | No default of its own. `0` turns the cap off here. `0..604800`. |
| `dns64.rules` | listener | list of rules | inherits global | A present list, including an empty one, replaces the global list for this listener. |
| `tls.cert`, `tls.key` | listener | path | required unless `acme` | PEM, loaded at startup. Forbidden when `tls.acme` is true. |
| `tls.name` | listener | domain | required when `tls` is set | Certificate name. DDR target. |
| `tls.ddr` | listener | bool | `true` | Advertise this DoT listener in DDR. |
| `tls.acme` | listener | bool | absent | Obtain the certificate from the `acme` section. `acme` is then required. |

A `tls` listener is TCP only, ALPN `dot`. Plain listeners are UDP and TCP.

## `upstreams`

Global. A list of objects. The flag form is `udp://[ipv6][:port]`, `tcp://[ipv6][:port]`, or `tls://[ipv6][:port]#tls_name`. A zone in the brackets may be raw (`%zone`) or RFC 6874 (`%25zone`).

| Key | Type | Default | Effect |
|---|---|---|---|
| `address` | IPv6 literal | required | No brackets in the object form. |
| `port` | 1..65535 | `53` for `udp` and `tcp`, `853` for `tls` | |
| `protocol` | `udp`, `tcp`, `tls` | `udp` | `udp` retries the query over TCP when the answer is truncated. `tcp` is TCP only. |
| `tls_name` | string | required for `tls` | Server name. The `#name` of the flag form. |

## `dns64`

Global block. Absent fields take the defaults below, including when the whole block is absent.

| Key | Where | Type | Default | Effect |
|---|---|---|---|---|
| `enabled` | global | bool | `true` | Synthesis on this process, except a listener that sets its own `enabled`. |
| `prefix` | global | string | `64:ff9b::/96` | IPv6 /96, no bits past /96, bits 64–71 zero. Not checked when DNS64 is off. |
| `ignore_native` | global | bool | `false` | A real AAAA is returned. `true`: only synthesized AAAA. Does not turn DNS64 on. |
| `negative_max_ttl` | global | int seconds | `60` | Caps the SOA TTL and SOA MINIMUM of NODATA and NXDOMAIN. `0` turns the cap off. `0..604800`. A listener value replaces it. Applied even when DNS64 is off for that listener. |
| `rules` | global or listener | list | absent | Per-name prefix. A rule does not turn DNS64 on. See below. |
| `lists` | global only | map | absent | File seeds for runtime domain lists (#296). |
| `fakeip` | global only | object | absent (off) | Fake AAAA for an IPv6-only name (#233). |

### Rule

Allowed on the global `dns64` block and on a listener `dns64` block. `domains` or `lists` (or both) is required. `prefix` is required.

| Key | Type | Default | Effect |
|---|---|---|---|
| `domains` | domain names | empty | The name and its subdomains. Case-insensitive. |
| `lists` | list names | empty | Names of runtime lists. A name is lower-case letters, digits and `-`, 1..63 characters, not starting with `-`. |
| `prefix` | IPv6 /96 | required | Synthesis prefix for a match. Same /96 checks as `dns64.prefix`. |
| `ignore_native` | bool | inherit the DNS64 mode | Set, it replaces `ignore_native` for the match. |
| `no_a` | bool | `false` | A for a match is NODATA. `ipv4hint` and `ipv6hint` are stripped from HTTPS and SVCB. AAAA is unchanged (#295). |
| `dual_stack` | bool | inherit `dns64.fakeip.dual_stack` | Set, it replaces the global key for a match. `false`: a name with a native global AAAA and an A is synthesized into this prefix and not faked; an AAAA-only name is still faked. `true`: faked even when the global key is false. Absent inherits. A rule with `route` is unchanged (#302). |
| `max_ttl` | int seconds | `60` | Caps answer and authority RR TTLs, and an SOA MINIMUM, for a match. `0` turns the cap off. `0..604800` (#281). |
| `route` | object | absent | Linux only. A `/128` for each native AAAA of a match, before the answer is sent. Off Linux the process exits. `rtm_protocol` 212 (#272). |
| `route.table` | int | required | `1..4294967295`, not 253, 254 or 255. Two rules on one table must use the same `dev` and `via`. |
| `route.dev` | string | required | Non-empty device name. |
| `route.via` | IPv6 literal | absent | Optional gateway. No zone. |

With `ignore_native`, an IPv6-only name is answered with its native AAAA and that AAAA is routed. A dual-stack name stays synthesized. A synthesized address is not routed.

### `dns64.lists`

Global only. `lists: { "<name>": { file: "<path>" } }`. A relative `file` is joined to the config file's directory at startup. The text is the same parser and the same caps as `PUT /v1/lists/<name>`: 8 MiB, 500000 entries. A missing, unreadable, over-cap or rejected file is a startup error naming the key and the path. A key that no rule's `lists` names is a startup error. The API then edits the memory copy. A restart reads the file again. The file is never written.

### `dns64.fakeip`

Global only. Off when absent. With `ignore_native` and no A to synthesize from, each native global AAAA is replaced by an address in `prefix` (at most 8 per answer). Each one is PUT to the nat64 `/v1/fakeip` before the answer is written. A push that fails is left out. If none remain, the answer is NODATA. With `dual_stack` (default false) the same replacement runs for a name that also has an A, before synthesis; a failed push or no fake then keeps the synthesized AAAA. A rule with `route` stays on today's answer. A rule field `dual_stack` replaces this key for a matched name; absent inherits it. The in-process table holds at most 65536 rows (fixed, not a key).

| Key | Type | Default | Effect |
|---|---|---|---|
| `prefix` | IPv6 CIDR | required | /64 to /120, no host bits, no zone. Not compared with `nat64.fakeip.prefix`. |
| `ttl` | duration | `10m` | Positive. Sent as `ttl_s`. nat64 may store a shorter value. |
| `dual_stack` | bool | `false` | Also fake a name that has an A. A failed push falls back to A synthesis. |
| `nat64.api` | URL | required | `https://[ipv6]:port` of circle6-nat64. No path, query, user or zone. |
| `nat64.ca` | path | required | PEM file with at least one certificate. The path is what config shows. |

`api.jwt_key` is required with this block: a readable file of at least 32 bytes after trimming. dns64 signs a one-minute bearer token for each push. `GET /v1/fakeip` on this process is registered only while the block is set. The nat64 keys are [nat64-modes.md](nat64-modes.md).

## Other sections

| Key | Where | Type | Default | Effect |
|---|---|---|---|---|
| `hosts` | global | map of name to addresses | absent | Static records. See local answers. |
| `cache.max_mb` | global | int ≥ 0 | `8` | MiB. `0` disables the cache. `--cache-mb` replaces it when given. |
| `stats.enabled` | global | bool | `false` | Start state of metrics. `--metrics` replaces it when given. |
| `stats.clients` | global | bool | `true` | `/v1/clients` while metrics are on. `--client-stats` replaces it when given. |
| `log_queries` | global | bool | `false` | Same as `--log-queries`. |
| `log_level` | global | enum | `info` | Same four words as `--log-level`. |
| `timeout` | global | duration | `2s` | Same as `--timeout`. |
| `health_interval` | global | duration | `5m` | Same as `--health-interval`. |
| `api.tls_cert` | global | path | absent | PEM. Required with `--api-listen`. |
| `api.tls_key` | global | path | absent | PEM. Required with `--api-listen`. |
| `api.jwt_key` | global | path | absent | HMAC key. Required with `--api-listen`, `--issue-token`, or `dns64.fakeip`. |
| `acme.email` | global | string | required if `acme` is set | Contact. The section is optional. |
| `acme.cache` | global | path | required if `acme` is set | Directory the process may create. The CUE file is not written. |
| `acme.directory` | global | URL | `https://acme-v02.api.letsencrypt.org/directory` | ACME directory. |
| `acme.listen` | global | `[ipv6]:port` | `[::]:80` | HTTP-01 on `tcp6` with `IPV6_V6ONLY`. `[::]` is allowed here. It is not allowed on `--api-listen`. |

`acme` is read when a listener sets `tls.acme: true`. The certificate is obtained before listeners open. Names are the `tls.name` values of those listeners.

## Local answers

Nothing in this list is forwarded. Order on a listener: DDR, then `hosts`, then the resolver.

| Name | When | Answer |
|---|---|---|
| `ipv4only.arpa` | any type except DS | Local. A is `192.0.0.170` and `192.0.0.171`. AAAA, only while DNS64 is on for that listener, is those two addresses embedded in that prefix. Any other type is NOERROR with no answer. TTL 3600. DS is forwarded. |
| a name under `ipv4only.arpa` | always | NXDOMAIN, local. |
| PTR of those embedded addresses | DNS64 on, and the address is one of the two | Local CNAME to the `in-addr.arpa` name plus PTR to `ipv4only.arpa`. TTL 3600. |
| `_dns.resolver.arpa` | a DoT listener has `tls.ddr: true` | One SVCB per such listener, ALPN `dot`, the bound port. TTL 300. Other types of this name: NOERROR, empty. |
| `resolver.arpa` | any name in that zone | Not forwarded. Names under the zone other than the DDR name: NXDOMAIN. |
| `tls.name` AAAA | each DoT listener | The listener's bound addresses. Other types of that name go on. TTL 300. |
| `hosts` name | the name is a key | Every qtype is local. AAAA from IPv6 literals, A from IPv4 literals. A missing family is NOERROR with no answer, so DNS64 does not synthesize it. Other types: NOERROR, empty. TTL 300. |
| PTR of a `hosts` address | the address is listed | The name. Two names on one address: the lexicographically smallest. |

`hosts` keys are exact domain names, case-insensitive, trailing dot optional. No wildcard. Each key needs at least one address. An address has no zone. An IPv4-mapped address is rejected: write the IPv4 address. Two keys that are the same name fail the load.
