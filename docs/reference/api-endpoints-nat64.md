# API endpoints (nat64)

> Status: living · Last verified: 2026-11-26 · [AI - grok-4.7]

nat64-only bodies of `/v1`. Mode `translate` (#246, #247) serves `info`, `config`, `status`, `flows` and `logs`, and `fakeip` when `nat64.fakeip` is set (#233). Without that block `fakeip` is not registered and answers 404, and the status body has no `fakeip` object. `runtime`, `metrics`, `history`, `errors`, `top` and `clients` answer 404 in translate either way, so everything below on metrics, history, errors, top and clients is `proxy` only. Shared routes (`info`, `config`, `status` common fields, `logs`, `runtime`): `api-endpoints.md`. dns64-only bodies: `api-endpoints-dns64.md`.

### `GET /v1/status`

- `flows`: the live gauges (`tcp_live`, `udp_live`, `max`, `pings_in_flight`). Not the flow list; that is `/v1/flows`. In `translate` `pings_in_flight` is the number of live ICMP echo sessions, and they count against `max` like TCP and UDP flows.
- `route`: `reassert` is false without `--route-table` (the main-table route is added once). Then `present` is true, `restored` is 0, and `checked_at`, `last_restored_at`, `last_error`, `last_error_at` are null. With `--route-table`, this is the re-assert loop. `checked_at` is the last presence check (null until the first one); `present` is that check's result; `restored` is re-adds since start; `failing` is true from `route re-assert failed` until `route re-assert recovered` or `route restored`; `last_error` and `last_error_at` are the last failure and stay set after recovery. A failed show sets `failing` and `last_error` and leaves `present` as it was. Startup commands failing returns no state and no loop (the process exits).
- `egress`: TCP dials and UDP socket opens toward IPv4 over the last 5 one-minute buckets (`minutes` is always 5). `last_ok_at`, `last_failed_at` and `last_error` are since start, null until the first event of that kind, and a later success does not clear `last_error`. A refusal or a cap drop is not a dial. ICMP is not a dial. An endpoint-create failure after a successful dial is not a dial failure. Not gated by metrics.
- `own_addresses`: the own-IPv4 refusal list's `count`, `refreshed_at` of the last successful refresh, and `error` of the last failed refresh (null after a success). No addresses. A failed startup read is count 0, `refreshed_at` null, `error` set; a later failure keeps the previous set.
- `fakeip` (only while `nat64.fakeip` is set; absent otherwise, so a translate status without the block is unchanged): `entries` (live mappings, expired ones omitted), `no_fakeip_mapping` (outbound packets dropped because the fake address had no live mapping), `no_session` (a packet that parsed and had no session: a non-SYN with a live mapping, a reverse packet, or an ICMP error whose quote matched none). A cap drop is neither counter: TCP at the cap is an RST, UDP and echo at the cap are dropped uncounted.

### `GET /v1/flows` (nat64)

One entry per live TCP or UDP flow. ICMP echo is not a flow. Registered whenever the API is on, not gated by metrics. Added when the flow is admitted, removed when it ends, including a failed dial. A refusal or a cap drop is not registered.

`client` is the IPv6 `[addr]:port` seen on the TUN. `dst` is the IPv4 `addr:port`. Fakeip sessions are not listed (their destination is IPv6); `tcp_live` and `udp_live` still count them, because they share `--max-flows`. `idle_s` is whole seconds since the last payload byte in either direction; before the first payload byte, since the flow was admitted. `bytes_to_ipv4` and `bytes_from_ipv4` are payload bytes, the same bytes as `bytes_*_total`, live while the flow runs. In `translate` they are the transport payload of the translated packets (TCP and UDP headers not counted); a packet without payload, and an ICMP error, change neither counter nor `idle_s` (the session itself still expires on its own clock, which any packet resets). Sorted by `started_at` descending, then `client`, then `dst`. At most 4096 entries (`truncated` is true past that; reachable with `--max-flows 0`). `flows` is always an array. `tcp_live`, `udp_live` and `max` are the live gauges, not the length of `flows`.

```json
{"tcp_live":2,"udp_live":1,"max":1024,"flows":[{"proto":"tcp","client":"[2001:db8::1]:51000","dst":"192.0.2.1:443","started_at":"2026-11-17T10:00:00Z","idle_s":3,"bytes_to_ipv4":1234,"bytes_from_ipv4":56789}],"truncated":false}
```

### `/v1/fakeip` (translate, only when `nat64.fakeip` is set)

Same JWT as `PUT /v1/runtime`. Absent block: the route is not registered, so GET, PUT and DELETE answer 404 `{"error":"not found"}`. Registered: GET and PUT on `/v1/fakeip`, DELETE on `/v1/fakeip/<fake>` (one pair of brackets around the address is accepted). Any other method is 405, `Allow: GET, PUT, DELETE`.

`PUT` body is one JSON object, at most 4 KiB: `{"fake":"<IPv6 inside the prefix>","real":"<global unicast IPv6>","ttl_s":<int>}`. Unknown fields are ignored. Upsert. Expiry becomes now plus the smaller of `ttl_s` and `nat64.fakeip.ttl` (whole seconds). 200 is the entry `{"fake","real","expires_in_s"}`. 400 `{"error":...}` when `fake` is not an IPv6 address or is outside the prefix, `real` is not a global unicast IPv6, `real` is inside the NAT64 prefix or the fakeip prefix or `source`, `real` is an own IPv6 address of the host, `ttl_s` is missing or not a positive integer, or the body is not one JSON object or is over 4 KiB (`body must be one JSON object`, `body is larger than 4 KiB`). 409 `{"error":"fakeip table full"}` when the table is at `max_entries` and `fake` is new; an upsert of an existing fake still returns 200. Deleting or waiting out an entry frees a slot. An upsert that changes `real` does not move a session already open for the old real.

`GET` is `{"prefix","source","entries":[{"fake","real","expires_in_s"}],"count"}`. `entries` is sorted by `fake` and is never null. Expired entries are omitted. `expires_in_s` is whole seconds, floored. `source` is one address or `start-end`.

`DELETE /v1/fakeip/<fake>` removes the mapping only, not a session that already used it. 204 with no body. 404 when the mapping is absent or already expired.

A session keeps translating after its mapping expires until the session idles out (TCP 2h4m, UDP 5m, ICMP echo 60s). No mapping and no session: the packet is dropped and counted (`no_fakeip_mapping` or `no_session` on `GET /v1/status`). The `flow` line for a fakeip session is the proxy line, at debug: translate does not honour `--log-flows`.

### `GET /v1/history` (nat64)

`?minutes=M`, `M` an integer 1..60, default 60. A missing value uses the default. A non-integer or a value outside 1..60 is 400 `{"error":"minutes must be an integer in 1..60"}`. Metrics off: 409 `{"error":"metrics disabled"}`, and that wins over the 400 (the check runs only while metrics are on). The route stays registered.

`minutes` echoes the requested window, not the number of buckets. One bucket per wall-clock minute from the later of (the current minute − M + 1) and the minute metrics were turned on, through the current partial minute, oldest first, zeros included. Turning metrics on starts empty: the body is one zero bucket for the current minute, not an empty array. Turning metrics off drops the ring; turning it on again starts empty. Turning it on while it is already on does not reset. The same events as the `*_total` counters. `pings` is `pings_total` (not `pings_failed`). Byte columns are the delta of the byte totals, folded when a minute ends or the ring is read. A ring of 60 one-minute buckets keyed by `Unix/60`.

```json
{"minutes":60,"buckets":[{"minute":"2026-11-17T10:00:00Z","flows_tcp":12,"flows_udp":4,"bytes_to_ipv4":1024,"bytes_from_ipv4":65536,"refused":0,"dial_failed":1,"cap_dropped":0,"pings":2}]}
```

### `GET /v1/metrics`

#### nat64 metrics

Same envelope, 409 and switch rules (start state: `stats.enabled` or `--metrics`; `PUT /v1/runtime` later; on starts the counters from zero via `nat64.Proxy.SetMetrics`, off zeroes them). The live gauges and `flows_max` are always counted (the flow cap needs them); every counter reads 0 while metrics are off, and the route answers 409 then. `/v1/errors`, `/v1/top` and `/v1/clients` use the same switch. Fixed order:

| name | type | meaning |
|---|---|---|
| `flows_tcp_live`, `flows_udp_live` | gauge | live TCP / UDP flows |
| `flows_max` | gauge | `--max-flows` (0 = no cap) |
| `pings_in_flight` | gauge | echo requests being served |
| `flows_tcp_total`, `flows_udp_total` | counter | flows admitted |
| `flows_refused_total` | counter | TCP flows, UDP and ICMP packets to a refused destination (non-global or own IPv4 address) |
| `flows_dial_failed_total` | counter | flows whose IPv4 dial failed |
| `flows_cap_dropped_total` | counter | new flows dropped at the cap |
| `bytes_to_ipv4_total`, `bytes_from_ipv4_total` | counter | payload bytes spliced toward / from IPv4 |
| `pings_total`, `pings_failed_total` | counter | echo requests served / without an IPv4 reply |

```json
{"metrics":[{"name":"flows_tcp_live","value":2,"type":"gauge"},{"name":"flows_tcp_total","value":9,"type":"counter"}]}
```

### `GET /v1/top?minutes=M&n=N` (nat64)

Same parameters, sort, caps and 409 as the dns64 route (`minutes` 1..60 default 10, `n` 1..100 default 10; non-integer or out of range is 400). Four tops, in order. Registered whenever the API is on; metrics off: 409 `metrics disabled`. In memory, reset on restart; turning metrics on starts empty, turning it on while it is already on does not reset.

| top | key | counted for |
|---|---|---|
| `destinations` | embedded IPv4 address | one per admitted TCP or UDP flow |
| `ports` | `tcp/443`, `udp/53` (protocol, slash, destination port) | one per admitted TCP or UDP flow |
| `clients` | client IPv6, port dropped | one per admitted TCP or UDP flow |
| `bytes_destinations` | embedded IPv4 address | payload bytes of the flow, both directions, added when the flow ends (`count` is bytes) |

An echo request is not a flow: it is not in these tops. A zero-byte flow adds nothing to `bytes_destinations`. Storage is nat64's own ring (`internal/nat64/stats`, `NewFlowTop`): the same 60 one-minute buckets and 512 keys per top per minute, overflow in `other`. Fed at admission and at flow end, not per packet. Runs while metrics are on.

```json
{"minutes":10,"tops":[{"name":"destinations","items":[{"key":"192.0.2.1","count":4}],"other":0,"total":4},{"name":"ports","items":[{"key":"tcp/443","count":4}],"other":0,"total":4},{"name":"clients","items":[{"key":"2001:db8::1","count":4}],"other":0,"total":4},{"name":"bytes_destinations","items":[{"key":"192.0.2.1","count":900}],"other":0,"total":900}]}
```

### `GET /v1/errors` (nat64)

The last 5 minutes. No query parameters; `minutes` is always 5. Registered whenever the API is on; metrics off: 409 `metrics disabled`. In memory, reset on restart. Arrays are never null. Not the dns64 body: no `upstreams`, `domains` or `attempts_total`.

Each refused, dropped or failed flow counts once, and so does a refused ICMP packet. Kinds, only when `count` > 0, sort `count` descending then `type` ascending:

| type | when |
|---|---|
| `refused_non_global` | destination IPv4 is not global (RFC 6052 section 3.1) |
| `refused_own_address` | destination is an IPv4 address of this host |
| `cap_dropped` | new flow dropped at `--max-flows` |
| `dial_timeout` | dial error is a `net.Error` with `Timeout()`, or `context.DeadlineExceeded`, or `os.ErrDeadlineExceeded` (this wins over the syscall classes) |
| `dial_refused` | `syscall.ECONNREFUSED` |
| `dial_unreachable` | `syscall.EHOSTUNREACH` or `syscall.ENETUNREACH` |
| `dial_other` | any other dial error |

A failed echo and a splice error are not these types (`pings_failed_total` and result `error`). `destinations` key is the IPv4 `addr:port` (ICMP: the address alone). `clients` key is the client IPv6 without a port. Each is the top 10, sort `count` descending then `key` ascending; `other` is the cap overflow (512 distinct keys per minute, `TopCap` in `internal/nat64/stats`); `total` is every failure of the window. `failed_total` is every such failure since metrics were turned on and is not cleared when a minute rotates. Empty window: `types` `[]`, both `items` `[]`, `other` 0, `total` 0, `failed_total` 0. Storage is nat64's own failure ring (`internal/nat64/stats`, `NoteFailure`), separate from dns64's.

```json
{"minutes":5,"types":[{"type":"dial_timeout","count":9}],"destinations":{"items":[{"key":"192.0.2.1:443","count":4}],"other":0,"total":4},"clients":{"items":[{"key":"2001:db8::1","count":4}],"other":0,"total":4},"failed_total":40}
```

### `GET /v1/clients` (nat64)

Per-client flow counts since metrics were turned on. Registered whenever the API is on (no `stats.clients` switch); metrics off: 409 `metrics disabled`. Same envelope and caps as dns64, without `ddr`. In memory, reset on restart.

- `since`: RFC 3339 UTC, creation of the table (the moment metrics were turned on).
- `clients[]`: `address` (client IPv6, port dropped), `transports` (object: `tcp`, `udp` and `icmp`; zero counts omitted; `icmp` is echo requests), `total` (admitted flows plus echo requests), `last_seen` (newest of those, or of a refusal, RFC 3339 UTC), `live` (admitted TCP and UDP flows not yet ended), `bytes_to_ipv4`, `bytes_from_ipv4` (payload bytes of ended flows), `refused` (non-global and own-address refusals; a cap drop is not one). A refusal does not increment `total`. Sorted by `total` descending, then `address` ascending. `clients` is always an array. `live`, both byte counters and `refused` are always present, including 0.
- `other`: clients beyond the first 1024 distinct addresses. `clients`, `transports`, `total`, `live`, `bytes_to_ipv4`, `bytes_from_ipv4`, `refused` (all present, including 0). No `ddr` key. `transports` is `{}` when empty.

Storage: nat64's own `ClientTable` (`internal/nat64/stats`). Fed at admission, echo, refusal and flow end, not per packet. Memory is bounded by 1024 rows plus 16384 overflow addresses.

```json
{"since":"2026-11-17T10:00:00Z","clients":[{"address":"2001:db8::1","transports":{"icmp":1,"tcp":2},"total":3,"last_seen":"2026-11-17T10:00:00Z","live":0,"bytes_to_ipv4":110,"bytes_from_ipv4":45,"refused":1}],"other":{"clients":0,"transports":{},"total":0,"live":0,"bytes_to_ipv4":0,"bytes_from_ipv4":0,"refused":0}}
```
