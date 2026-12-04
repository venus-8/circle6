# API endpoints

> Status: living · Last verified: 2026-11-26 · [AI - grok-4.7]

Bodies of `/v1`. Flags, auth, the `api` config section and setup commands: `api.md`.

dns64-only bodies: `api-endpoints-dns64.md`. nat64-only bodies: `api-endpoints-nat64.md`.

## Endpoints

### `GET /v1/info` (both)

```json
{"service":"circle6-dns64","version":"v0.0.0-1-gabc1234","build":"local-aa747d2","commit":"aa747d2","ref":"main","built_at":"2026-11-14T16:23:22Z","go":"go1.27","started_at":"2026-11-14T16:30:00Z","endpoints":["clients","config","errors","info","lists","logs","metrics","runtime","status","top"]}
```

`service` is `circle6-dns64` or `circle6-nat64`. `endpoints` lists exactly the registered ones, sorted.

### `GET /v1/config` (both)

dns64: the merged config (file, schema defaults, flags) under the schema's field names. A `listen` entry keeps its form (string stays a string, object stays an object). A `dns64.rules` entry includes `no_a: true` when that rule sets it; false and absent are omitted (#295). It includes `dual_stack` (true or false) only when that rule sets the field; absent is omitted (#302). `api` carries the bound address and the three paths (null when unset); key and certificate content never appear.

```json
{"listen":["[::1]:5300",{"address":"::1","port":5301,"dns64":{"enabled":false}},{"address":"::1","port":853,"tls":{"cert":"dot.crt","key":"dot.key","name":"dns.example","ddr":true}}],"upstreams":[{"address":"2001:db8::53","protocol":"tls","tls_name":"dns.example"}],"dns64":{"enabled":true,"prefix":"64:ff9b::/96","negative_max_ttl":60},"timeout":"2s","health_interval":"5m","cache":{"max_mb":8},"stats":{"enabled":false,"clients":true},"log_queries":false,"log_level":"info","api":{"listen":"[2001:db8::1]:8443","tls_cert":"api.crt","tls_key":"api.key","jwt_key":"api-jwt.key"}}
```

nat64: `prefix`, `tun` (actual name), `mark` (hex string or null), `route_table` (number or null), `log_level`, `api`.

```json
{"prefix":"64:ff9b::/96","tun":"utun7","mark":"0x1","route_table":100,"log_level":"info","api":{"listen":"[2001:db8::1]:8444","tls_cert":"api.crt","tls_key":"api.key","jwt_key":"api-jwt.key"}}
```

### `GET /v1/status` (both)

nat64: `uptime_s`, `tun`, `prefix`, `mark`, `route_table`, and the objects `flows`, `route`, `egress`, `own_addresses` (#136). Those four are counted whether or not metrics are on. The body is a JSON object, so key order on the wire is alphabetical.

```json
{"uptime_s":42,"tun":"utun7","prefix":"64:ff9b::/96","mark":"0x1","route_table":100,"flows":{"tcp_live":2,"udp_live":1,"max":1024,"pings_in_flight":0},"route":{"reassert":true,"checked_at":"2026-11-17T10:00:05Z","present":true,"restored":3,"last_restored_at":"2026-11-17T09:12:00Z","failing":false,"last_error":null,"last_error_at":null},"egress":{"minutes":5,"dials_ok":120,"dials_failed":2,"last_ok_at":"2026-11-17T10:00:04Z","last_failed_at":"2026-11-17T09:58:00Z","last_error":"dial tcp 192.0.2.1:443: i/o timeout"},"own_addresses":{"count":3,"refreshed_at":"2026-11-17T10:00:00Z","error":null}}
```

### `GET /v1/logs` (both)

- `Content-Type: text/event-stream`, `Cache-Control: no-cache`. Each line the process writes to stdout (the slog text line, no trailing newline) is one event `data: <line>`. No history: a client sees lines written after it connected. The logger writes to stdout first, then to the hub (`api.LogHub`, an `io.Writer`); with the API off there is no hub.
- Each client has a fixed queue of 256 lines; a full queue drops the line for that client. Before the next delivered line the client gets `event: dropped` with `data: <total lines dropped on this connection>`, again only when the total grew.
- The logger and the DNS path never wait on a client (`LogHub.Write` never blocks and never fails); memory does not grow with clients or with slow clients. At most 4 concurrent streams; a fifth gets 503 `{"error":"too many log streams"}`.
- Comment line `: ping` every 15 s so the client notices a dead connection. The write deadline is cleared for this handler.
- `Server.Shutdown` closes the hub: queued lines are flushed, every stream ends, new ones get 503 `{"error":"shutting down"}`. A client disconnect unsubscribes it.

```
data: time=2026-11-14T16:30:00.000Z level=INFO msg="shutting down"

event: dropped
data: 12

data: time=2026-11-14T16:30:01.000Z level=WARN msg="upstream down" upstream=...
```

### `GET` and `PUT /v1/runtime` (dns64 and nat64 `proxy`)

The process's runtime switches, in memory only: a restart takes config and flags again (the program never writes the config). `GET` answers 200 with the state:

```json
{"log_level":"info","log_queries":false,"metrics":false}
```

`log_level` is `debug`, `info`, `warn` or `error`. `log_queries` is the per-query log line (`client` is the source IP with no port, `listener` is the bound address with port, on UDP, TCP and DoT; dns64 only; circle6-nat64 omits it, and a `PUT` with `log_queries` is 400 `log_queries is not supported by this service`). `log_flows` is the per-flow log line (nat64 only; circle6-dns64 omits it, and a `PUT` with `log_flows` is 400 `unknown key "log_flows"`). `metrics` is whether the counters run (see `metrics`). dns64 state is `{"log_level":"info","log_queries":false,"metrics":false}`. nat64 state is `{"log_level":"info","log_flows":false,"metrics":false}`. `PUT` takes a JSON object with any subset of the keys that service has and answers 200 with the full state after the change. An unknown key, a null or wrong-typed value, an unknown level, `log_queries` on a service without a query log, a body that is not one JSON object or is over 4 KiB is 400 `{"error":"..."}` and nothing is changed (the body is checked whole before anything is applied). `PUT {}` changes nothing and answers the state. `PUT metrics:true` while on keeps the counters.

- Every accepted `PUT` is logged at info: `msg="runtime changed" log_level=... log_queries=... metrics=...` on dns64 and `msg="runtime changed" log_level=... log_flows=... metrics=...` on nat64 (new values). A change that raises the level above info writes the line before the switch, so it is not lost.
- `log_queries` on with a level above info prints no query line (they are info lines): the process warns at start and after a `PUT` that leaves that state (`log_queries is on but log_level hides the query lines`; at level `error` the warning itself goes out at error). `log_flows` is the same rule for the nat64 `flow` line (`log_flows is on but log_level hides the flow lines`; flag `--log-flows`, default off). Off, that line stays at debug. On, every result, refusals and cap drops included, is logged at info.
- Auth, TLS and error shape as for every route; `info.endpoints` lists `runtime`. Serialization: one switch at a time.
- nat64 `translate` mode does not register `runtime`: GET and PUT answer 404 `{"error":"not found"}` and `info.endpoints` has no `runtime`. The level is fixed for the run, and `--log-flows`, `--metrics` and `stats.enabled: true` warn once each at start and do nothing there (#247).
