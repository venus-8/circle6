# API endpoints (dns64)

> Status: living · Last verified: 2026-11-28 · [AI - grok-4.7]

dns64-only bodies of `/v1`. Shared routes (`info`, `config`, `status` common fields, `logs`, `runtime`): `api-endpoints.md`. nat64-only bodies: `api-endpoints-nat64.md`.

### `GET /v1/status`

dns64: `uptime_s`; `listeners` (`address`, `dns64`: `"off"`, the prefix, or `<prefix> ignore_native`); `upstreams` in current try order (`upstream` in the flag form of the `started` line, `up`, `rtt_ms` the EWMA in milliseconds, omitted when that upstream is unmeasured); `cache` (`entries`, `bytes`, `max_bytes`) or null when the cache is off; `chain`.

`chain.state` is `down` only while every upstream is down, otherwise `up` (an empty chain is `up`). `down_since` is when that transition happened, or null while up (a time value, not a hand-formatted string). `cause` is `no route`, `timeout`, `refused`, `tls` or `transport` while down, null while up. `no route` is `ENETUNREACH` only. `last_outage` is null until the first recovery, then the previous completed outage: `started_at`, `ended_at`, `duration_s` (seconds), `cause`, `failed_queries`. A later outage keeps that object until the new one recovers. `failed_queries` counts `Exchange` calls that returned `all upstreams failed` while every member was down, the opening one included; probes do not count. The same transitions log one warn `all down` (`cause`, `detail`) and one info `all up` (`duration`, `failed_queries`, `cause`). Per-query `resolve failed` is unchanged.

```json
{"uptime_s":42,"listeners":[{"address":"[::1]:5300","dns64":"64:ff9b::/96"}],"upstreams":[{"upstream":"tls://[2001:db8::53]:853#dns.example","up":true,"rtt_ms":23}],"cache":{"entries":12,"bytes":4096,"max_bytes":8388608},"chain":{"state":"up","down_since":null,"cause":null,"last_outage":{"started_at":"2026-11-20T11:00:00Z","ended_at":"2026-11-20T11:05:00Z","duration_s":300,"cause":"no route","failed_queries":4}}}
```

### `GET` and `PUT /v1/runtime`

- The upstream label of the query line (`upstream=`) appears while the level is debug; it follows the runtime level.

### `/v1/lists` routes (dns64 only, #265, #273)

Domain lists loaded into the running process and named by `dns64.rules[].lists` (matching: `goal.md`). Always registered with the API (listed in `info.endpoints`). API changes are memory only: nothing is written to disk and a restart loses them. `dns64.lists: {"<name>": {file}}` seeds that list at startup from the file (same text and caps as `PUT`; a relative path is resolved against the config file's directory; a missing, unreadable, over-cap or rejected file fails startup). A restart reloads the file. The program never writes it. `DELETE /v1/lists/<name>` of a seeded list removes it from memory until the next start. The names are the ones the rules of listeners with DNS64 on reference (`^[a-z0-9][a-z0-9-]{0,62}$`); any other name is 404 `{"error":"unknown list"}`. A load replaces the whole content in one atomic swap; a refused load leaves the old content. `loaded_at` is RFC 3339 UTC or null while unloaded; `domains` = unique suffix entries, `exact` = unique `full:` entries.

- `GET /v1/lists` -> `{"lists":[{"name","domains","exact","loaded_at","rules":[{"listener":"[addr]:port","prefix":"<prefix>/96"}]}]}`, sorted by name, unloaded lists with `domains` 0 and `loaded_at` null; `rules` has one item per rule and listener that names the list. 405 `Allow: GET` on other methods.
- `PUT /v1/lists/<name>`: any `Content-Type`, body = the list text. Replaces the whole list, seeded entries included. 200 `{"name","domains","exact","skipped":{"<reason>":N},"loaded_at"}` (`skipped` is `{}` when nothing was skipped). 404 `unknown list`; 413 `{"error":"body too large"}` above 8 MiB (`dns64.MaxListBody`) or `{"error":"too many domains: ..."}` above 500000 unique entries (`dns64.MaxListDomains`); 422 `{"error","skipped"}` when no domain is left or more than half of the non-blank, non-comment lines are skipped.
- `DELETE /v1/lists/<name>`: empties the list; 200 with the `GET` item (`domains` 0, `exact` 0, `loaded_at` null). 405 `Allow: GET, PUT, DELETE` on other methods of `/v1/lists/<name>`.
- `GET /v1/lists/<name>` (#273): 200 `{"name","domains","exact","loaded_at","entries":[...]}`; `entries` is sorted, suffix entries as `example.org`, exact ones as `full:example.org` (normalized as below), so joined with newlines they are a valid `PUT` body that gives the same set; `[]` and `loaded_at` null while unloaded. 404 `unknown list`.
- `POST /v1/lists/<name>/domains` (#273): body = list text (format below, one or more lines; same 8 MiB and 500000 caps, 413; the cap counts the entries of the list after the addition, a refused addition changes nothing). 200 `{"name","domains","exact","added","skipped":{"<reason>":N},"loaded_at"}`: `added` counts new entries only (a suffix and an exact entry of one name are two entries), `skipped` is per reason like `PUT`. A body without any domain is 422 `{"error":"no domains in the body","skipped"}`; the "more than half skipped" rule of `PUT` does not apply. An unloaded list becomes loaded (`loaded_at` = now); a loaded one keeps its `loaded_at`, also when nothing new was added. 404 `unknown list`. 405 `Allow: POST` on other methods.
- `DELETE /v1/lists/<name>/domains/<entry>` (#273): `<entry>` is `example.org` or `full:example.org` (path-escaped, normalized like a list line; a body of exactly one domain line, anything else is 400 `{"error":"bad entry"}`). 200 with the `GET /v1/lists` item. 404 `unknown list` or `not in list` (a suffix entry is not removed by its `full:` spelling or the other way round). A list emptied this way stays loaded with its `loaded_at`. 405 `Allow: DELETE` on other methods.
- Every change (load, clear, add, remove) is one atomic swap of an immutable set made under a per-list lock: a query sees the old or the new set and concurrent writers lose no update.
- One info line per load (`list loaded`: `name`, `domains`, `exact`, `skipped` total), clear (`list cleared`: `name`), addition (`list domains added`: `name`, `added`, `skipped` total) and removal (`list domain removed`: `name`, `entry`).

### `GET /v1/routes` (dns64 only, #272)

The /128 routes of the rules with `route` (behaviour: `goal.md`). Always registered with the API; empty arrays when no rule has `route`. 405 `Allow: GET` on other methods.

- `{"rules":[{"listener":"[addr]:port","prefix":"<prefix>/96","table":N,"dev":"...","via":"<ipv6>","routes":N,"errors":N}],"routes":[{"addr":"<ipv6>","table":N,"name":"<question name>","expires_at":"<RFC 3339 UTC>"}],"truncated":true}`.
- `rules`: one item per rule with `route` and listener, in config order; `via` only when set; `routes` = live routes owned by the rule; `errors` = failed installs, deletes, timeouts, table dumps and answers past the 65536-route cap since start.
- `routes`: sorted by table then address, at most 1000; `truncated` (true) only when cut. `name` is the first (alphabetical) question name that produced the route.
- Log lines: `route added`, `route expired` and `route removed` (list change) at debug with `addr`, `table`, `name`; `route restored` (a flushed route re-added) and `route install failed` (once per address and failure streak), `route re-assert failed` (once per streak, `route re-assert recovered` info at its end), `route install timed out`, `route delete failed`, `route limit reached` (once per streak) at warn.

List text, one entry per line (`dns64.ParseList`), lower-cased, one leading and one trailing `.` stripped, an IDN converted to punycode (`golang.org/x/net/idna`, already a dependency), duplicates merged:

- Accepted: a bare name; `domain:x`; `full:x` (exact match only); a trailing ` @attr` ignored; dnsmasq `nftset=/x/...`, `ipset=/x/...`, `server=/x/...` (first name only); clash `DOMAIN-SUFFIX,x[,...]`; whole-line `#` comments, trailing ` #` comments, blank lines, a leading BOM.
- Skipped, counted per key of `skipped`: `ip` (a bare IPv4 or IPv6 address), `cidr`, `include` (`include:`), `keyword` (`keyword:`, `DOMAIN-KEYWORD,`), `regexp` (`regexp:`), `wildcard` (a `*` anywhere), `mikrotik` (`/ip dns ...`), `tld` (a dotless name: it would match a whole top-level domain), `invalid` (anything else that is not a valid name).

```json
{"name":"ru-direct","domains":73001,"exact":12,"skipped":{"tld":2,"regexp":40},"loaded_at":"2026-11-25T10:00:00Z"}
```

### `GET /v1/fakeip` (dns64 only, #233)

Live rows of `dns64.fakeip`. Registered only while that block is in the config. While the block is absent the route is not registered: the path is 404 and `fakeip` is absent from `info.endpoints`. 405 `Allow: GET` on other methods.

`{"prefix":"<cidr>","count":N,"entries":[{"fake":"<ipv6>","real":"<ipv6>","expires_in_s":N}]}`.

`entries` is sorted by fake address and is never null. `count` is the number of entries. `expires_in_s` is whole seconds until the row expires; a row with under a second left is 0. Expired rows are omitted.

`GET /v1/config` includes `dns64.fakeip` as `prefix`, `ttl`, `dual_stack`, `nat64.api` and `nat64.ca` (the PEM path). The certificate bytes and the JWT key bytes are not in that body. `dual_stack` is false when the key is absent.

dns64 sends `PUT {nat64.api}/v1/fakeip` with `{"fake","real","ttl_s"}` and a bearer token signed by `api.jwt_key` before it writes an answer that uses a row. That PUT is served by the nat64 process.

```json
{"prefix":"2001:db8:f::/64","count":1,"entries":[{"fake":"2001:db8:f::1","real":"2001:db8:1::1","expires_in_s":600}]}
```

### `GET /v1/metrics` (dns64 and nat64)

`{"metrics":[{"name","value","type"}]}` in the fixed order below; `value` is a number; `type` is `counter` (since start), `gauge` (current value) or `ratio` (0..1). In memory, reset on restart. Counted once per client query, never per internal A sub-query. The counters exist only while metrics are on (`stats.enabled` / `--metrics` at start, `PUT /v1/runtime` later; one set, `internal/stats`; the debug `stats` line reports per-60 s deltas of the same counters and also runs only while metrics are on). Metrics off: 409 `{"error":"metrics disabled"}` (the route stays registered and listed in `info.endpoints`); turning on starts from zero, turning off drops the counters. The distinct-client set behind the `stats` line holds at most 16384 addresses per 60 s window (`stats.WindowClientCap`; the line's `clients` is a lower bound past it) and is cleared every window.

| name | type | meaning |
|---|---|---|
| `queries` | counter | client queries handled |
| `servfail` | counter | responses sent with SERVFAIL |
| `answered_upstream` | counter | any exchange of the query reached an upstream |
| `answered_cache` | counter | no upstream exchange, at least one from the cache |
| `answered_local` | counter | no exchange (ipv4only.arpa, malformed, a failure before any exchange) |
| `aaaa_native` | counter | client AAAA query, answer has AAAA records, none built by DNS64 |
| `aaaa_synthesized` | counter | client AAAA query, answer carries AAAA records built by DNS64 (the resolver's synthesized flag) |
| `aaaa_empty` | counter | client AAAA query, answer has no AAAA record (any rcode, SERVFAIL included) |
| `aaaa_synthesized_share` | ratio | `aaaa_synthesized / (aaaa_native + aaaa_synthesized)`, 0 when the denominator is 0 |
| `cache_hit_share` | ratio | `answered_cache / (answered_cache + answered_upstream)`, 0 when the denominator is 0 |
| `cache_entries`, `cache_bytes` | gauge | only with the cache on |
| `upstreams_up`, `upstreams_total` | gauge | current health of the chain |

The AAAA class is taken from the answer before UDP truncation. Non-AAAA queries count in no `aaaa_*` metric.

```json
{"metrics":[{"name":"queries","value":5,"type":"counter"},{"name":"aaaa_synthesized_share","value":0.3333333333333333,"type":"ratio"},{"name":"upstreams_up","value":1,"type":"gauge"}]}
```

### `GET /v1/top?minutes=M&n=N` (dns64)

Three tops over the last `M` minutes (current minute plus the previous `M-1`): `domains`, `synthesized`, `clients`, in that order. `minutes` 1..60 default 10, `n` 1..100 default 10; a non-integer or out-of-range value is 400 `{"error":"..."}`. Items sort by `count` descending, then `key` ascending; `items` is always an array. `total` = all events of the window for that top (not cut by `n`); `other` = events whose key was new to a full bucket map (see below), so `total` ≥ sum of all keys' counts + `other`.

| top | key | counted for |
|---|---|---|
| `domains` | lowercase qname, FQDN with trailing dot | every client query with one question |
| `synthesized` | the same qname | the queries counted as `aaaa_synthesized` in `/v1/metrics` (the resolver's synthesized flag, taken before truncation) |
| `clients` | client IP (`stats.ClientIP`: port and zone dropped, v4-mapped unmapped) | every client query |

Storage: `stats.Top`, a ring of 60 one-minute buckets keyed by wall-clock minute (`Unix/60`); a bucket that holds an older minute is cleared before reuse. Per bucket and per top at most 512 distinct keys; a query whose key is new to a full map counts in `other` and `total` only, an existing key still counts. Memory is bounded by 60 × 3 × 512 keys. Fed by the single `Counters.Record` call in `server.serveDNS`, under one mutex; in memory, reset on restart. Runs while metrics are on (the same counters as `/v1/metrics`; off: 409 `metrics disabled`).

```json
{"minutes":10,"tops":[{"name":"domains","items":[{"key":"example.com.","count":7}],"other":0,"total":7},{"name":"synthesized","items":[],"other":0,"total":0},{"name":"clients","items":[{"key":"2001:db8::1","count":7}],"other":0,"total":7}]}
```

nat64 registers the same route with different tops (`api-endpoints-nat64.md`).

### `GET /v1/errors` (dns64)

The last 5 minutes (the current minute and the four before it). No query parameters; `minutes` is always 5. Registered whenever the API is on; metrics off: 409 `metrics disabled`. nat64 registers the route with a different body (`api-endpoints-nat64.md`). In memory, reset on restart. Arrays are never null. `attempts_total` is failed attempts since start (empty name and unknown kind do not count; a rotated minute bucket does not clear it) and is always present, including 0. The arrays stay the 5-minute window.

Two events, not one counter:

- **Failed attempt**, inside `upstream.Chain.Exchange` only (`Chain.SetOnAttempt` → `Counters.NoteAttempt`). Probes do not count: `probe` calls the exchanger directly, not `Chain.Exchange`. Counted for client queries, DNS64 extra lookups and cache refresh, because those call `Chain.Exchange`. `upstream` is the exchanger's name (`fmt.Sprint`), the same string `/v1/status` uses.
  - `err != nil` and the caller's context is not cancelled (the same skip as `Chain.failed`): kind `timeout` when the error is `context.DeadlineExceeded` or a `net.Error` with `Timeout()`, otherwise `transport`
  - response rcode SERVFAIL: `servfail`
  - response rcode REFUSED: `refused`
  - any other rcode (NOERROR, NXDOMAIN, FORMERR, …) and a cancelled caller: not counted
- **Client outcome**, once per query, in `server.serveDNS` (`Counters.NoteQueryError`), only when stats are on, the qname is non-empty, and the reply rcode is SERVFAIL or REFUSED. Not FORMERR, NOTIMP, NXDOMAIN or NOERROR. A later upstream that answers does not record the domain: the client rcode is then not SERVFAIL or REFUSED. A timeout on upstream A that falls back to B increments A and `timeout`, and does not increment the domain. A client SERVFAIL or REFUSED increments the domain once. The qname is lowercased, the same rule as `stats.Top`.

`upstreams`: only `errors` > 0, sort `errors` descending then `upstream` ascending. `upstreams_other` is attempt events whose name did not fit a full 64-name bucket; an existing name still increments. `types`: only `count` > 0, sort `count` descending then `type` ascending; `type` is one of `timeout`, `transport`, `servfail`, `refused`. `domains`: top 10, sort `count` descending then `key` ascending; `total` is every client query in the window that ended SERVFAIL or REFUSED; `other` is the domain-cap overflow (512 distinct names per minute, `stats.TopCap`); `items` is always an array. An empty window is `upstreams` `[]`, `types` `[]`, `domains.items` `[]`, `other` 0, `total` 0, `upstreams_other` 0. `attempts_total` stays the since-start count (0 when none).

Storage: `stats.Errors`, a ring of 5 one-minute buckets keyed by wall-clock minute (`Unix/60`); a bucket that holds an older minute is cleared before reuse. Not part of `stats.Top`: one client query can fail several attempts, and a cache refresh has no client query. Held on `stats.Counters`, created by `stats.New`.

```json
{"minutes":5,"upstreams":[{"upstream":"tls://[2001:db8::53]:853#dns.example","errors":12}],"types":[{"type":"timeout","count":9}],"domains":{"items":[{"key":"example.com.","count":4}],"other":0,"total":4},"upstreams_other":0,"attempts_total":40}
```

### `GET /v1/clients` (dns64 only, `stats.clients`)

Per-client query counts by transport since start. Registered only with `stats.clients` on (config `stats: {clients: bool}`, default true; flag `--client-stats`, override only when given, `--client-stats=false` turns it off for one run); off: no per-client recording, the route answers 404 and `clients` is absent from `info.endpoints`. Registered, it answers 409 `metrics disabled` while metrics are off; `stats.clients` applies only while metrics are on. The `stats` section appears in `/v1/config`.

- `since`: RFC 3339 UTC, creation of the table (process start).
- `clients[]`: `address` (as in the `clients` top: `stats.ClientIP`), `transports` (object: transport name to count; zero counts omitted; the key set is open: `udp`, `tcp` and `dot`; a new listener kind adds its own), `ddr` (queries whose qname is `_dns.resolver.arpa.`, case-insensitive, any qtype: RFC 9462 discovery), `total` (all queries of the client), `last_seen` (time of the client's newest query, RFC 3339 UTC). Sorted by `total` descending, then `address` ascending; `clients` is always an array.
- `other`: the aggregate of clients beyond the first 1024 distinct addresses: `clients` (distinct addresses seen, a lower bound once 16384 are remembered), `transports`, `ddr`, `total`. Clients already in the table keep counting in their own row.
- Transport is the one the query arrived on (`udp` or `tcp` socket of a plain listener, `dot` for a listener with a `tls` object). A query with an invalid client address adds nothing.

Storage: `stats.ClientTable` behind one mutex, fed by the single `Counters.Record` call in `server.serveDNS` (transport is its argument); in memory, reset on restart; runs while metrics are on and `stats.clients` is on. Memory is bounded by 1024 rows plus 16384 overflow addresses.

```json
{"since":"2026-11-15T10:00:00Z","clients":[{"address":"2001:db8::1","transports":{"tcp":1,"udp":2},"ddr":1,"total":3,"last_seen":"2026-11-15T10:01:00Z"}],"other":{"clients":0,"transports":{},"ddr":0,"total":0}}

### `GET /v1/capture` (dns64 only)

SSE stream of queries answered while this client is connected. Not `/v1/logs` and not a metric: `log_queries`, metrics, `PUT /v1/runtime` and the config file do not turn it on or off, and the route is not gated on metrics. Registered only with `--api-listen`, behind the same JWT as every other route. `GET` only. `Content-Type: text/event-stream`, `Cache-Control: no-cache`.

Recording exists only while at least one subscriber is connected. A query with zero subscribers is not stored. When the last subscriber leaves, the ring is freed immediately, under the same lock as `Note`, so a query that races that leave is not retained. The next subscriber does not see the previous session. Subscribers share one ring. Removing one does not reset the ring or the other queues.

`server.serveDNS` calls `capture.Note` after a successful write, only when the request has one question, and not from the `log_queries` branch. Stored fields: `time` (UTC), `client` (`stats.ClientIP`: no port, no zone, v4-mapped unmapped), `qname`, `qtype`, `rcode`. Not stored: synthesized, listener, source, upstream.

- Query `client=<ip>` (`netip.ParseAddr`; a value that does not parse is 400 `{"error":"bad client"}`): that subscriber receives only rows whose client address is that IP. An absent `client` receives every row. An empty `client` is the same as absent.
- At most 4 subscribers. The fifth gets 503 `{"error":"too many capture streams"}`.
- Each subscriber has a queue of 256 rows. A full queue drops that row for that subscriber only and adds one to that subscriber's drop count. `Note` does not wait on a subscriber.
- The shared ring keeps at most 4096 rows and 10 minutes. The oldest row is dropped.
- A row is `data: {"time":"<RFC3339Nano UTC>","client":"<addr>","qname":"<as stored>","qtype":"<str>","rcode":"<str>"}`. When that subscriber's drop total grew, `event: dropped` and `data: <n>` (the cumulative total) are written before the next row.
- Comment `: ping` every 15s.
- A clean disconnect (`r.Context()` done) removes only that subscriber.
- A dead client is removed by both of these, and one subscriber failing does not close the others. The body after the 200 is written on the hijacked connection, and a read error on that connection (reset, or keepalive once the peer stops answering) removes only that subscriber. The API server stores the accepted connection and does not enable keepalive on every connection; only this handler does.
  - TCP keepalive on that subscriber's connection: idle 15s, interval 5s, count 3.
  - A write deadline of 5s around each ping and each event write, cleared after a successful write, so an idle live client is not killed between events. If the write does not return within 5s the handler closes that subscriber's connection so the write unblocks; other subscribers are not closed. A failed write removes only that subscriber.
- Shutdown closes the hub. A new subscriber then gets 503 `{"error":"shutting down"}`.

```
data: {"time":"2026-11-28T00:00:00.123456789Z","client":"2001:db8::1","qname":"example.com.","qtype":"AAAA","rcode":"NOERROR"}

event: dropped
data: 3

: ping
```
```
