# Read-only API

> Status: living · Last verified: 2026-11-28 · [AI - grok-4.7]

Contract: issue #39 (`clients`: #74, `errors`: #90, `runtime`: #110, `lists`: #265, `routes`: #272, `fakeip`: #233). Registered routes (bodies in `api-endpoints.md`, `api-endpoints-dns64.md`, `api-endpoints-nat64.md`): `info`, `config`, `status`, `logs` in both binaries; `runtime`, `lists` (always registered, #265), `routes` (always registered, #272), `fakeip` (GET, only while `dns64.fakeip` is set, #233), `capture` (SSE, not gated on metrics, #314), `metrics`, `top`, `errors` and `clients` (registered with `stats.clients` on) in dns64; `runtime` (with `log_flows`, without `log_queries`), `metrics` (#120), `flows` and `history` (#136), `errors`, `top` and `clients` (#138) in nat64 `proxy` mode; nat64 `translate` mode (#246, #247) registers only `info`, `config`, `status`, `flows` and `logs`, plus `fakeip` (GET, PUT, DELETE `/v1/fakeip/<fake>`) while `nat64.fakeip` is set (#233), and `runtime`, `metrics`, `history`, `errors`, `top` and `clients` answer 404 for GET and PUT; each binary has its own runtime handler. `history`, `errors`, `top` and `clients` answer 409 while metrics are off; `flows` does not. nat64 registers `clients` whenever the API is on (there is no `stats.clients` switch).

## Contract

- HTTPS + JSON, `GET` only, `/v1/<endpoint>`, except `PUT /v1/runtime` and, in dns64, `PUT` and `DELETE /v1/lists/<name>`, `POST /v1/lists/<name>/domains` and `DELETE /v1/lists/<name>/domains/<entry>` (#273). Additive changes only.
- Off unless the process gets `--api-listen '[v6]:port'` (per process; dns64 and every nat64 instance share one config file). One IPv6 literal, port required; `[::]`, IPv4, v4-mapped and a missing port are startup errors. The listener binds before the `started` line; a bind error fails the start.
- Config section `api: {tls_cert?, tls_key?, jwt_key?}` (file paths; the program never writes them). With `--api-listen` all three are required, a missing one is a startup error naming the field. Without `--api-listen` the section is ignored.
- TLS: `tls.LoadX509KeyPair`, minimum TLS 1.3. The `started` line carries `api=<addr>` and `api_cert_sha256=<lowercase hex SHA-256 of the leaf DER, no colons>`: the client pins that value.
- Auth: `Authorization: Bearer <JWT>` on every route. HS256 only, `exp` required, `iss=circle6`. Key = `jwt_key` file content, trailing whitespace trimmed, at least 32 bytes, read once at start. Failure: 401, `WWW-Authenticate: Bearer`, `{"error":"missing token"}` or `{"error":"invalid token"}`.
- Errors: `{"error":"..."}`; unknown path 404; non-`GET` 405 (`Allow: GET`; `runtime` also takes `PUT`: other methods 405 with `Allow: GET, PUT`; `/v1/lists` is `GET` only, `/v1/lists/<name>` takes `GET, PUT, DELETE`, `/v1/lists/<name>/domains` only `POST`, `/v1/lists/<name>/domains/<entry>` only `DELETE`: 405 with that `Allow`). Every body is `Content-Type: application/json`, except the `logs` and `capture` streams.
- `--issue-token`: needs `--config` with `api.jwt_key`; prints one token and a newline, exits 0. Claims `iss=circle6`, `sub=app`, `iat`, `exp=iat+--token-ttl` (default `8760h`). Needs no `--api-listen`, upstream or root; `circle6-nat64` opens no TUN. One key file, one token for every process.
- Shutdown with the process (dns64: same 5 s grace as DNS).
- `GET /v1/capture` (dns64, #314) is an SSE stream like `logs` and is not gated on metrics. No `log_queries`, no runtime key, no config key. Body: `api-endpoints-dns64.md`.

Endpoint bodies: `api-endpoints.md`, `api-endpoints-dns64.md`, `api-endpoints-nat64.md`.

## Setup (owner, one command per line)

```
openssl rand -base64 48 > api-jwt.key
chmod 600 api-jwt.key
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj /CN=circle6 -keyout api.key -out api.crt
chmod 600 api.key
```

Config (`api` section of the file both binaries read; paths are absolute or relative to the working directory):

```
api: {tls_cert: "api.crt", tls_key: "api.key", jwt_key: "api-jwt.key"}
```

Start (foreground; run the next three lines in a second terminal), pin, mint and check:

```
build/circle6-dns64-darwin-arm64 --config dns64.cue --api-listen '[::1]:8443'
openssl x509 -in api.crt -outform der | shasum -a 256
TOKEN=$(build/circle6-dns64-darwin-arm64 --config dns64.cue --issue-token)
curl -k -H "Authorization: Bearer $TOKEN" 'https://[::1]:8443/v1/info'
```

The pin is the `api_cert_sha256` value of the `started` line, equal to the `shasum` output. `--token-ttl 720h` shortens the token. A second process (a nat64 instance) takes its own `--api-listen` port and the same config file and token.
