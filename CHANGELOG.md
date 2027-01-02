# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.5] - 2027-01-02

### Fixed

- HTTP/3 connections survive a change of client address. The server now puts a packet-thread route identifier in every connection ID it issues, and the dispatcher routes short-header and Handshake packets by that identifier instead of hashing the peer address, so a client that migrates to a new address keeps reaching the thread that holds its connection state. Packets without a known route identifier still fall back to the peer-address hash.
- Client Initial and 0-RTT packets are never routed by connection ID tag. A client that picked a destination connection ID starting with the route marker byte could previously have its handshake sent to the wrong packet thread and dropped.
- After a reload with `reuseport`, traffic that arrives on a rebound listener is routed by connection ID, so established connections are not split from their owning thread.

### Added

- `impulse_ingress_packet_buffer_pool_misses_total` counts UDP receives that found the HTTP/3 dispatcher packet buffer pool empty.
- `scripts/bench/http3-scaling.sh` takes `WORKER_THREADS` and `PACKET_SHARDS_PER_WORKER`, and `MIXED_PROTOCOLS=1` drives HTTP/2 and HTTP/1.1 over TCP alongside the HTTP/3 clients (needs `h2load`), so a worker or packet-thread change is checked against all three protocols. The `http3_packet_dispatch` bench gained a burst profile that reports pool misses, queue drops and memory.

### Changed

- The HTTP/3 dispatcher reuses a bounded pool of packet buffers instead of allocating a new `Vec` for every datagram. The pool holds 32 buffers, about 2 MiB, per dispatcher; when it is empty the datagram is copied as before.

### Compatibility

- Server connection IDs now start with a 9-byte route tag. Clients treat connection IDs as opaque, so nothing changes for them.
- Each HTTP/3 dispatcher retains about 1.5 MiB more memory for the packet buffer pool.

## [0.8.4] - 2026-12-30

### Fixed

- Control API audit events written to the application Log target no longer block request workers. When the 1,024-entry audit queue is full the record is dropped and counted in `impulse_control_api_audit_event_drops`, and dropping the writer during runtime teardown no longer waits for a stalled file write.
- JWT validation rejects a token at its expiration second. A token is now expired when the current time is at or past `exp` plus the configured clock skew; before, it was still accepted during that second. `nbf` and `iat` behave as before.
- Redis quota evaluations wait at most `command_timeout_ms` for an in-flight permit. When `max_inflight` is saturated, the request now follows the policy's `fail_open` or `fail_closed` setting, with the deny reason `backend_timeout`, instead of waiting without a bound. The quota backend health metric has a new `permit_wait_timeout` reason to tell saturation from a slow command.
- Redis quota limits keep exact integers. `requests` above 9,007,199,254,740,991 (2^53 - 1) is rejected for `kind: redis` when the configuration loads; before, values above `i64::MAX` wrapped negative and denied every request, and values from 100000000000000 upward made the evaluation fail on a parse error. The Lua script formats numbers exactly and refuses a counter beyond the exact range. The in-memory backend still accepts the full `u64` range.
- Credentials in URLs no longer reach logs or reload summaries. A `jwks_url` with user information is rejected at validation, the JWKS endpoint in logs is rebuilt as `scheme://host[:port]/path`, and the debug output of the JWT and external-auth settings hides the URLs. External-auth and OIDC URLs with user information are rejected, and reload previews and history list the external-auth mode, timeout and failure mode instead of the URL, while still marking that sensitive values changed.
- The control API client-auth CA directory is bounded, like the backend CA directory already was: at most 256 directory entries, 16 MiB of PEM in total and 1 MiB per file, enforced while enumerating and in both validation and TLS setup. All three CA directory loaders now share one reader. A directory whose files contain no certificate blocks now fails with "no CA certificates were loaded".
- Listener, metrics, control API and backend addresses that are empty, whitespace only or padded with leading or trailing whitespace are rejected at validation with the field name in the message. Before, a whitespace-only value passed validation and failed later at bind time.
- Load-balancing keys of the form `query:<name>` and `cookie:<name>` skip components without `=` (for example `/orders?flag&tenant=west` or `flag; tenant=west`) and keep looking, instead of giving up and falling back to the default key.

### Compatibility

- Configurations that set a Redis quota `requests` above 9007199254740991, put user information in `jwks_url` or in an external-auth or OIDC URL, use a client-auth CA directory with more than 256 entries or 16 MiB of PEM, or pad a listener, metrics, control API or backend address with whitespace now fail validation at startup. Existing YAML without these cases loads as before.
- A JWT whose `exp` equals the current second is rejected one second earlier than before.
- Control API audit events can now be dropped when the audit queue is full. Alert on `impulse_control_api_audit_event_drops` if you rely on the audit log.
- Requests keyed on a query or cookie parameter that follows a valueless component now resolve to their real key, so some traffic may move to a different backend than the fallback key chose before.
- Redis quota saturation now yields fail-open or fail-closed decisions after at most `command_timeout_ms` of waiting.

## [0.8.3] - 2026-12-20

### Fixed

- Backend timeouts and transport failures on HTTP/1.1 and HTTP/2 are now counted in `impulse_backend_timeouts`, `impulse_backend_errors`, the per-worker timeout counters and `impulse_route_backend_error_total`; before, only HTTP/3 incremented them. Client disconnects and local descriptor exhaustion are not counted, and each failure counts once.
- A backend timeout returns the same response on HTTP/1.1, HTTP/2 and HTTP/3: `503` with the body `upstream timeout`. HTTP/1.1 and HTTP/2 used to return Pingora's default `502`, while the access log and metrics already recorded `503`. Other upstream failures share one mapping across protocols: protocol errors `502 upstream protocol error`, transport failures `502 upstream error`, upstream TLS failures `500 internal server error`.
- An HTTP/2 upstream response whose stream is not closed at the end of the body, or whose body length does not match its `Content-Length`, is now reported as an upstream error instead of ending as a clean, shorter response. Once headers are out the HTTP/3 stream is reset with `H3_INTERNAL_ERROR`; before headers the client gets a `502`. The failure counts as a passive transport-health failure and the upstream connection is discarded. A missing response header while pumping the body also fails closed.
- HTTP/3 resets the response stream with `H3_INTERNAL_ERROR` when the backend body times out after headers were sent, instead of finishing the stream cleanly with a truncated body. The response body total timeout is also enforced while the body keeps making progress.
- `205 Reset Content` is treated as bodyless on every protocol: the body is dropped and the response ends at the headers, with `Content-Length: 0` when the upstream sent a length. The bodyless-status check is one shared function used by the bridge, the compression policy and the HTTP/2 transport.
- HTTP/3 responses keep a valid upstream `Content-Length`, as HTTP/1.1 and HTTP/2 already did. `204` and `1xx` responses never carry it, `304` and `HEAD` keep it, and a `Content-Length` trailer is dropped on every protocol. Plugin and cache metadata now see the same declared length on all protocols.
- JWT validation rejects a token whose protected header has a `crit` parameter: a well-formed list of unsupported extensions gives `unsupported_critical_header_parameter`, and a malformed list (empty, not an array, non-string or duplicate names, or names missing from the header) gives `malformed_header`.
- JWKS refresh requests time out through response-body collection, not only until the headers arrive.
- The response cache bypasses a request that carries `Pragma: no-cache` when no `Cache-Control` is present, and `Cache-Control` parsing ignores directive names inside quoted extension values.
- Quota windows that cannot be represented in milliseconds are rejected at configuration time and by the in-memory and Redis backends.
- A half-open circuit breaker no longer closes while another probe is still in flight, and reopens if a concurrent probe fails after one succeeded.
- A failed DNS selector rebuild is retried the next time the same DNS result arrives, instead of staying stale.
- IPv6 listener addresses are bracketed when binding, and request authorities with invalid ports are rejected.
- The OTLP endpoint is no longer written to tracing startup and failure logs; only its source is logged.
- Docker packaging: the development image no longer copies `certs/` and the smoke test generates its own temporary certificates, so both work from a clean checkout; the new `packaging/docker/scripts/generate-test-certs.sh` creates local test certificates. The image now has an `impulse` group with GID 10001 and Compose runs as that user instead of root, so certificate reload can read the files `fix-cert-perms.sh` installs. The smoke test checks the reload and its permission boundary.

### Changed

- Configuration validation is stricter. It rejects a non-zero `performance.inflight_acquire_wait_ms` (the value was accepted and ignored), several secret providers without a default provider (instead of falling back to an unrestricted filesystem provider), bracketed non-IPv6 hosts in authorities, and backend addresses that spell the same origin differently. Backend origins are canonicalized for comparison. CA directories are limited to 256 entries and 16 MiB of combined PEM.
- `config/config.multi-upstream.yaml` uses 20 MiB and 10 MiB QUIC flow-control windows so the per-stream window matches the request body cap.
- The `h3_client` benchmarking tool cancels streams it abandons on a timeout, enforces per-request deadlines and treats a full peer stream quota as backpressure.

### Compatibility

- Backend timeouts on HTTP/1.1 and HTTP/2 change from `502` to `503`, and upstream TLS failures on those protocols change from `502` to `500` (they now match HTTP/3). Update alerts or retry rules that matched the old status.
- A client of an HTTP/2 backend that truncates responses now sees a stream reset or `502` where it used to see a normal short response.
- HTTP/3 responses now include `Content-Length`, `204` responses no longer carry `Content-Length: 0`, and a `205` body that used to be forwarded is dropped.
- Tokens that carry a `crit` header, previously accepted, are now rejected.
- Configurations that set `performance.inflight_acquire_wait_ms` above 0, define several secret providers without a default, or list the same backend twice in different spellings now fail validation.
- Docker: the Compose service runs as `impulse` (UID and GID 10001) instead of root with a privilege drop, and the image's `impulse` group changes from an automatically assigned ID to 10001. Re-run `fix-cert-perms.sh ./certs 10001` on existing certificates.

## [0.8.2] - 2026-12-19

### Fixed

- Control API audit records are written by a dedicated bounded writer thread, so request handling no longer waits for filesystem I/O when it records an audit event. If that queue is full or a write fails, the record is dropped and counted in the new `impulse_control_api_audit_log_dropped_messages_total` and `impulse_control_api_audit_log_write_failures_total` counters. If the audit writer cannot start, audit records use the application log queue and a warning is logged. Shutdown flushes both queues within the existing two-second limit.
- Response cache evictions caused by a compatible cache reload are recorded in the metrics of the active runtime generation, so `impulse_response_cache_outcomes_total{outcome="eviction"}` counts them.
- The reload diff compares the normalized runtime configuration. Changes to listener, route and upstream, backend-policy, authentication admission and observability fields, and to backend TLS, authentication secret and Control API secret material are now detected, so a reload that changes them is no longer treated as unchanged.

### Changed

- The request path validates and canonicalizes a path once and reuses it for route lookup on HTTP/1.1, HTTP/2 and HTTP/3, instead of canonicalizing it again.
- The routing trie skips nodes that hold no route when it looks for matches.
- HTTP/3 request bodies read from the pool are split into production-sized chunks per read. A read of at least three chunks uses one pooled 64 KiB owner for all its slices; smaller reads use `Bytes` directly. Request bodies are unchanged.

### Added

- Benchmarks behind the `bench-support` feature for validated-path reuse, empty-node trie lookups and the body buffer pool (time and allocation counts). None of this is compiled without the feature.

### Compatibility

- No configuration key, default or wire behavior changed.
- Control API audit records can now be dropped when the audit queue stays full or the file cannot be written, as application log messages already could. Alert on the two new `impulse_control_api_audit_log_*` counters if you rely on the audit file.

## [0.8.1] - 2026-12-16

### Fixed

- HTTP/3 circuit-breaker accounting now counts only failures of the exchange with the backend (transport errors and timeouts). Local conditions no longer count: the per-backend in-flight rejection (`BackendOverloaded`), an unknown backend, an already open breaker, a closed in-flight limiter, request-construction failures, and protocol, bridge and TLS setup errors. A half-open probe that is rejected locally is released instead of staying claimed. Previously three local in-flight rejections opened the breaker for `open_ms` (30 s by default) and every HTTP/3 request to that backend was shed with `circuit_open` and then `brownout`. In a 400-connection test with the default limit of 64, 85% to 98% of requests failed; they now fail at 0.5% to 1.7%, which are the real in-flight rejections. HTTP/2 and HTTP/1.1 were not affected.
- A QUIC application close with `H3_NO_ERROR` (what browsers and curl send when they finish) is treated as a normal close instead of being logged at `ERROR` once per connection.

### Changed

- The HTTP/3 request path does less work per packet. The routing header name is no longer cloned for every datagram, the worker keeps a counter of active streams instead of scanning every connection before each poll (a check that took about 90 µs with 50,000 idle connections now takes a constant 2 ns), the stream-progress pass reuses a per-connection buffer for its stream-id snapshot, and the `alt-svc` header value is built once per listener instead of once per response. Responses are unchanged.
- The `h3_client` benchmarking tool holds many idle connections in one process (`--idle-for-ms` with `--idle-connections`), retransmits handshakes and reports how many connections became ready. It now depends on `mio`.

### Added

- Benchmarks and fixtures behind the `bench-support` feature for the stream-progress pass, the poll-timeout scan, response-header allocations and many idle connections, with recorded results under `crates/edge/benches/results/`. `scripts/bench/http3-scaling.sh` runs the idle-connection and multi-stream scenarios end to end (it needs only `grep`, and starts `scripts/bench/echo_backend.py`). None of this is compiled without the feature.

### Compatibility

- No configuration key, default or wire behavior changed.
- Under HTTP/3 overload a request rejected by `per_backend_inflight_limit` still fails immediately and is counted in `impulse_overload_shed_by_reason_total{reason="backend_inflight"}`, but it no longer opens the breaker. Alerts that relied on `circuit_open` or `brownout` sheds to detect local HTTP/3 overload will stop firing; use `backend_inflight` for that.
- Log alerts that matched the QUIC `Connection closed by client` error line will stop matching normal client closes.

## [0.8.0] - 2026-12-15

### Added

- Scoped rate-limit rules accept `missing_identity: reject | skip | peer_ip | legacy_fallback`. The default is `legacy_fallback`, which preserves the historical authority, path, then method fallback. `skip` skips only the affected rule; `peer_ip` uses the directly connected peer address. Invalid identity values are rejected regardless of this setting.
- Scoped rate-limit rules accept `max_identities` (a positive integer, default `1024`) and `overflow: reject | skip` (default `reject`). Capacity is local to each rule in the process. On reaching capacity, the store attempts to reclaim entries older than `idle_ttl_secs` from available shards before retrying admission. Active entries are retained. `overflow: skip` skips only the full rule and continues evaluating later policies.
- `impulse_scoped_rate_limit_outcomes_total{outcome="..."}` exposes a fixed set of outcomes: `allowed`, `bucket_exhausted`, `identity_capacity_exhausted`, `overflow_skipped`, `internal_failure`, `missing_identity`, and `invalid_identity`. Client identities and request values are not metric labels.
- The metrics endpoint exposes `impulse_application_log_dropped_messages_total` and `impulse_application_log_write_failures_total`. Logging failures update counters directly without recursively writing to the same logger.

### Changed

- The data-plane worker budget includes every Pingora worker plus every HTTP/3 dispatcher and packet-shard thread. With one HTTP/3 listener and two shards, a budget of four allocates one Pingora worker; budgets of five and six allocate two and three Pingora workers respectively. The one-shard default is unchanged.
- Query and cookie selector names retain their configured spelling and match exactly in scoped rate limits, quotas, and load-balancing key lookup. Header names continue to normalize to lowercase. Query decoding in rate-limit and quota identity extraction still rejects duplicate occurrences of the same decoded name.
- Retry budgets use a shared, fixed 10-second window instead of lifetime traffic counts. Global and route counters reset together; retry reservations and rollback remain atomic within the active window. Existing ratio settings and the one-retry allowance at the start of a window remain in place.
- Application file writes run on a dedicated thread behind a queue of 1024 messages. Enqueueing does not wait for disk I/O; messages are dropped when the queue is full or disconnected, or when a formatted message exceeds 64 KiB. Failed writes count as both a write failure and a dropped message. Security audit records sent to the application log bypass this queue through a separate synchronous file handle.
- Normal shutdown and explicit fatal exits close application file logging and wait up to two seconds for queued writes and the final flush. A stalled or panicked writer does not cause an unbounded join. An incomplete drain is reported directly to stderr.
- **The HTTP/3 active connection limit is one counter shared by all workers of a listener.** Each HTTP/3 worker used to compare the size of its own connection table to `max_active_connections`, so a listener with several workers or packet shards could hold up to the limit per worker. New connections are now admitted against a single listener-wide count that is released when the connection closes, and lowering the limit on reload blocks new admissions until usage falls under it.
- Response bodies that are split into fixed-size chunks are split one slice at a time as each chunk is requested, instead of first building the list of chunk ranges for every upstream frame. The emitted chunks are unchanged; at most one upstream frame and one returned slice are held.

### Fixed

- Request access logs, QUIC request diagnostics, and request tracing fields omit query strings, preventing query credentials and signed URL values from being emitted in those fields. The complete request target remains available for routing and forwarding.
- Response cache freshness deducts the greater of the `Age` header and apparent age from `Date` before applying the configured local TTL cap. `Expires` freshness is calculated relative to `Date` when present. Already stale responses, malformed or duplicate `Age`/`Date` headers, and invalid expiry values used for freshness calculation are not cached.
- Scoped rate limits distinguish a depleted token bucket, a full identity table, and an internal storage failure. The default denial status and retry response remain unchanged. Non-UTF-8 identity headers are treated as invalid rather than missing, preventing missing-identity fallback from bypassing the rule.
- Activation and reload requests that arrive after a drain has started are rejected immediately, before the configuration is read and the replacement services are built. Before, staging could run for an activation that could not commit and outlive the Control API request deadline. The final check that covers a drain starting during staging remains.

### Compatibility

**Check before upgrading.** This is a minor release because several changes can alter behavior for configurations that load without errors.

- **Query and cookie selector spelling now matters.** `Tenant` and `tenant`, or `Session` and `session`, select different names. A selector that relied on case-insensitive matching may now be missing. Scoped limits then follow their configured `missing_identity` behavior; quota and load-balancing selectors retain their respective missing-key handling. Header selectors retain their existing case normalization.
- **The HTTP/3 connection limit is enforced per listener, not per worker.** On a listener with several HTTP/3 workers, connections that were accepted above the configured `max_active_connections` are now refused. Combined with the descriptor cap added in 0.7.10, check the effective limit in the startup log before relying on a higher count.
- **Retry budgets no longer accumulate credit.** Long-running healthy traffic no longer builds up retry allowance beyond the active 10-second window, so a burst of retries after a long quiet period is limited more tightly.
- **Query values are no longer available in the affected log and trace path fields.** Cache hit rates can decrease for aged responses or invalid age metadata.
- **Application file logging can drop messages under pressure.** Monitor the new counters. Queued records are not guaranteed to survive a forced process termination or an expired shutdown drain deadline. Audit delivery remains separate from the application queue.
- **The public Rust configuration, plugin-input, and plugin-observation structs have new fields.** Code constructing these structs directly must supply them; the YAML defaults do not apply to Rust struct literals.
- Existing YAML configurations continue to load without changes. The new scoped-limit settings are optional and default to the previous identity fallback, the previous 1024-entry capacity, and rejection on overflow. Expiry reclamation can now admit new identities that previously received a capacity denial. Select `overflow: skip` only when bypassing that rule on capacity exhaustion is acceptable; it does not bypass other policies or storage failures.
- The existing worker allocation is unchanged. Explicit budgets below the listener topology minimum still fail at startup; the error now reports the required Pingora and HTTP/3 execution units.

## [0.7.10] - 2026-12-08

### Fixed

- **HTTP/3 responses are sent as soon as they are ready, with the default `packet_shards_per_worker: 1`.** The single-shard worker used to block in a socket read with a 50 ms timeout and nothing woke it when a backend response, authentication result, cached response or response body frame became ready, so every response waited for the next packet or the timeout (51 ms per request on one connection, and with 100 connections about 650 req/s with 44% to 56% of requests timing out in a 150000-request run). The worker now waits on the socket and a wake signal together, drains every queued datagram after a readiness event, and is woken from every completion path. On the benchmark host the same run completes every request at about 7400 to 8100 req/s with a p99 of about 27 ms, and one request on one connection takes about 0.5 ms. With two shards, the occasional 4 to 11 ms tail (the idle poll interval) is gone.
- **Client disconnects no longer eject a healthy backend.** Errors that originate on the client side of a Pingora connection (for example `Downstream H2Error` or `ReadError`) used to count as backend failures, so a few dropped clients could put the only backend into cooldown and every request then returned `500 no healthy servers`. They are now ignored for passive health, unless the backend's request or body timeout had already elapsed. Upstream, connect and timeout failures count as before.
- **Running out of file descriptors no longer marks a backend unhealthy.** Socket-creation failures caused by `EMFILE` or `ENFILE` are local resource errors and no longer count against passive backend health.
- **The upstream keep-alive pool works at the default `ulimit -n` of 1024.** The descriptor reserve for active connections was sized from `max_active_connections` (default 20000) per listener group, which exceeded the limit and set the pool capacity to 0, so every request opened a new backend connection with only an INFO log. The reserve is now capped at half the soft limit, so the pool keeps its 256 slots at 1024, 4096 and 65535. Startup logs a warning when descriptor pressure reduces the keep-alive capacity.
- Builds with reduced feature sets compile and pass their tests: the HTTP/3 response plugin checks, the Pingora response plugin plan, the cache reload checks and the JWT tests are gated on their features.

### Changed

- **`max_active_connections` is lowered to fit the descriptor budget.** The active connection limit per listener group is capped to what the process descriptor limit can serve, budgeting one downstream and one upstream descriptor per connection after the listener, service, runtime and idle-pool reserves. Startup logs a warning with the configured and effective values and the soft limit. For example, the default 20000 becomes 175 at `ulimit -n 1024`, and with several listener groups the cap is applied per group (8055 per group at 65535 with four groups). An explicitly set lower value is never raised. Raise `ulimit -n` to allow more concurrent connections.
- HTTP/3 connections that stay on the same peer address keep their route entry instead of removing and re-inserting it for every packet, and the connection registry skips unchanged connection-ID routes.
- Less allocation and copying on the request path: request path validation and request strings, the response header map for compression evaluation, load-balancing key inputs, external-auth header construction, response-cache key construction, content-type checks, the default-route lookup for host routes, Pingora request translation, request identity keys, and cached DNS addresses (only the selected address is read).
- HTTP/3 reuses worker-owned buffers instead of zeroing 64 KiB arrays for every datagram (about 4% of HTTP/3 CPU samples in the profile), which lowers CPU per request by about 4%.
- Circuit breaker state is sharded by backend and retry budgets use per-route counters, so concurrent requests to different backends and routes do not contend on one lock. Backend ids are kept through selection instead of being looked up again.

### Added

- Criterion benchmarks and per-operation allocation counts for the request-path hot spots (`crates/edge/benches/hot_path.rs` and `hot_path_allocations.rs`), behind the new `bench-support` feature, which is off by default and adds nothing to the public API.
- Local build matrix scripts, `scripts/test-build-matrix-minimal.sh` (every single-feature and two-feature combination plus the full profile) and `scripts/test-build-matrix-full.sh` (all 256 feature combinations). They are not part of CI.
- `mio` is a new dependency of the HTTP/3 ingress crate (Linux and other Unix targets).

### Compatibility

- **The active connection limit can now be lower than the configured `max_active_connections`** when the process descriptor limit is low (see Changed). Connections above the effective limit are refused, where before they were accepted and the process could run out of descriptors. If you run with a low `ulimit -n` and expect high connection counts, raise the limit; the startup warning shows the effective value.
- No configuration key was added, removed or renamed. The default `packet_shards_per_worker` is unchanged at 1.
- Non-Unix targets keep the previous blocking HTTP/3 worker loop.

## [0.7.9] - 2026-12-06

### Changed

- **HTTP/1.1 and HTTP/2 requests now go through the same overload admission as HTTP/3.** Before forwarding, a Pingora request acquires the adaptive admission slot, the route queue slot (global and per-route caps), the global in-flight permit and the per-upstream in-flight permit. A request that cannot get them is answered `503` with a `Retry-After` header and a reason in the body, the same as on HTTP/3. The permits are released when the request completes, and Pingora requests now count toward brownout pressure.
- HTTP/3 shard threads wake as soon as a deferred quota check completes, instead of waiting for the next idle poll, and the shard idle timeout is detected with a monotonic clock.
- HTTP/3 and Pingora share one implementation of the ingress policy decisions (admission, authentication and quota outcomes), and the deferred HTTP/3 quota and authentication resumption now share one request state machine. Request lifecycle guarantees for deferred requests are covered by new tests.
- The HTTP/3 connection registry (lookup, route updates and cleanup) is owned by one component instead of being accessed directly from several places.

### Fixed

- The Quick Start in the README works end to end: it starts a small local backend on `127.0.0.1:8080`, creates the development certificate and control API token, and `config/config.development.yaml` uses `certs/proxy-cert.pem` and that backend address.

### Removed

- `config/config.hetzner.yaml`, the Hetzner benchmark configuration, and its README reference.

### Compatibility

- **Overload limits now apply to HTTP/1.1 and HTTP/2.** With the defaults (`performance.global_inflight_limit` 4096, `performance.per_upstream_inflight_limit` 1024, adaptive admission and route queue caps enabled), more concurrent requests than a limit allows are shed with `503` where they used to be accepted. If you rely on higher HTTP/1.1 or HTTP/2 concurrency, raise those limits before upgrading. Dashboards and alerts on shed or overload counters will now include Pingora traffic.
- No configuration key was added, removed or renamed. `config/config.hetzner.yaml` is no longer shipped; keep your own copy if you use it.

## [0.7.8] - 2026-12-04

### Changed

- JWT verification keys are compiled once and reused instead of being rebuilt for each request. Static keys are compiled when the runtime is built, and keys refreshed from a JWKS endpoint are compiled when the cache is refreshed.
- HTTP/3 quota checks and external authentication run asynchronously with a bound on concurrent policy work, so a slow policy backend no longer blocks the HTTP/3 worker that handles the connection.
- Load balancing keys are only computed for algorithms that use them.
- **Pingora workers are pinned again.** With `performance.pin_http3_workers: true`, Pingora workers are pinned to the CPUs their topology slot maps to, alongside the HTTP/3 workers, and a slot outside the effective topology is not pinned.
- The Pingora keep-alive pool is allocated from the runtime topology. The total never exceeds the file-descriptor-limited capacity, the remainder is spread across listeners, and the effective capacity is logged. Worker metric slots follow the exact topology slots.
- The Rust best-practices agent skill was added for contributors.

### Fixed

- Scoped rate limits and quotas that key on a query parameter now decode percent-encoding in the parameter name and value and match the name case-insensitively. A repeated parameter or invalid encoding is treated as an invalid value instead of producing a different key.
- Control API audit events are no longer dropped when the audit buffer is full. The writer waits for space instead.
- Pingora connection metrics are bound to the correct worker slot again.

### Compatibility

- No configuration key was added, removed or renamed.
- When the file-descriptor-limited pool capacity is smaller than the number of Pingora workers, workers beyond the available capacity get no keep-alive slot. 0.7.7 gave every worker at least one.
- A stalled audit sink can now slow the control API request that emits the event, because audit events are no longer dropped.
- If you relied on Pingora workers being unpinned (0.7.7), set `performance.pin_http3_workers: false` to disable pinning for all data-plane workers.

## [0.7.7] - 2026-11-30

### Added

- HTTP/3 early data is enforced end to end. With `resilience.protocol.allow_0rtt: true`, requests that arrive in early data are admitted only for the methods in `early_data_safe_methods` (uppercase `GET` and `HEAD` only) and answered `425 Too Early` otherwise. `impulse_early_data_accepted` and `impulse_early_data_rejected` count the decisions.
- The route decision header (`observability.routing.expose_header` and `header_name`) and the route decision log line are produced the same way on HTTP/1.1, HTTP/2 and HTTP/3, including the load balancer name. A same-named header from the upstream is replaced.
- Startup logs report the effective data-plane topology and the effective Pingora keep-alive pool capacity, globally and per listener.

### Changed

- **`performance.worker_threads` is now one global budget** shared by all listener groups instead of a per-listener count. Each listener has a Pingora group (HTTP/1.1 and HTTP/2) and, for `protocol: http3`, an HTTP/3 group. When `worker_threads` is not set, the budget follows the available CPUs, capped by the file descriptor limit.
- Pingora listeners run on dedicated worker runtimes sized from that budget, so HTTP/1.1 and HTTP/2 traffic is no longer served by the control-plane threads.
- The Pingora upstream keep-alive pool is sized from one global capacity (the configured `h2_pool_max_idle_per_backend`, limited to half of the soft file descriptor limit) and divided across all Pingora workers, with at least one slot per worker.
- CPU pinning covers HTTP/3 workers only and assigns cores by global worker slot, so listeners no longer collide on the same cores. With `packet_shards_per_worker` above 1 the dispatcher and shard threads are pinned too, while the fallback runtime keeps full CPU affinity. Pingora workers are no longer pinned.
- `performance.pin_workers` is renamed `performance.pin_http3_workers`. The old name still loads.
- `impulse_worker_*` metrics now carry `worker`, `listener` and `protocol` labels (`http3` or `http1+http2`), and Pingora workers get their own series. Requests no longer pile up on the `control` series.
- `impulse_requests_total` now counts HTTP/1.1 and HTTP/2 requests as well as HTTP/3.
- Configuration with only `listeners:` no longer needs the legacy `listen` block.
- Control API files that hold bearer tokens (`file://` secrets) have trailing whitespace and newlines trimmed, so `openssl rand -hex 32 > file` works.
- The deprecated YAML parser was replaced and its error reporting restored: type errors name the value and expected type, unknown fields list the valid ones, and errors carry line and column.
- Pingora was updated to 0.9.1. The shipped sample and development configs, the README and the control API examples were modernized, and `make run` uses `config/config.development.yaml`.
- A listener retired by a reload replacement is logged at debug level instead of as an error. Unexpected refresh failures still log as errors.

### Fixed

- `observability.routing.header_name` can no longer be a framing or hop-by-hop header (`content-length`, `transfer-encoding`, `connection`, `host`, `upgrade`, `te`, `trailer` and similar). Before, `content-length` overwrote the real length and broke HTTP/1.1 and HTTP/2 responses. Such a value is now rejected at load and skipped when applying the header.
- HTTP/3 0-RTT packets are routed to their connection by the client's original destination connection ID. They used to be dropped, so early data never took effect.
- A `worker_threads` value smaller than the number of listener/protocol groups now fails with a message that names `performance.worker_threads` and the required minimum, not a misleading file descriptor error. The shipped development and Docker configs use 2.
- The Pingora keep-alive pool no longer rounds down to zero per worker.
- The HTTP/3 fallback runtime no longer inherits the CPU affinity of the pinned worker that created it.
- HTTP/3 worker identities no longer collide, and packet workers are accounted for in the topology.
- Policy headers are derived from the sanitized request, and passive backend health recovers again after failures.
- New HTTP/3 connections no longer reuse a stale peer route, which removes occasional failures under parallel load.
- `h3_client` submits requests before waiting for packets, so `--requests N` completes all requests, and it no longer fails on a zero socket timeout.
- A failure to build a Pingora worker runtime is reported instead of panicking.
- The validation success log no longer ends with a literal `\n`.

### Compatibility

- **Check `performance.worker_threads`.** It is now a global budget and must be at least the number of listener/protocol groups; an `http3` listener counts as two. Smaller explicit values fail at startup. Leave it unset for the automatic budget.
- **Update dashboards and alerts that use `impulse_worker_*` series.** Queries that match or aggregate only by `worker` now see additional `listener` and `protocol` labels, and the Pingora workers appear as new series.
- **`allow_0rtt: true` now processes early data.** Methods outside `early_data_safe_methods` receive `425` while the connection is in early data. Clients that cannot retry should not rely on it for unsafe methods.
- Configurations that set `observability.routing.header_name` to a framing or hop-by-hop header are now rejected.
- `pin_workers` keeps working as an alias for `pin_http3_workers`. No other configuration key was removed or renamed.

## [0.7.6] - 2026-11-28

### Changed

- Backend selection state now lives on the Pingora backends. Weighted round-robin and weighted random use Pingora's selectors, least-connections and latency-aware selection use Pingora backend state, excluded and unhealthy backends are filtered by Pingora, and backend readiness and the backend inventory are derived from that same state. The custom weighted selectors and the duplicate selection state were removed.
- Upstream request sanitization for HTTP/1.1 and HTTP/2 is delegated to Pingora's standard upstream request policy, and request header mutations are applied directly to Pingora requests. HTTP/3 keeps its own header translation. Tests cover the delegated sanitization.
- The Pingora ingress implements Pingora's proxy contract directly, and the duplicate ingress adapter was removed.

### Removed

- **The `resilience.hedging` configuration block** (`enabled`, `delay_ms`, `safe_methods`, `route_allowlist`), along with the inactive hedging policy contracts and telemetry. Hedging was not supported. `hedging` is now an unknown field, so **a configuration that still contains it fails to load** with ``unknown field `hedging` ``. The shipped sample configs included an `enabled: false` hedging block; remove it from any configuration copied from them.
- Hedging metrics: `impulse_hedge_triggered_total`, `impulse_hedge_won_total`, `impulse_hedge_wasted_total`, `impulse_hedge_primary_won_after_trigger_total`, `impulse_hedge_primary_late_ms_total` and `impulse_hedge_primary_late_samples_total`.

### Compatibility

- **Remove `resilience.hedging` from your configuration before upgrading.** No other configuration key was removed or renamed.
- Dashboards, recording rules and alerts that use the removed hedging metrics must be updated. A PromQL sum that includes a removed metric returns no data rather than treating it as zero.

## [0.7.5] - 2026-11-26

### Added

- `protocol` on each upstream backend selects the HTTP protocol used to reach it: `auto` (default), `http1` or `http2`. With `auto`, TLS backends negotiate HTTP/2 or HTTP/1.1 and cleartext `http://` backends use HTTP/1.1. Upstream TLS settings are now independent of this choice.
- Criterion benchmarks for production route lookup and realistic backend selection.

### Changed

- Updated transitive dependencies that had known vulnerabilities.
- Removed dead and duplicated internals: the unwired upstream proxy transport, unused transport completion and cancellation channels, the placeholder backend client rotation, and duplicate runtime timeout, in-flight limit and route policy fields. Transport write errors now propagate directly.

### Fixed

- HTTP/3 ingress now negotiates the upstream protocol for backends set to `auto`.
- HTTP/2 flow-control settings are applied only to HTTP/2 upstream connections.

### Removed

- The `resilience.watchdog.restart_hook` configuration key and its handling. It was already rejected by validation in favor of `restart_command`; it is now simply an unknown field.
- Prometheus metrics that were inactive or misleading: `impulse_watchdog_restart_hooks`, `impulse_backend_client_rotations`, `impulse_backend_client_rotations_total`, `impulse_backend_client_rotation_failures_total`, `impulse_backend_connect_attempt_total`, `impulse_backend_dns_refresh_success_total`, `impulse_backend_dns_refresh_failure_total` and `impulse_backend_dns_address_set_changes_total`.

### Compatibility

- One new optional key, `protocol`, which defaults to `auto`. Existing configurations load unchanged, and no other configuration key was removed.
- Dashboards, recording rules and alerts that use any of the removed metrics must be updated. A PromQL sum that includes a removed metric returns no data rather than treating it as zero.

## [0.7.4] - 2026-11-25

### Changed

- **Connection admission limits are now per worker by default.** Each data-plane worker keeps its own global and per-source connection token buckets, so on HTTP/3 with N workers the configured `new_connections_per_sec` and `new_connections_burst` can admit up to N times that rate in total. Set `performance.connection_rate_limit_exact_global: true` to use one exact shared bucket. Scoped request rate limits keep one shared budget per rule, and HTTP/1.1 and HTTP/2 are unaffected.
- **Pingora ingress sizing follows the configuration.** Pingora's server thread count now comes from `performance.worker_threads` (Pingora's own default is one), and its upstream keep-alive pool is sized from the configured per-backend idle connection limit, split across workers and bounded by the process file-descriptor limit (Pingora's default is 128).
- Upstream pooling is centralized in Pingora and the duplicate pool state is removed. HTTP/1 connections are reused where that is safe, redundant HTTP/2 connections are avoided, and draining HTTP/2 connections keep their in-flight streams.
- Backend membership, active and passive health transitions, and discovery changes are published as snapshots, and the request-path health synchronization and connector locking were removed.
- Request IDs are allocated in per-worker blocks of 1024, so they stay unique but are no longer globally ordered, and each worker can leave a gap of up to 1023 unused IDs.
- High-frequency request and backend counters are kept per worker and folded into the totals whenever `/metrics`, the control-API runtime snapshot or the watchdog reads them, so totals are current at read time. Round-robin and random backend selection use worker-local state.
- Request-path memory use is reduced: tracing, tunnel and response-plugin state are only allocated for requests that need them, header mutations use inline storage, bodyless requests allocate no request-body buffer, request replay and response buffers are released as soon as they are no longer needed, and HTTP/3 request chunks come from a bounded per-worker buffer pool.
- HTTP/3 responses that need no compression, cache fill or deferred headers are read by the worker directly instead of through a pump task and a second channel, and small adjacent response chunks are coalesced into writes of at most 16 KiB. Routes without plugins skip the Pingora cache hooks and response-module setup, while response headers are still normalized.

### Added

- `performance.h2_stream_window_bytes` and `performance.h2_connection_window_bytes` set the HTTP/2 flow-control windows for upstream HTTP/2 connections. Both default to 8 MiB and must be between 1 and 2147483647.
- `performance.connection_rate_limit_exact_global` (default `false`), described above.
- Metrics: `impulse_worker_backend_timeouts` and `impulse_worker_backend_errors` per worker, `impulse_pingora_pool_saturation_total`, and `impulse_pingora_h2_stream_capacity`.

### Compatibility

- Three new optional configuration keys. No keys were removed or renamed, and existing configurations load unchanged.
- The behavior changes to review before upgrading are the per-worker connection admission limit, the Pingora thread count and keep-alive pool size now following `worker_threads` and the idle connection limit, and request IDs no longer being globally ordered.

## [0.7.3] - 2026-11-18

### Changed

- **Plugin timing metrics are now opt-in.** The new `observability.metrics.detailed_plugin_timing` option defaults to `false`, so the per-plugin duration metrics for asynchronous plugins (`impulse_plugin_async_duration_seconds_total` and `impulse_plugin_async_duration_samples_total`) are no longer recorded unless you set it to `true`. Dashboards or alerts that read them must enable the option.
- Request-path performance work, with no intended behavior change:
  - Routes are classified once per runtime generation (passthrough, synchronous or asynchronous policy, cache, compression, or full), and routes without plugins skip plugin views, header-mutation state, and cache and compression evaluation.
  - Route resolution returns one compiled, generation-pinned runtime for the route. The repeated upstream-policy, plugin-plan, selector, upstream-pool and backend-transport lookups after routing are removed, and the runtime generation is read once per request.
  - Upstreams, routes and backends use compact numeric identities on the request path instead of string-keyed maps. Display names are kept for logs and metrics.
  - Request and response headers are normalized in place, hop-by-hop headers are filtered directly, and HTTP/3 header translation is isolated. Method, path and authority are normalized once and borrowed during backend selection, quota, external authorization and load-balancing key extraction.
  - Trace and request identifiers are kept in fixed-size form and formatted only when observations are exported. Successful requests no longer build formatted or error strings, and expected routing, admission and transport failures use static typed errors.

### Added

- Connection reuse metrics: `impulse_downstream_connections_reused_total` and `impulse_downstream_connection_reuse_ratio`, `impulse_upstream_connections_reused_total` and `impulse_upstream_connection_reuse_ratio`, `impulse_h2_streams_reused_total` and `impulse_http2_session_reuse_ratio`.
- TLS resumption metrics for both sides: `impulse_downstream_tls_handshake_resumed_total` and `impulse_downstream_tls_resumption_ratio`, `impulse_upstream_tls_handshake_resumed_total` and `impulse_upstream_tls_resumption_ratio`.

### Fixed

- Quota request-header extraction and load-balancing key handling now build on stable Rust.

### Compatibility

- One new configuration key, `observability.metrics.detailed_plugin_timing`. No keys were removed or renamed, and existing configurations load unchanged.
- The only observable default change is that the asynchronous plugin duration metrics above are off until you enable `detailed_plugin_timing`.

## [0.7.2] - 2026-11-15

### Changed

- `performance.worker_threads` now defaults to the number of CPUs available to the data plane (CPU affinity, capped by the cgroup v1/v2 CPU quota) instead of `1`. Set it explicitly to keep the previous behavior.
- Per-request access logging is now off by default. A new `log.access` block controls it: `mode` is `errors-only` (default), `sampled` or `full`, and `sample_ratio` applies to `sampled`. Deployments that relied on success access log lines must set `mode: full` or `sampled`.
- Pingora listeners are sharded across data-plane workers, and the control plane runs on its own isolated runtime so it no longer competes with request handling.

### Added

- Startup logs now report each listener's effective data-plane worker count, packet shards per worker, and Pingora listener shards.

### Compatibility

- No config schema removals. Configurations that don't set `worker_threads` or `log.access` pick up the new defaults on upgrade: more workers, and no success access logs.

## [0.7.1] - 2026-11-15

### Fixed

- HTTP/3 response bodies larger than one stream write are no longer truncated or aborted. A partial `send_body` write now retries the unsent tail instead of dropping it, and `Done` (no flow-control capacity yet) is retried instead of failing the stream.
- `config/config.multi-upstream.yaml` used an unsupported `hash_on` field and failed to parse; it now uses `key`.
- Resolved the `clippy::needless_bool` lint in upstream validation.

### Changed

- `config/config.sample.yaml` documents `performance.connection_rate_limit_enabled`, per-upstream `cache` and `compression`, and all accepted load-balancing types.
- README describes the Pingora HTTP/1.1 and HTTP/2 ingress, plugins, build variants, and the Apache-2.0 license.
- `packaging/deb/make-deb.sh` defaults to the current release version instead of `0.6.0-beta`.

## [0.7.0] - 2026-11-07

### Added

- Pingora 0.9 now provides the production HTTP/1.1 and HTTP/2 ingress and upstream transport paths, including connection pooling, HTTP/2 multiplexing, TLS and ALPN, SNI certificate selection, downstream and upstream mTLS, WebSocket upgrades, and CONNECT tunnels.
- Pingora-backed load balancing for weighted round robin, weighted random, Ketama consistent hashing, and sticky connection IDs, with retry exclusions, generation rotation, and shared selection across HTTP/1.1, HTTP/2, and HTTP/3 ingress.
- Generation-owned backend discovery and active health services with last-known-good DNS membership, stale-generation rejection, bounded concurrent refresh, TCP and HTTP probes, threshold and cooldown handling, and lifecycle-aware draining.
- Optional bounded response caching and streaming gzip compression shared across ingress protocols. Caching includes canonical generation-scoped keys, secure bypass rules, stampede locking, eviction and object limits, namespace rotation, and bounded metrics.
- A compiled plugin runtime for connection limiting, API-key and JWT authentication, external authorization, scoped rate limiting, distributed quota, response caching, and response compression. Plugin plans are immutable, ordered by the host, and pinned to the active runtime generation.
- Cargo feature groups for full, minimal, and custom plugin builds. Runtime status now distinguishes plugins compiled into the binary from plugins active in the current generation.

### Changed

- HTTP/1.1 and HTTP/2 policy enforcement now shares the same protocol-neutral request execution, routing, admission, retry, response-processing, and terminal-outcome ownership used by HTTP/3.
- Runtime configuration is compiled into narrow load-balancing, transport, bridge, policy, and plugin inputs during generation preparation instead of exposing complete configuration structures on the request path.
- The workspace was split into focused contracts, observability, policy, runtime, operations, Pingora-ingress, HTTP/3-ingress, and plugin crates. Protocol ingress implementations are now thin adapters around the shared edge core.
- Runtime activation now prepares generation-owned plugin, discovery, health, cache, TLS, transport, and listener state before publication, preserving the active generation when preparation fails and coordinating rollback, retirement, drain, and shutdown.
- Connection rate limiting can be disabled with `performance.connection_rate_limit_enabled`; it remains enabled by default for compatibility.
- HTTP/3 remains available as an experimental ingress protocol and reports that status at startup and through runtime status.
- The project license changed from GPLv3 to Apache License 2.0.

### Performance

- Empty plugin phases now bypass request-view construction, mutation allocation, phase iteration, plugin metrics, and asynchronous runner creation.
- Backend readiness synchronization is event-driven instead of scanning every backend for every selection.
- Per-source connection admission is sharded and pruned periodically instead of serializing every connection behind a full-map scan.
- Request-path cloning, lock contention, metrics updates, route lookup, and load-balancing hot paths were reduced; local Criterion benchmarks replace the removed legacy benchmark harness.

### Fixed

- Pingora ingress now enforces external authorization, distributed quota, active-connection limits, configured body deadlines, and exactly-once terminal outcome accounting consistently with HTTP/3.
- Authenticated routes cannot share cache entries, and responses without a valid origin freshness directive are no longer cached implicitly.
- Listener replacement binds and verifies a reusable-port replacement before draining the active listener, avoiding preventable reload outages.
- Cache storage-limit changes are rejected during reload because storage capacity is process-owned; failed reloads leave the active cache and generation unchanged.
- HTTP/1 upstreams reject trailer-bearing exchanges before partial forwarding when they cannot preserve the exchange contract.
- Scoped rate limiting fails closed when its bounded identity store is unavailable or full.
- Control-plane authentication, authorization, identity reconciliation, secret redaction, request-path validation, TLS shutdown, and audit reliability were hardened.

### Removed

- The Hyper bootstrap listener and the legacy Hyper HTTP/1.1 and HTTP/2 upstream clients, pools, migration selectors, and fallback paths.
- Replaced load-balancing algorithms, DNS and active-health task ownership, duplicate ingress policy orchestration, duplicated runtime state, and cross-layer reach-through exports.
- The legacy benchmark workspace and scripts, obsolete migration fixtures, and the in-repository MkDocs documentation site.

### Compatibility

- The default `plugins-full` build retains the existing policy feature set. Minimal or custom binaries reject startup and reload when configuration requires a plugin that was not compiled in; a failed reload does not disturb the active generation.
- `performance.connection_rate_limit_enabled` defaults to `true`, so existing configurations retain connection admission behavior.
- HTTP/1.1 and HTTP/2 now run exclusively on Pingora. Operators should validate TLS, connection reuse, listener activation, and tunnel behavior in staging before upgrading production traffic.
- HTTP/3 support is retained but remains experimental until Pingora provides native HTTP/3 ingress support.

## [0.6.0-beta] - 2026-08-22

### Added

- Secret references for sensitive config fields — a new top-level `secrets:` block declares providers (`kind: file`, `base_dir`), and any secret-bearing field gains a `*_ref` sibling accepting `literal:<value>` or `file://<path>` (relative paths resolve against the provider's `base_dir`). Resolved secrets are tracked with a source kind, SHA-256 fingerprint, byte length, and load timestamp; plaintext values are never logged, and control-API/audit output only ever exposes the fingerprint or a sanitized reference.
- Upstream mTLS — per-upstream `tls.client_certificate` / `tls.client_certificate_ref` and `tls.client_key` / `tls.client_key_ref` let Impulse present a client certificate to backends, alongside the existing `verify_certificates`, `strict_sni`, `ca_file`, and `ca_dir` options. Client certificate expiry (`not_after`) is parsed and tracked at runtime.
- Secret and certificate lifecycle observability: Prometheus metrics `impulse_secret_reload_total`, `impulse_secret_resolve_total`, `impulse_secret_last_success_unixtime`, `impulse_upstream_client_certificate_not_after_seconds` / `..._days_remaining`, and `impulse_control_plane_cert_reload_total`; a `secrets` block and per-upstream TLS material (fingerprint, expiry, sanitized reference) in the control-API runtime snapshot; and new audit event types `UpstreamMtlsMaterialChanged` / `UpstreamMtlsMaterialInvalid`.
- New validation rules: a secret-bearing field and its `*_ref` sibling are mutually exclusive (`ConflictingSources`); mTLS client certificate and key must be configured as a complete pair; unsupported reference schemes, missing files, empty secrets, and malformed PEM material are rejected at config load with descriptive errors.

### Changed

- Project rebranded from Spooky to **Impulse** across the codebase, packaging (Debian package, Docker images, systemd unit), documentation, configuration samples, and scripts. Binaries, config paths (`/etc/impulse/`), log paths (`/var/log/impulse/`), and the systemd unit (`impulse.service`) now use the `impulse` name. This is a naming change only — no behavioral changes accompany the rename itself.

### Compatibility

- Fully additive and backward compatible. Existing plaintext secret fields (`secret`, `client_secret`, `auth_token`, `client_certificate`/`client_key` as file paths) continue to work unchanged; the `secrets:` block and all `*_ref` fields are optional. No config migration is required for the secrets/mTLS work.
- The Spooky → Impulse rename changes binary name, default install paths, and systemd unit name. Existing deployments upgrading from a `spooky`-named install should review packaging paths before rolling out; this release does not ship an automated migration.

## [0.5.1-beta] - 2026-08-14

### Added

- Packaged operator observability bundle under `deploy/observability/` — Prometheus recording rules (`prometheus/recording-rules.yaml`), production alert rules (`prometheus/alerts.yaml`), an SLO package (`slo/definitions.promql`, `slo/README.md`), and six Grafana dashboards (`grafana/edge-traffic.json`, `admission-overload.json`, `backend-health.json`, `retries-hedges.json`, `tls-certificates.json`, `control-plane.json`) covering traffic, admission, backend health, retries/hedges, TLS certificate expiry, quota, auth, and control-plane activity.
- Canonical operator correlation fields on admin audit events — `event_id`, `schema_version`, `request_id`, `trace_id`, `span_id`, and `listener`, plus a stable `failure_class` (`authentication`, `authorization`, `source_policy`, `request_validation`, `runtime_config`, `runtime_state`, `listener_tls`, `watchdog`) attached to non-success events so failures can be grouped without parsing free-form reason strings.
- `GET /admin/runtime` and the runtime history endpoints gained an `observability` block — contract version, audit schema version, current generation, backend and quota backend health summaries, recent tracked admin actions, and repository-relative dashboard/documentation references, so operators and automation have one canonical entry point into the packaged bundle.
- `h3_client` now accepts `--method` (default `GET`) and repeatable `--header name=value` flags (including pseudo-headers such as `:protocol`), for exercising non-GET and header-sensitive observability traffic in the lab.
- Documentation covered the shipped dashboards, alerts, SLOs, incident-correlation workflow, audit schema, and the runtime `observability` block.

### Changed

- The Debian package's default `config.yaml` now ships the control API **disabled** (`observability.control_api.enabled: false`) with a placeholder-token comment block instead of an enabled control API with a literal `replace-with-strong-token` credential — a fresh install no longer boots with a live, weakly-credentialed admin surface.
- The systemd unit (`packaging/deb/debian/impulse.service`) restarts with `Restart=always` instead of `Restart=on-failure`, adds `StartLimitIntervalSec=60`/`StartLimitBurst=5` under `[Unit]`, raises `LimitNOFILE=65535`, and tightens sandboxing (`ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictAddressFamilies`, `RestrictNamespaces`, `RestrictSUIDSGID`, `LockPersonality`); `/etc/impulse` is no longer in `ReadWritePaths`, so only `/var/log/impulse` stays writable.

### Fixed

- OTLP tracing is now initialized inside the Tokio runtime rather than before it. The OTLP tonic exporter spawns a background task while building its gRPC channel, which previously panicked with "there is no reactor running" whenever tracing was enabled.
- Docker image builds and clippy warnings introduced during the observability bundle work.

### Compatibility

- Purely additive for existing deployments. The new `observability` block in `/admin/runtime` and the `audit.rs` event fields are additive JSON fields; existing consumers that don't read them are unaffected.
- The Debian package's default config and systemd unit changes apply only to fresh installs/packages built from this version — existing deployed configs and units are not modified in place. Operators upgrading the package should review the new Impulse service sandboxing and `ReadWritePaths` restriction before rolling out, particularly if `resilience.watchdog.restart_command` or any in-process config write depends on `/etc/impulse` being writable.

## [0.5.0-beta] - 2026-08-10

### Added

- Distributed quota policies under `resilience.quota` — cluster-wide request budgets enforced at admission, evaluated before forwarding. Disabled by default (`enabled: false`), so an unchanged 0.4.3 config engages none of this machinery.
- Composite quota policies via `resilience.quota.policies[]`, each carrying a `name`, an optional `route_allowlist`, a `selector`, and one or both of a `burst` and `sustained` window (`requests`, `window_secs`). A policy's identity is the composite of its selected dimensions, so one policy can budget per tenant-and-route without collapsing distinct callers into a shared counter.
- Quota identity extraction via `selector` — `route` (bool), plus `tenant`, `token`, and `client`, each resolved from a request `key`. `tenant`/`token` accept `header:*`, `cookie:*`, `query:*`, and `bearer_token`; `client` additionally accepts `peer_ip` and `client_ip`.
- Redis-backed counter store (`resilience.quota.backend.kind: redis`) with `url`, `key_prefix` (default `impulse:quota`), `connect_timeout_ms` (default `250`), `command_timeout_ms` (default `100`), and `max_inflight` (default `1024`). Burst and sustained windows are incremented and tested in a single atomic Lua evaluation, so a request never charges one window and abandons the other.
- In-memory counter backend (`kind: in_memory`, the default) for single-node deployments and tests, sharing the fixed-window semantics of the Redis path.
- Bounded local fallback via `resilience.quota.local_fallback` (Redis backends only) with `key_prefix` and a required `max_entries`. Fallback engages only for outage-style failures — backend timeout and unavailability — and never for protocol, config, or logic errors, which stay hard failures rather than silently degrading to a weaker budget.
- Enforcement modes via `resilience.quota.enforcement` — `shadow` records what would have been denied without blocking, `enforce` (default) rejects. Shadow mode lets a policy be sized against live traffic before it starts turning requests away.
- Backend failure policy via `resilience.quota.backend_failure_policy` — `fail_closed` (default) rejects with `503` when the counter store is unreachable, `fail_open` admits. The default is fail-closed: an unreachable Redis stops enforcing budgets, and admitting unbounded traffic is the worse outcome.
- Quota metrics — `impulse_quota_policy_outcomes_total{policy,decision,reason,selector_dimensions,backend_mode}` and `impulse_quota_backend_health_total{backend_mode,reason}`. Decisions are `allowed`, `denied`, `shadow_denied`, `failed_open`, `failed_closed`, and `not_applied`; degraded operation is visible in `backend_mode` as `<kind>_local_fallback_<reason>`, so running on fallback counters is distinguishable from running on the real backend.
- Runtime introspection for quota — `GET /admin/runtime` gained a `quota` block carrying `enabled`, `enforcement`, `backend_failure_policy`, `active_backend`, a `backend_status` object (`availability`, `degraded`, `health_reason`, `last_observed_at_unix_ms`, `recent_errors[]`), and the resolved `policies[]` with their selectors and windows.
- Documentation covered quota policy semantics, backend selection, degraded operation, and migration from scoped rate limiting.

### Changed

- Scoped rate limiting was rebuilt on the quota pipeline's evaluation contract. Buckets now evaluate a request cost and return remaining tokens with a computed `retry_after` derived from the token deficit and refill rate, replacing the previous boolean consume. Existing `resilience.scoped_rate_limits` configuration is unchanged and continues to behave as before.
- A poisoned scoped rate-limit bucket lock is now reported as a backend unavailability rather than being treated as an implicit allow inside the bucket layer. The legacy scoped path still resolves that to fail-open, preserving its prior behavior.

### Fixed

- Every route-matching quota policy is evaluated, not only the first. Previously a route matched by more than one policy consumed only the first policy's budget — later policies validated at startup and appeared in the runtime snapshot while enforcing nothing, so a narrow policy layered after a broad one was silently dead. A denial now short-circuits so remaining budgets are not charged for a request that is about to be rejected, while shadow denials continue evaluating so each policy still records its outcome.
- A request missing the identity a later policy selects on is denied with `selector_identity_missing` instead of being admitted by an earlier, broader policy that happened to match first.

### Security

- Quota enforcement is fail-closed by default. A counter-store outage rejects with `503` rather than admitting unmetered traffic, and local fallback is deliberately scoped to outages only — a misconfigured or protocol-mismatched backend fails hard instead of quietly enforcing a weaker, node-local budget.
- Config validation rejects incoherent quota policy at startup: a `burst` window that is not shorter than its `sustained` window, a selector with no dimensions, zero-valued `requests` or `window_secs`, duplicate policy names, duplicate selector/window fingerprints, the same request key bound to two identity dimensions, `local_fallback` configured against a non-Redis backend, and `enabled: true` with no policies.

### Compatibility

- Purely additive for existing deployments. `resilience.quota` defaults to `enabled: false` with an empty `policies` list, so a 0.4.3 config runs unchanged and scoped rate limiting keeps working as before — it is not deprecated.
- **One-way config compatibility.** `resilience.quota` and its nested structs use strict `deny_unknown_fields`: a 0.5.0 binary accepts a 0.4.3 config, but a 0.4.3 binary rejects any config carrying a `resilience.quota` block. Plan rollbacks accordingly.
- Automation reading `GET /admin/runtime` sees a new top-level `quota` object, and metrics scrapers see two new counter families. Optional fields are omitted rather than emitted as null.

## [0.4.3-beta] - 2026-08-06

### Added

- Asymmetric JWT validation — `RS256` and `ES256` join `HS256` on the local, synchronous request-path verifier. Signature checking never makes a network call.
- Static public-key material via `auth.jwt.static_keys[]`, given either as PEM (`kind: pem`, `public_key_pem`) or as a JWK document (`kind: jwk`, `jwk`), each carrying a `kid` and `alg`.
- Remote JWKS key sources via `auth.jwt.jwks_url`, with a background-refreshed in-memory cache tuned by `jwks_refresh_interval_secs` (default `300`), `jwks_cache_ttl_secs` (default `900`), `jwks_stale_if_error_secs` (default `3600`), and `jwks_request_timeout_ms`. An unknown `kid` triggers a rate-limited on-demand refresh rather than a per-request fetch.
- JWKS cache state machine with explicit states — `never_fetched`, `fresh`, `stale`, `refresh_failed_retained`, `quarantined_retained`, `empty_unusable` — so retained last-known-good keys are distinguishable from an unusable key set.
- Startup readiness gating via `auth.jwt.jwks_startup_behavior`. Under `require_ready`, a source that cannot load fails startup rather than admitting traffic with no keys, and reload activation preflights the same condition instead of committing a generation that cannot validate tokens.
- Explicit algorithm policy — `auth.jwt.allowed_algorithms` and `require_kid` are configured independently of the key material present, and multi-valued `issuers`/`audiences` complement the existing singular `issuer`/`audience` fields.
- JWT and JWKS metrics: `impulse_jwt_validation_failures_total{reason}`, `impulse_jwt_algorithm_rejections_total{algorithm}`, and per-source `impulse_jwks_unknown_kid_total`, `impulse_jwks_refresh_success_total`, `impulse_jwks_refresh_failure_total`, `impulse_jwks_age_seconds`, `impulse_jwks_state`, `impulse_jwks_active_keys`, `impulse_jwks_last_refresh_attempt_seconds`, and `impulse_jwks_last_refresh_success_seconds`.
- Runtime introspection for auth — `GET /admin/runtime` gained a `jwks.sources[]` block (source id, sanitized endpoint, cache state, active key count, refresh timestamps, last failure reason) and per-upstream JWT provider state under `auth.providers[]`, alongside validation-failure and algorithm-rejection counters.
- Structured JWT rejection logs carrying the canonical reason, token `alg` and `kid`, JWKS source id, cache state, and whether the staleness window had expired.

### Changed

- JWT validation was restructured into a canonical pipeline (JOSE parse → algorithm policy → key resolution → signature → claims) with a stable rejection-reason vocabulary, replacing ad-hoc failure paths. Reasons include `algorithm_not_allowed`, `missing_verification_key`, `key_source_unavailable`, `ambiguous_verification_key`, `issuer_mismatch`, `audience_mismatch`, and `token_expired`.
- Key selection is re-checked at verification time, so an asymmetric public key can never satisfy an `HS256` token and vice versa, and `alg: none` never maps to a verification mode.
- OIDC external auth documentation now points at JWT `jwks_url` for local signature validation; the OIDC provider itself still does discovery and introspection only.

### Fixed

- JWKS cache entries in `refresh_failed_retained` and `quarantined_retained` states are preserved for the remainder of the TTL window instead of being dropped, so a transient issuer outage no longer causes an immediate auth outage.
- Two JWKS sources configured with the same URL but different policies are merged deterministically rather than depending on upstream iteration order.
- Tokens presenting no `kid` are accepted only when exactly one algorithm-compatible key survives issuer/policy filtering; multiple candidates are rejected as ambiguous instead of the verifier guessing which key the issuer intended.

### Security

- JWKS telemetry is labelled by an opaque `jwks_source_id` rather than the configured URL, and endpoint values surfaced in logs and the runtime snapshot are sanitized of query strings, so credentials embedded in a JWKS URL cannot leak through the metrics endpoint, logs, or `/admin/runtime`.
- RSA keys shorter than 2048 bits are rejected, whether configured statically or published by a JWKS endpoint.
- A refresh failure never widens access: last-known-good keys keep validating until `jwks_stale_if_error_secs` elapses, after which requests are rejected rather than admitted.
- Config validation rejects incoherent JWT policy at startup: a shared `secret` configured without `HS256` in `allowed_algorithms`, `HS256` allowed with an empty `secret`, and a JWT provider with no key material at all. A token matching both a static key and a JWKS key is rejected as ambiguous rather than resolved by precedence.

### Compatibility

- Existing `HS256` JWT configs are unaffected. `allowed_algorithms` defaults to `HS256` only, `static_keys` is empty, and `jwks_url` is unset, so no JWKS machinery is engaged and an unchanged 0.4.2 config behaves exactly as it did. Note that `jwks_startup_behavior` defaults to `require_ready` — it applies only once `jwks_url` is set, so adopting JWKS is fail-closed at startup by default; choose `allow_degraded` explicitly if you would rather boot without keys.
- **One-way config compatibility.** `JwtAuth` uses strict `deny_unknown_fields`: a 0.4.3 binary accepts a 0.4.2 config, but a 0.4.2 binary rejects any config using `static_keys`, `jwks_url`, `allowed_algorithms`, `require_kid`, `issuers`, `audiences`, or the `jwks_*` tuning fields. Plan rollbacks accordingly.

## [0.4.2-beta] - 2026-08-02

### Added

- Control API mTLS — `observability.control_api.tls.client_auth` supports `disabled`, `optional`, and `required` modes with a client-certificate verifier scoped to the control API endpoint, built independently of the data-plane listener's client-auth policy.
- Admin-plane RBAC — `viewer`, `operator`, and `admin` roles enforced per route. Runtime snapshot and history reads require `viewer`; validate, preview, activate, rollback, reload, and cert reload require `operator`; restart requires `admin`. Minimum roles are configurable under `observability.control_api.authorization`.
- Role-scoped admin credentials via `observability.control_api.auth.bearer_tokens[]`, each carrying a `role` and an optional `actor_id` used for audit attribution.
- mTLS client-certificate identity — subject, common name, and DNS/URI SANs are extracted from the handshake certificate, with roles resolved from a configurable subject attribute via `auth.identity_source`.
- Structured admin audit stream with a stable JSON schema (`event_type`, `time_unix_ms`, `actor`, `action`, `target`, `generation`, `result`, `reason`, `event_id`, `peer_addr`, `authn`). Events cover authentication success and failure, authorization denial, runtime snapshot reads, and attempt/result pairs for reload, activate, rollback, restart, cert reload, validate, and preview.
- Dedicated audit sink under `observability.control_api.audit` — either a `impulse.control_api.audit` log target that emits raw JSON lines regardless of the application log format, or a file sink that keeps audit records out of the application log entirely.
- Optional source-address gating via `observability.control_api.ip_allowlist`, evaluated before credential validation. The source is always the TCP peer address.

### Changed

- Privileged control API routes now distinguish authentication from authorization failure: a valid but under-scoped caller receives `403 Forbidden` with `reason: insufficient_role`, while missing or invalid authentication remains `401 Unauthorized`. **Breaking for automation that treats every rejection as `401`.** Denial bodies gained `reason` and `required_role` fields; mutation routes retain their existing `accepted`/`reloaded` flags.
- The control API builds its own TLS server configuration rather than reusing the primary listener's bootstrap config. It advertises only `http/1.1` in ALPN — HTTP/2 was already rejected, but the rejection now happens during ALPN negotiation rather than after the handshake.
- Plain-text log lines now include the log target (`<ts> <level> [<target>] <message>`). JSON log output is unchanged.
- Control API TLS handshake failures are logged with a stable client-auth reason code alongside the underlying error detail, distinct from data-plane listener failures.
- Control-plane authentication and authorization code moved to dedicated `admin_identity`, `admin_auth`, and `audit` modules, with no shared types between admin-plane and request-path auth.

### Security

- Bearer-token matching is constant-time across the entire configured token set, with no early return on match.
- Configured admin tokens are never serialized into the `/admin/runtime` snapshot and are redacted in debug output.
- Config validation rejects unsafe admin-plane combinations at startup: mTLS enabled without CA material, `optional` mTLS as the only authentication mechanism, inverted role ordering (for example a mutation role less privileged than the read role), a file audit sink without a path, and malformed CIDRs.

### Compatibility

- `observability.control_api.auth_token` continues to work and is mapped internally to an `admin`-scoped identity, so existing reload and restart automation is unaffected. All new admin-plane settings default to inert values — mTLS `disabled`, no static tokens, audit off, empty allowlist — so an unchanged config behaves exactly as it did in 0.4.1.
- **One-way config compatibility.** `ControlApi` uses strict `deny_unknown_fields`: a 0.4.2 binary accepts a 0.4.1 config, but a 0.4.1 binary rejects any config using the new nested admin-plane fields. Plan rollbacks accordingly.

## [0.4.1-beta] - 2026-07-31

### Added

- Staged runtime activation — `POST /admin/runtime/validate`, `/preview`, and `/activate` plan a config change (read, validate, compatibility-gate, per-domain diff) and commit it as an explicit transaction, returning the diff and structured rejections instead of a bare success flag.
- Rollback by generation id via `POST /admin/runtime/rollback`, backed by retained rollback-candidate generations.
- Runtime generation history — `GET /admin/runtime/history` and `/history/{generation}` expose the operation log plus retained-generation records (`status`, `rollback_candidate`, `has_bundle`, and a `note` explaining failed staged prepares) so operators can pick a safe rollback target.
- Runtime activation observability and canonical rejection reasons normalized across operator surfaces.

### Changed

- Operator-conflict responses are now classified instead of collapsing into `500`: stale-generation and restart-required conflicts return `409`, and an unknown rollback target returns `404`. **Breaking for automation that matches on `500`** — genuine runtime faults still return `500`.
- `POST /admin/runtime/reload` now defaults to the currently active runtime config source rather than always re-reading the startup path, and accepts an optional `config_path` body field to activate an alternate file. It remains a shortcut over the same staged pipeline as `/activate`.
- Config defaults co-located with the types they belong to, and serde default patterns normalized.
- Test suite restructured by behavioral domain, with shared integration harnesses for the request path, bootstrap/QUIC parity, runtime swap, and backend lifecycle.

### Fixed

- Activating an alternate `config_path` now makes that file the active runtime source, so later reloads read the activated file instead of silently falling back to the startup path.
- Generation history records only the operation actually requested — `validate` and `activate` no longer write synthetic `preview` entries, which previously consumed three history slots per activation and made the audit trail misleading.

## [0.4.0-beta] - 2026-07-27

### Added

- Canonical observability vocabulary — reasons and event fields (admission outcomes, local reason enums, overload metric labels, backend health-failure reasons) now map to a single canonical set, with bounded connect-attempt label cardinality.
- Deterministic runtime lifecycle state machine that gates reload commits, driving drain and shutdown through explicit lifecycle states.
- Unified backend refresh classification with explicit traffic-continuity reporting, and canonical backend health-failure reason surfaced in the control-plane snapshot.
- Structured operator-facing reload rejections with preflight messages, backed by a typed operational-policy vocabulary for runtime ownership and reload rules.
- Live `log.level` changes applied on config reload via a runtime `set_log_level` on the logger.
- Fine-grained rejection and backend-failure kinds carried through terminal outcome mapping; bootstrap terminal outcomes observed and aligned with the request lifecycle model.

### Fixed

- Drain and shutdown now flow through the runtime lifecycle state machine instead of ad-hoc paths.
- Process-shared watchdog and DNS resolver are carried across reload instead of being rebuilt.
- Bundle-lock panic and control-API unreachable paths replaced with fail-safe recovery; backend client-rotation failure is now an explicit operator-visible outcome.
- Pre-response requests still reading the body now time out under the request-body bucket.
- Restored stateful round-robin backend selection, failover availability on circuit-open retries, and streaming guardrail failure semantics.
- WebSocket upgrade headers preserved in bootstrap `101` responses.
- Upstreams iterated in name order so route conflicts report deterministically.

### Changed

- Public API surface locked down across crates — crate-internal items demoted, `unreachable_pub` enabled, dead code removed, and public runtime bundle/listener/connection surfaces documented.
- Documentation realigned to the post-refactor architecture: edge runtime ownership, runtime generation and backend lifecycle, request lifecycle and transport boundaries, observability, control plane, and reload behavior.
- Integration and unit tests hardened with per-contract cases asserting QUIC/bootstrap parity, metric label vocabularies, retry/hedge accounting, and wire-shape stability.

## [0.3.1-beta] - 2026-06-27

### Added

- Full config hot reload via `POST /admin/runtime/reload` — atomically swaps the runtime bundle without restarting the process or dropping connections.
- Listener group reconciliation on reload — new listener groups are started and removed groups are retired gracefully per the incoming config.
- Live admin endpoint rebinding — control API and metrics endpoint addresses are updated in place on reload without requiring a restart.
- `RuntimeTaskRegistry` — generation-aware background task tracking; retired tasks drain on a configurable timeout when a new generation is activated.

### Fixed

- Hot reload now correctly rejects configs that remove a listener or change its bind address, returning `409 Conflict`.
- Hot reload now correctly rejects changes to startup-owned settings (log level, thread counts, listen address), returning `409 Conflict`.
- Control API and cert reload endpoints now target the live runtime bundle after a hot reload instead of the original startup bundle.
- Metrics endpoint, bootstrap listener, and control API settings are now refreshed from the live runtime bundle on each reload.

### Changed

- Large runtime modules split into focused submodules: `quic_listener/mod.rs` → `bootstrap_tls`, `control_api/`, `forwarding`, `metrics_endpoint`, `tls_runtime`; `impulse/main.rs` → `app`, `listener_group`; `config/validator.rs` → `helpers`; `config/runtime.rs` → `listeners`, `upstreams`.
- Integration tests extracted into per-subsystem modules (`h3_edge/`, `h3_bridge/protocol`, `lb/tests`, `control_api/tests`).

## [0.3.0-beta] - 2026-06-20

### Added

- HTTP/1.1 upstream transport — `http://` backends are now forwarded over a pooled HTTP/1.1 connection via new `H1Client` and `H1Pool` primitives.
- Scheme-aware dispatch in the data plane — backend scheme determines transport: `https://` uses HTTP/2, `http://` uses HTTP/1.1.
- Mixed HTTP/1.1 and HTTP/2 backend deployments supported within the same upstream pool.
- DNS refresh client rotation wired through `UpstreamTransportPool` for H1 backends, matching existing H2 behavior.
- Health checks routed through the scheme-aware transport pool — `http://` backends are now probed over HTTP/1.1.
- `TE: trailers` header added to H1 upstream requests to preserve trailer forwarding semantics.

### Fixed

- Config validator no longer applies TLS trust-store checks to `http://` upstreams — HTTP-only configs boot without requiring CA paths or TLS material.

### Changed

- Upstream transport layer unified under `UpstreamTransportPool`, which dispatches by `BackendTransportKind` (`Http1` or `H2`).

## [0.2.1-beta] - 2026-06-20

### Fixed

- `ProxyError::Pool` displayed as `"transport error: ..."` — disambiguated to `"pool error: ..."` so pool and transport errors have distinct display text in logs.
- Watchdog mutex poison is now logged and recovered instead of silently causing the coordinator to skip state updates — watchdog restart logic remains operational after a worker panic.
- OTLP tracing endpoint is now configurable via `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or `OTEL_EXPORTER_OTLP_ENDPOINT` environment variables, with the resolved source logged at startup alongside the endpoint.
- `validate()` now returns a structured `ValidationError` instead of `bool`, making the first validation failure available to callers as a typed error value.
- `take_validation_error` clears the slot on read, preventing stale validation errors from leaking across test cases.
- Logger fallback error messages now include both the file path and directory path when log directory creation fails.

### Changed

- `validate_config` call site updated to handle the new `Result` return type from the validator.

## [0.2.0-beta] - 2026-06-18

### Added

**TLS**
- Live listener certificate reload — certificates can be reloaded without restarting the process.
- SNI-based server certificate selection with fallback for listener TLS, plus native QUIC SNI cert selection.
- Per-upstream TLS policy override — each upstream can now specify its own TLS settings independent of the global config.
- Certificate expiry telemetry — expiry timestamps exposed for monitoring.
- Downstream handshake telemetry — TLS handshake metrics on the listener path.
- Upstream TLS failure classification — failures are now categorized (cert, SNI mismatch, timeout, etc.) in logs and metrics.

**Routing**
- Wildcard host pattern matching in the route index with correct precedence over exact-host routes.
- Multi-listener support — independent listener worker groups can be spawned per listener entry.

**Forwarding**
- CONNECT tunnel support — HTTP CONNECT requests are validated, translated, and lifecycle-managed over H3.
- Response trailer forwarding over H3 — upstream response trailers are now relayed to the downstream client.
- Configurable `X-Forwarded-For` policy — choose append vs. overwrite semantics per deployment.
- Configurable Host header forwarding policy — preserve the original downstream `Host` or rewrite to the upstream authority.

**DNS**
- Periodic backend DNS refresh loop — backends are re-resolved at runtime without restart.
- Shared DNS resolver cache with atomic update semantics.
- Backend DNS refresh configuration (`performance.backend_dns_refresh_enabled`, `performance.backend_dns_refresh_interval_ms`).
- Backend connect and rotation telemetry — metrics for DNS refresh events, connection rotation, and backend selection.

**Config**
- Canonical runtime config model — a normalized intermediate config representation validated before startup.
- Cross-field normalization checks enforced at startup with classified error types.
- Runtime startup drives from the normalized config rather than raw YAML structs.

**Load Harness**
- H3 client timeout retry and reconnect controls.
- Config-gated inflight admission micro-wait.
- Matrix profile override and selection knobs.
- Improved worker model and ramp handling in load scenarios.

### Fixed

- `H2Client::default()` panicked on invalid TLS config — default construction no longer panics.
- Bootstrap response streaming lacked a running body-size cap — body size is now enforced incrementally.
- Hop-by-hop headers were not stripped from bootstrap responses.
- Ambiguous route conflicts (overlapping prefix + host combinations) are now rejected at startup.
- Backend hostnames are now validated more strictly at config load time.
- Upstream send/connect failures are classified into backend health states instead of being silently swallowed.
- SNI certificate hostnames containing whitespace are now rejected at config load.
- Route decision reasons were unstable for wildcard and trie-level routes.
- Authority/host normalization adapted to avoid unnecessary allocations on the hot path.
- Insecure upstream TLS (`verify_certificates: false`) now always emits a startup warning log.

### Changed

- Bootstrap forwarding policy unified into a single code path.
- Route precedence decisions made explicit in the routing layer.
- Backend health identity made explicit — health checks align with live backend resolution.
- Pooled clients are rotated when backend DNS changes are detected.
- Listener TLS material loading centralized.

## [0.1.1-beta] - 2026-05-28

### Added
- `upstream_tls.verify_certificates: false` — new config option to disable upstream TLS certificate verification, useful for backends with self-signed certs in development or trusted internal environments. Matches the opt-out behavior of Nginx (`proxy_ssl_verify off`) and Envoy (`ACCEPT_UNTRUSTED`). A warning is logged at startup when disabled.

### Fixed
- Upstream send errors now log the full error cause chain instead of the opaque `client error (Connect)`, making TLS failures (missing SAN, untrusted root, cert/SNI mismatch) immediately diagnosable from logs without requiring a packet trace.
- Validator no longer hard-rejects `upstream_tls.verify_certificates=false`; it now emits a warning and allows startup to continue.
- Debian package and systemd unit: TLS certificate files must be owned `root:impulse` with mode `640` so the `impulse` service user can read them. Documentation and all installation examples corrected accordingly.

### Changed
- Packaging layout cleanup: Debian assets moved under `packaging/deb/` (`make-deb.sh`, systemd unit, default config).
- Installation and Docker docs updated to match current packaging paths and runtime behavior.
- Debian package version bumped to `0.1.1-beta`.

## [0.1.0-beta] - 2026-05-12

Initial release of Impulse HTTP/3 edge proxy and load balancer.

### Core Features

**Protocol Support**
- HTTP/3 termination using quiche (RFC 9114)
- QUIC transport (RFC 9000)
- HTTP/2 backend connectivity (RFC 9113)
- TLS 1.3 with certificate chain loading (RFC 8446)
- TLS bootstrap ingress for HTTP/1.1 + HTTP/2 compatibility and Alt-Svc upgrade flow

**Routing and Load Balancing**
- Upstream pool architecture with per-upstream configuration
- Route matching based on path prefix and host headers with longest-match selection
- Method-aware route matching support (`route.method`)
- Multiple load balancing algorithms: random, round-robin, consistent hashing (64 replicas), least-connections, latency-aware, sticky-cid
- Configurable load-balancing key sourcing (`load_balancing.key`)
- Backend weight configuration for weighted load balancing

**Health Management**
- Active health checking with HTTP probes
- Configurable interval, timeout, failure/success thresholds, and cooldown
- Automatic backend removal and recovery

**Connection Management**
- Connection ID-based routing for QUIC packets
- Prefix matching for Short packets with extended DCIDs
- Peer-based fallback for connection migration scenarios
- Version negotiation packet handling
- Proper 0-RTT handling to prevent crypto failures
- Config-driven graceful shutdown drain timeout

**Ingress and Resilience**
- Sharded ingress dispatch — per-worker UDP sockets for parallel packet processing
- Global route-queue cap with `503 + Retry-After` shedding under overload
- LB fallback, health probe, and streaming timeout semantics
- Panic handling hardened for worker and control-plane tasks

**Bootstrap (HTTP/1.1 + HTTP/2 TCP Path)**
- Dual ingress: QUIC/HTTP3 and TCP/TLS bootstrap for browser compatibility
- Bootstrap path enforces LB strategy and health-aware backend resolution (parity with QUIC path)
- Bootstrap route-resolution parity with QUIC path (host/path/method decision flow)
- Bootstrap path enforces QUIC request policy pipeline (method/path/header policies)
- Bootstrap path enforces downstream mTLS policy
- Bootstrap header sanitization and RFC 7239-compliant IPv6 normalization in `Forwarded`
- Bootstrap connection limiter and per-connection timeout guard
- Bootstrap backend request/response streaming support with deterministic unsupported-upgrade behavior for WebSocket

**Configuration**
- YAML-based configuration with comprehensive validation at startup
- Per-upstream load balancing strategy and embedded routing rules
- Packet shard ingress controls
- `performance.control_plane_threads` applied to startup runtime configuration
- Upstream TLS verification enforced by default; cleartext backends require explicit opt-in
- Downstream mTLS support via `listen.tls.client_auth.*`

**Observability**
- Structured JSON logging with standard and impulse-themed log levels
- Request/response metrics: total requests, successes, failures, timeouts
- Backend selection and health transition logging
- QUIC connection error classification and deduplication

**Control API**
- Bearer token authentication with constant-time comparison
- Metrics endpoint, health and ready probes
- TLS-enabled control-plane listener path support and startup hardening

**Operational**
- Debian package with systemd unit, system user/group, and config at `/etc/impulse/config.yaml`
- Docker packaging with compose bootstrap and operator smoke-test scripts
- CLI with `--config` flag
- Streaming request/response handling with bounded queues and hard body caps
- Deterministic cap-breach behavior via HTTP errors (`413`/`503`) under pressure
- Concurrent connection handling (10,000+ connections tested)
- Per-backend concurrency limiting (64 max in-flight requests)

### Known Limitations

1. No dynamic backend discovery (service discovery remains static config-driven).
2. No configuration hot reload (restart-based config apply model).
3. Project is pre-GA and still requires extended soak/failure-mode hardening for broad production rollout.

---

## Version Numbering

- **Major version** (X.0.0): Breaking changes to configuration or API
- **Minor version** (0.X.0): New features, non-breaking changes
- **Patch version** (0.0.X): Bug fixes, documentation updates

## Contributing

See [contributing guide](CONTRIBUTING.md) for development guidelines.

## License

Apache License 2.0 — see [LICENSE.md](LICENSE.md)
