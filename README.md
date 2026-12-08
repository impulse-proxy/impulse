# Impulse

Impulse is a modern edge runtime for high-trust APIs. It sits in front of application traffic, terminates HTTP/3 and QUIC at the edge, routes requests to existing backends, and gives operators explicit control over resilience, policy, and failure handling.

It is designed for teams that need more than basic reverse proxying, especially in environments where latency, availability, traffic contracts, auditability, and clear failure semantics matter.

Impulse is not just a proxy binary. It is an operator-facing traffic layer for teams that want one place to understand, control, and protect critical API traffic.

## Why Impulse

- **Modern edge ingress**: HTTP/1.1 and HTTP/2 run on Pingora in production, with TLS/ALPN, mTLS, WebSocket, and CONNECT support; HTTP/3 over QUIC is experimental.
- **Clear traffic control**: routing, load balancing, admission, quota, overload protection, retries, and circuit breaking are explicit runtime concerns.
- **Operator visibility**: metrics, logs, traces, control API views, audit events, dashboards, alerts, and SLO artifacts ship as one observability package.
- **Backend compatibility**: adopt modern client ingress without rewriting existing backend services.

## Built For Operators

Impulse is built for the moments when traffic is no longer normal:

- when latency climbs and teams need to know whether the issue is overload, quota, auth, or backend failure
- when backends are unstable and operators need the edge to absorb pressure instead of amplifying it
- when policy decisions need to be explicit, observable, and auditable
- when platform teams want production-grade dashboards, alerts, and runtime visibility without assembling everything from scratch

## How Impulse Works

Impulse gives teams one runtime to receive traffic, make explicit decisions, protect backends, and surface operator-usable outcomes.

![Impulse request lifecycle](assets/image.svg)

- accepts modern client traffic at the edge
- serves HTTP/1.1 and HTTP/2 over TCP on the Pingora listener, alongside experimental HTTP/3 over QUIC
- routes requests by host and path
- evaluates auth, quota, admission, and overload policy separately
- executes upstream traffic through existing HTTP/1.1 or HTTP/2 backends
- protects upstream backends with health-aware resilience controls
- exposes clear operational signals across metrics, logs, traces, control API, and audit

## Core Capabilities

### Edge And Routing

- HTTP/3 and QUIC ingress
- production HTTP/1.1 and HTTP/2 ingress on Pingora, with TLS/ALPN, downstream and upstream mTLS, WebSocket upgrades, and CONNECT tunnels
- experimental HTTP/3 ingress
- path and host-based routing
- deterministic route resolution

### Load Balancing And Backend Management

- random and weighted random
- round-robin and weighted round-robin
- Ketama consistent hashing
- least-connections
- latency-aware
- sticky-cid
- generation-owned DNS discovery with last-known-good membership
- active health checks with automatic removal and recovery
- pooled upstream connections and HTTP/2 multiplexing

### Resilience And Policy

- admission control and overload shedding
- quota and advanced rate-limit policy pipeline
- retries
- circuit breaking
- bounded request and response memory behavior
- optional response caching and streaming gzip compression
- compiled plugin runtime for connection limiting, API-key and JWT authentication, external authorization, scoped rate limiting, and quota

### Observability And Operations

- Prometheus metrics
- structured logs
- OTLP tracing
- control API runtime introspection
- audit events
- shipped Grafana dashboards, recording rules, alerts, and SLO definitions

## Where It Fits

Impulse is a strong fit for:

- B2B API platforms with strict traffic contracts
- internal platform teams that want modern ingress with stronger operational clarity

## Quick Start

Start a small local backend in a separate terminal. It serves `/api/health` with
HTTP 200:

```bash
mkdir -p /tmp/impulse-dev-backend/api
printf 'ok\n' > /tmp/impulse-dev-backend/api/health
cd /tmp/impulse-dev-backend
python3 -m http.server 8080 --bind 127.0.0.1
```

From the repository root, build Impulse and prepare its development certificate
and control API token:

```bash
cargo build --release
make certs-selfsigned
(umask 077; openssl rand -hex 32 > certs/control-api-admin-token)
./target/release/impulse --config config/config.development.yaml
```

In another terminal, test the edge with an HTTP/3 request. This requires a `curl`
build with HTTP/3 support:

```bash
curl --http3-only -k \
  --resolve proxy.impulse.local:9889:127.0.0.1 \
  https://proxy.impulse.local:9889/api/health
```

An `http3` listener serves HTTP/1.1 and HTTP/2 over TCP and HTTP/3 over QUIC on the
same configured port. Add a top-level `listeners:` list to configure multiple
addresses or TLS identities; when present, it replaces `listen`. Worker sizing is
automatic from available CPUs by default, with the total budget distributed across
all listener and protocol groups. Set `performance.worker_threads` to choose an
explicit global budget. An HTTP/3 listener uses one Pingora worker group and one
HTTP/3 worker group. With `packet_shards_per_worker: 2`, its minimum is four
slots: one Pingora worker plus an HTTP/3 dispatcher and two shard threads. At
that budget Pingora gets one worker; setting `worker_threads: 5` gives Pingora
two workers while keeping one HTTP/3 worker, and `worker_threads: 6` gives it
three. More Pingora workers can raise HTTP/1.1 and HTTP/2 throughput while
reducing CPU available to HTTP/3, so compare total throughput and HTTP/3 p99 for
your workload. The one-shard default remains unchanged; with four slots and one
HTTP/3 listener it allocates two Pingora and two HTTP/3 workers.

## Configuration

Impulse uses validated YAML configuration.

Useful starting points:

- `config/config.production.yaml`: production-oriented baseline
- `config/config.development.yaml`: local development config
- `config/config.sample.yaml`: broader reference sample
- `config/config.multi-upstream.yaml`: multiple upstreams and load-balancing examples
- `config/config.minimal.yaml`: smallest configuration example; create its referenced control API secret before use
- `config/config.reverse.yaml`: host-based reverse-proxy example

These files are standalone YAML configurations, not selectable runtime profiles:
Impulse loads one complete file through `--config`; it does not support a profile
selector or layered profile inheritance. Adapt host-specific values, certificates,
backend addresses, and secret-file references before using an example elsewhere.

Minimal example:

```yaml
version: 1

listen:
  protocol: http3
  port: 9889
  address: "0.0.0.0"
  tls:
    cert: "certs/proxy-cert.pem"
    key: "certs/proxy-key-pkcs8.pem"

upstream:
  api_backend:
    load_balancing:
      type: "round-robin"
    route:
      path_prefix: "/api"
    backends:
      - id: "api-1"
        address: "127.0.0.1:8001"
        protocol: auto # auto | http1 | http2
        weight: 100
        health_check:
          path: "/health"
          interval: 5000

log:
  level: info
```

## Architecture

Primary code areas:

- `crates/edge`: ingress, admission, observability, control API
- `crates/bridge`: protocol conversion
- `crates/transport`: upstream connection management
- `crates/lb`: balancing and backend selection
- `crates/config`: configuration parsing, normalization, and validation
- `crates/pingora-ingress` and `crates/http3-ingress`: Pingora HTTP/1.1 and HTTP/2 ingress, and experimental HTTP/3 ingress
- `crates/plugins` and `crates/policy`: compiled plugins and shared request, quota, authentication, cache, and compression policy
- `crates/runtime` and `crates/contracts`: runtime lifecycle and shared interfaces
- `crates/observability` and `crates/operations`: telemetry contracts, control API, audit, and watchdog operations
- `crates/errors` and `crates/utils`: shared errors and supporting utilities
- `crates/h3-client`: HTTP/3 command-line client
- `impulse`: application binary

## Build Variants

Build the full plugin set, a minimal binary, or a custom selection:

```bash
make build-full
make build-minimal
make build-custom PLUGIN_FEATURES="connection-rate-limit,api-key-auth,jwt-auth"
```

Custom builds can select any combination of `connection-rate-limit`, `api-key-auth`, `jwt-auth`, `external-auth`, `scoped-rate-limit`, `quota`, `response-cache`, and `response-compression`.

Run the local pairwise build matrix with `bash scripts/test-build-matrix-minimal.sh`. It builds every single-feature and two-feature combination, plus the full profile, then runs workspace tests for the full and minimal profiles. Run `bash scripts/test-build-matrix-full.sh` to build all 256 feature combinations and run those same two test profiles. Logs are written under `target/build-matrix-minimal/` or `target/build-matrix-full/`; these scripts are not part of CI.

Minimal and custom builds reject startup or reload configurations that require a plugin not compiled into the binary. For example, a build without `connection-rate-limit` only starts if the configuration sets `performance.connection_rate_limit_enabled: false`, because it defaults to `true`.

## Production And Operations

Impulse is intended for controlled, production-minded deployment:

- Linux runtime
- UDP access for QUIC ingress
- TLS certificate management
- monitoring and alerting in place before rollout

Build dependencies:

```bash
# Ubuntu/Debian
sudo apt install cmake build-essential pkg-config

# macOS
brew install cmake pkg-config
```

## Project Status

**Beta.** Impulse is suitable for controlled production rollouts, but it remains pre-GA and should be deployed with staged rollout, monitoring, and rollback readiness.

## Development

Want to help build Impulse? See our [contribution guidelines](CONTRIBUTING.md).

For a minimal development loop:

```bash
cargo build
cargo fmt
cargo clippy --workspace -- -D warnings
cargo test --workspace
```

## License

Impulse is licensed under the [Apache License 2.0](LICENSE.md).
