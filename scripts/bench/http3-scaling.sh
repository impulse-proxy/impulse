#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
proxy_bin=${IMPULSE_BIN:-"$repo_root/target/release/impulse"}
client_bin=${H3_CLIENT_BIN:-"$repo_root/target/release/h3_client"}
idle_connections=${IDLE_CONNECTIONS:-100}
active_connections=${ACTIVE_CONNECTIONS:-4}
streams_per_connection=${STREAMS_PER_CONNECTION:-8}
requests_per_connection=${REQUESTS_PER_CONNECTION:-1000}
idle_duration_ms=${IDLE_DURATION_MS:-30000}
idle_ready_timeout_ms=${IDLE_READY_TIMEOUT_MS:-600000}
temporary_dir=$(mktemp -d)
proxy_pid=
backend_pid=
idle_pids=()
active_pids=()

cleanup() {
  for pid in "${idle_pids[@]}" "${active_pids[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  [[ -z "$proxy_pid" ]] || kill "$proxy_pid" 2>/dev/null || true
  [[ -z "$backend_pid" ]] || kill "$backend_pid" 2>/dev/null || true
  for pid in "${idle_pids[@]}" "${active_pids[@]}" "$proxy_pid" "$backend_pid"; do
    [[ -z "$pid" ]] || wait "$pid" 2>/dev/null || true
  done
  if [[ "${KEEP_TEMP:-0}" == 1 ]]; then
    echo "evidence: $temporary_dir"
  else
    rm -rf "$temporary_dir"
  fi
}
trap cleanup EXIT INT TERM

[[ -x "$proxy_bin" ]] || {
  cargo build --release --manifest-path "$repo_root/Cargo.toml" --bin impulse
}
[[ -x "$client_bin" ]] || {
  cargo build --release --manifest-path "$repo_root/Cargo.toml" -p impulse-h3-client
}
ulimit -n "${NOFILE_LIMIT:-$(((idle_connections * 2 + active_connections + 1024) * 8 + 8192))}"
read -r selected_proxy_port selected_backend_port selected_metrics_port < <(python3 - <<'PY'
import socket
sockets = []
for _ in range(3):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sockets.append(sock)
print(*(sock.getsockname()[1] for sock in sockets))
for sock in sockets:
    sock.close()
PY
)
proxy_port=${PROXY_PORT:-$selected_proxy_port}
backend_port=${BACKEND_PORT:-$selected_backend_port}
metrics_port=${METRICS_PORT:-$selected_metrics_port}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$temporary_dir/key.pem" -out "$temporary_dir/cert.pem" \
  -subj "/CN=localhost" >/dev/null 2>&1

cat >"$temporary_dir/config.yaml" <<EOF
version: 1
listen:
  protocol: http3
  address: 127.0.0.1
  port: $proxy_port
  tls:
    cert: "$temporary_dir/cert.pem"
    key: "$temporary_dir/key.pem"
upstream:
  benchmark:
    route:
      path_prefix: "/"
    backends:
      - id: benchmark
        address: "127.0.0.1:$backend_port"
        protocol: http1
        weight: 100
performance:
  quic_max_idle_timeout_ms: 600000
  max_active_connections: $((idle_connections * 2 + active_connections + 1024))
  connection_rate_limit_enabled: false
log:
  level: warn
observability:
  metrics:
    enabled: true
    required: true
    address: 127.0.0.1
    port: $metrics_port
    max_connections: 4
EOF

python3 "$repo_root/scripts/bench/echo_backend.py" --port "$backend_port" \
  >"$temporary_dir/backend.log" 2>&1 &
backend_pid=$!
"$proxy_bin" --config "$temporary_dir/config.yaml" >"$temporary_dir/proxy.log" 2>&1 &
proxy_pid=$!

sleep 0.2
kill -0 "$proxy_pid" 2>/dev/null || { cat "$temporary_dir/proxy.log" >&2; exit 1; }

echo "opening idle HTTP/3 connections: $idle_connections"
"$client_bin" --connect "127.0.0.1:$proxy_port" --host localhost --insecure \
  --requests 0 --idle-for-ms "$idle_duration_ms" --idle-connections "$idle_connections" --quiet \
  >"$temporary_dir/idle.out" 2>"$temporary_dir/idle.err" &
idle_pids+=("$!")

ready=0
readiness_checks=$(((idle_ready_timeout_ms + 99) / 100))
for _ in $(seq 1 "$readiness_checks"); do
  ready=$(grep -c '^idle-ready$' "$temporary_dir/idle.err" 2>/dev/null || true)
  [[ "$ready" == "$idle_connections" ]] && break
  kill -0 "${idle_pids[0]}" 2>/dev/null || break
  sleep 0.1
done
[[ "$ready" == "$idle_connections" ]] || {
  echo "only $ready of $idle_connections idle HTTP/3 connections became ready" >&2
  tail -n 10 "$temporary_dir/idle.err" >&2
  python3 - "$metrics_port" <<'PY'
import sys
from urllib.request import urlopen

try:
    with urlopen(f"http://127.0.0.1:{sys.argv[1]}/metrics", timeout=2) as response:
        for line in response:
            line = line.decode("ascii", errors="replace")
            if line.startswith(("impulse_active_connections ", "impulse_connection_cap_rejects ", "impulse_ingress_rate_limited_total ")):
                print(line, end="", file=sys.stderr)
except Exception as error:
    print(f"metrics unavailable: {error}", file=sys.stderr)
PY
  exit 1
}

echo "running active HTTP/3 connections=$active_connections streams_per_connection=$streams_per_connection requests_per_connection=$requests_per_connection"
start_ns=$(date +%s%N)
for index in $(seq 1 "$active_connections"); do
  "$client_bin" --connect "127.0.0.1:$proxy_port" --host localhost --path / \
    --insecure --requests "$requests_per_connection" \
    --parallel-streams "$streams_per_connection" --report-latency --quiet \
    >"$temporary_dir/active-$index.out" 2>"$temporary_dir/active-$index.err" &
  active_pids+=("$!")
done
failed_processes=0
for pid in "${active_pids[@]}"; do
  wait "$pid" || failed_processes=$((failed_processes + 1))
done
end_ns=$(date +%s%N)

python3 - "$temporary_dir" "$start_ns" "$end_ns" "$active_connections" \
  "$requests_per_connection" "$streams_per_connection" "$idle_connections" \
  "$failed_processes" "$metrics_port" <<'PY'
import glob, os, sys
from urllib.request import urlopen

root, start, end, active, requests, parallel, idle, failed, metrics_port = sys.argv[1:]
rows = []
for path in glob.glob(os.path.join(root, "active-*.out")):
    with open(path, encoding="ascii") as source:
        rows.extend(line.split() for line in source if line.strip())
success = sum(row[0] == "1" for row in rows)
failures = len(rows) - success
elapsed = (int(end) - int(start)) / 1e9
print(f"idle_connections={idle} active_connections={active} streams_per_connection={parallel} ")
print(f"completed={success} failed={failures} failed_clients={failed} ")
print(f"elapsed_s={elapsed:.3f} throughput_req_s={success / elapsed:.1f}")
with urlopen(f"http://127.0.0.1:{metrics_port}/metrics", timeout=2) as response:
    for raw_line in response:
        line = raw_line.decode("ascii", errors="replace")
        if line.startswith((
            "impulse_active_connections ",
            "impulse_connection_cap_rejects ",
            "impulse_ingress_rate_limited_total ",
            "impulse_circuit_breaker_rejected_total ",
            "impulse_backend_errors ",
            "impulse_backend_timeouts ",
            "impulse_upstream_connections_rejected_total ",
            "impulse_upstream_connections_closed_total ",
        )) or 'reason="backend_inflight"' in line or 'reason="circuit_open"' in line:
            print(line, end="")
if success != int(active) * int(requests) or failures or int(failed):
    raise SystemExit(1)
PY
