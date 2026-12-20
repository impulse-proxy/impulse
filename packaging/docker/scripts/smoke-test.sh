#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/packaging/docker/docker-compose.yml"
CERT_GENERATOR="${ROOT_DIR}/packaging/docker/scripts/generate-test-certs.sh"
CERT_PERMISSION_FIXER="${ROOT_DIR}/packaging/docker/scripts/fix-cert-perms.sh"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker is required to run the packaging smoke test" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required to generate temporary smoke-test certificates" >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "error: Docker Compose v2 is required (run 'docker compose version' to check)" >&2
  exit 1
fi

TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/impulse-docker-smoke.XXXXXX")"
export IMPULSE_CERTS_DIR="${TEMP_DIR}/certs"
SMOKE_CONFIG="${TEMP_DIR}/config.yaml"
COMPOSE_OVERRIDE="${TEMP_DIR}/docker-compose.smoke.yaml"
COMPOSE_ARGS=(-f "${COMPOSE_FILE}" -f "${COMPOSE_OVERRIDE}")

awk '
  /^  control_api:$/ { in_control_api = 1 }
  /^  tracing:$/ { in_control_api = 0 }
  in_control_api && /^    enabled: false$/ {
    print "    enabled: true"
    print "    auth_token: smoke-test-token"
    next
  }
  { print }
' "${ROOT_DIR}/packaging/docker/config.docker.yaml" > "${SMOKE_CONFIG}"

cat > "${COMPOSE_OVERRIDE}" <<EOF
services:
  impulse:
    volumes:
      - ${SMOKE_CONFIG}:/etc/impulse/config.yaml:ro
EOF

cleanup() {
  echo "Stopping smoke-test stack"
  docker compose "${COMPOSE_ARGS[@]}" down --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "${TEMP_DIR}"
}
trap cleanup EXIT

echo "Starting Impulse Docker packaging smoke test"
"${CERT_GENERATOR}" "${IMPULSE_CERTS_DIR}" "$(id -g)"
docker run --rm --user 0:0 \
  --volume "${IMPULSE_CERTS_DIR}:/certs" \
  --volume "${CERT_PERMISSION_FIXER}:/tmp/fix-cert-perms.sh:ro" \
  --entrypoint /usr/bin/bash impulse:packaging /tmp/fix-cert-perms.sh /certs 10001
docker compose "${COMPOSE_ARGS[@]}" up -d --build

echo "Waiting for the container to remain running..."
for _ in {1..30}; do
  if docker compose "${COMPOSE_ARGS[@]}" ps --status running --services \
    | grep -qx "impulse"; then
    break
  fi
  sleep 1
done

if ! docker compose "${COMPOSE_ARGS[@]}" ps --status running --services \
  | grep -qx "impulse"; then
  echo "Impulse container did not remain running"
  docker compose "${COMPOSE_ARGS[@]}" logs --tail=120 impulse
  exit 1
fi

docker exec impulse-packaging /usr/bin/bash -ec '
  test "$(id -u)" = 10001
  test "$(id -g)" = 10001
  test "$(stat -c %a /etc/impulse/certs)" = 750
  test "$(stat -c %a /etc/impulse/certs/proxy-key-pkcs8.pem)" = 640
  test -r /etc/impulse/certs/proxy-cert.pem
  test -r /etc/impulse/certs/proxy-key-pkcs8.pem
'

reload_response() {
  timeout 10 docker exec impulse-packaging /usr/bin/bash -ec '
    printf "POST /admin/runtime/reload-certs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer smoke-test-token\r\nConnection: close\r\nContent-Length: 0\r\n\r\n" \
      | openssl s_client -quiet -connect 127.0.0.1:9902 -servername localhost 2>/dev/null
  '
}

success_response="$(reload_response)"
if [[ "${success_response}" != *"HTTP/1.1 202"* || "${success_response}" != *"cert_reload_applied"* ]]; then
  echo "Certificate reload with group-readable key failed"
  printf '%s\n' "${success_response}"
  exit 1
fi

chmod 600 "${IMPULSE_CERTS_DIR}/proxy-key-pkcs8.pem"
failure_response="$(reload_response)"
chmod 640 "${IMPULSE_CERTS_DIR}/proxy-key-pkcs8.pem"
if [[ "${failure_response}" != *"HTTP/1.1 500"* || "${failure_response}" != *"cert_reload_failed"* ]]; then
  echo "Certificate reload unexpectedly succeeded without group read access"
  printf '%s\n' "${failure_response}"
  exit 1
fi

echo "Container is running and certificate reload respects private key permissions"
sleep 3
if ! docker compose "${COMPOSE_ARGS[@]}" ps --status running --services \
  | grep -qx "impulse"; then
  echo "Impulse container exited during startup"
  docker compose "${COMPOSE_ARGS[@]}" logs --tail=120 impulse
  exit 1
fi

published_ports="$(docker inspect --format '{{json .HostConfig.PortBindings}}' impulse-packaging)"
for optional_port in 9901 9902; do
  if grep -q "\"${optional_port}/" <<<"${published_ports}"; then
    echo "Optional observability port ${optional_port} must not be published by the default stack"
    exit 1
  fi
done

docker compose "${COMPOSE_ARGS[@]}" logs --tail=120 impulse
echo "Smoke test passed"
