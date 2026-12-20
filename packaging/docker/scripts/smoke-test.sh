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

cleanup() {
  echo "Stopping smoke-test stack"
  docker compose -f "${COMPOSE_FILE}" down --remove-orphans >/dev/null 2>&1 || true
  rm -rf -- "${TEMP_DIR}"
}
trap cleanup EXIT

echo "Starting Impulse Docker packaging smoke test"
"${CERT_GENERATOR}" "${IMPULSE_CERTS_DIR}" "$(id -g)"
docker run --rm --user 0:0 \
  --volume "${IMPULSE_CERTS_DIR}:/certs" \
  --volume "${CERT_PERMISSION_FIXER}:/tmp/fix-cert-perms.sh:ro" \
  --entrypoint /usr/bin/bash impulse:packaging /tmp/fix-cert-perms.sh /certs 10001
docker compose -f "${COMPOSE_FILE}" up -d --build

echo "Waiting for the container to remain running..."
for _ in {1..30}; do
  if docker compose -f "${COMPOSE_FILE}" ps --status running --services \
    | grep -qx "impulse"; then
    break
  fi
  sleep 1
done

if ! docker compose -f "${COMPOSE_FILE}" ps --status running --services \
  | grep -qx "impulse"; then
  echo "Impulse container did not remain running"
  docker compose -f "${COMPOSE_FILE}" logs --tail=120 impulse
  exit 1
fi

docker exec impulse-packaging sh -ec '
  test "$(id -u)" = 10001
  test "$(id -g)" = 10001
  test "$(stat -c %a /etc/impulse/certs)" = 750
  test "$(stat -c %a /etc/impulse/certs/proxy-key-pkcs8.pem)" = 640
  test -r /etc/impulse/certs/proxy-cert.pem
  test -r /etc/impulse/certs/proxy-key-pkcs8.pem
'

echo "Container is running (metrics and control API are disabled by default)"
sleep 3
if ! docker compose -f "${COMPOSE_FILE}" ps --status running --services \
  | grep -qx "impulse"; then
  echo "Impulse container exited during startup"
  docker compose -f "${COMPOSE_FILE}" logs --tail=120 impulse
  exit 1
fi

published_ports="$(docker inspect --format '{{json .HostConfig.PortBindings}}' impulse-packaging)"
for optional_port in 9901 9902; do
  if grep -q "\"${optional_port}/" <<<"${published_ports}"; then
    echo "Optional observability port ${optional_port} must not be published by the default stack"
    exit 1
  fi
done

docker compose -f "${COMPOSE_FILE}" logs --tail=120 impulse
echo "Smoke test passed"
