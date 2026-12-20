#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FORCE=0

if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
  shift
fi

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  echo "Usage: $0 [--force] [CERTS_DIR] [GROUP_ID]"
  exit 0
fi

if (( $# > 2 )); then
  echo "Usage: $0 [--force] [CERTS_DIR] [GROUP_ID]" >&2
  exit 2
fi

CERTS_DIR="${1:-${ROOT_DIR}/certs}"
TARGET_GID="${2:-$(id -g)}"
CERT_FILE="${CERTS_DIR}/proxy-cert.pem"
KEY_FILE="${CERTS_DIR}/proxy-key-pkcs8.pem"

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required to generate test certificates" >&2
  exit 1
fi

if ! command -v chgrp >/dev/null 2>&1; then
  echo "error: chgrp is required to set certificate group permissions" >&2
  exit 1
fi

if [[ ! "${TARGET_GID}" =~ ^[0-9]+$ ]]; then
  echo "error: group ID must be numeric: ${TARGET_GID}" >&2
  exit 2
fi

mkdir -p -- "${CERTS_DIR}"
if (( FORCE == 0 )) && { [[ -e "${CERT_FILE}" ]] || [[ -e "${KEY_FILE}" ]]; }; then
  echo "error: test certificate or key already exists in ${CERTS_DIR}; pass --force to replace it" >&2
  exit 1
fi

TEMP_DIR="$(mktemp -d "${CERTS_DIR}/.impulse-test-certs.XXXXXX")"
cleanup() {
  rm -rf -- "${TEMP_DIR}"
}
trap cleanup EXIT

umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout "${TEMP_DIR}/private-key.pem" \
  -out "${TEMP_DIR}/proxy-cert.pem" \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
openssl pkcs8 -topk8 -nocrypt \
  -in "${TEMP_DIR}/private-key.pem" \
  -out "${TEMP_DIR}/proxy-key-pkcs8.pem"

chmod 640 "${TEMP_DIR}/proxy-key-pkcs8.pem"
chmod 644 "${TEMP_DIR}/proxy-cert.pem"
chgrp "${TARGET_GID}" "${TEMP_DIR}/proxy-key-pkcs8.pem" "${TEMP_DIR}/proxy-cert.pem"
mv -f -- "${TEMP_DIR}/proxy-cert.pem" "${CERT_FILE}"
mv -f -- "${TEMP_DIR}/proxy-key-pkcs8.pem" "${KEY_FILE}"
chmod 750 "${CERTS_DIR}"
chgrp "${TARGET_GID}" "${CERTS_DIR}"

echo "Generated localhost test certificate and PKCS#8 key in ${CERTS_DIR} (group ${TARGET_GID})."
