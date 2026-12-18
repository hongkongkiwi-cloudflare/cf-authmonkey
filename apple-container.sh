#!/usr/bin/env bash
# Build/run authmonkey with Apple Container (macOS 26+, Apple silicon).
set -euo pipefail
command -v container >/dev/null || { echo "Apple Container CLI not found (macOS 26+)" >&2; exit 1; }
IMAGE="${IMAGE:-authmonkey:local}"
if [ "${PULL:-0}" = "1" ]; then
  container image pull --arch arm64 "${IMAGE}"
else
  container build --arch arm64 -t "$IMAGE" -f Dockerfile .
fi
mkdir -p "${APPDATA:-$PWD/data}"
container delete --force authmonkey >/dev/null 2>&1 || true
container run --rm -d --name authmonkey --arch arm64 \
  -p "${PORT:-7272}:7272" \
  -e AUTHMONKEY_LISTEN=0.0.0.0:7272 \
  -e AUTHMONKEY_PUBLIC_URL="${AUTHMONKEY_PUBLIC_URL:-http://localhost:7272}" \
  -e AUTHMONKEY_DATABASE=/var/lib/authmonkey/authmonkey.db \
  -v "${APPDATA:-$PWD/data}:/var/lib/authmonkey" \
  "$IMAGE"
echo "started authmonkey on port 7272"
