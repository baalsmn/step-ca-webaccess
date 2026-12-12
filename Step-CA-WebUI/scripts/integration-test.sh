#!/usr/bin/env bash
# Builds the web UI image, starts it next to a fresh step-ca container,
# runs the integration tests and tears everything down.
set -euo pipefail
cd "$(dirname "$0")/.."

export WEBUI_PORT="${WEBUI_PORT:-18443}"
COMPOSE=(docker compose -f docker-compose.test.yml)

cleanup() {
  if [[ "${KEEP_STACK:-0}" != "1" ]]; then
    "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --build --wait --wait-timeout 180 || {
  "${COMPOSE[@]}" logs
  exit 1
}

WEBUI_URL="https://127.0.0.1:${WEBUI_PORT}" COMPOSE_DIR="$PWD" \
  go test -tags integration -count=1 -v ./test/integration/ || {
  "${COMPOSE[@]}" logs webui
  exit 1
}
