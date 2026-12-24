#!/usr/bin/env bash
# Runs the tenant key tests (test/tenant_keys_harness_test.dart) against the
# relay's key harness: starts `tom_secrets_relay keyharness` from the relay's
# checkout, waits for its control port, runs `dart test --tags harness` with
# TSM_KEY_HARNESS_CONTROL, and stops it. A run in which every harness test
# skipped (the harness never answered) is a failure, not a pass.
#
#   tool/run_key_harness_tests.sh
#
# TSM_RELAY_DIR names the relay's package (default: the agent container's
# app_secrets_manager/tom_secrets_relay beside tom_ai); TSM_KEY_HARNESS_PORT
# the service's port (default 47940), the control port is the next one.
set -euo pipefail
cd "$(dirname "$0")/.."
RELAY="${TSM_RELAY_DIR:-$(pwd)/../../../../../app_secrets_manager/tom_secrets_relay}"
PORT="${TSM_KEY_HARNESS_PORT:-47940}"
CONTROL=$((PORT + 1))
if [ ! -f "$RELAY/bin/tom_secrets_relay.dart" ]; then
  echo "No relay at $RELAY: set TSM_RELAY_DIR to the tom_secrets_relay package." >&2
  exit 1
fi
LOG="$(mktemp)"
(cd "$RELAY" && exec dart run bin/tom_secrets_relay.dart keyharness \
  port="$PORT" control="$CONTROL") >"$LOG" 2>&1 &
HARNESS=$!
trap 'kill "$HARNESS" 2>/dev/null || true; wait "$HARNESS" 2>/dev/null || true; rm -f "$LOG"' EXIT
for _ in $(seq 1 120); do
  curl -sf "http://127.0.0.1:$CONTROL/state" >/dev/null && break
  if ! kill -0 "$HARNESS" 2>/dev/null; then
    cat "$LOG" >&2
    echo "The key harness stopped before it answered." >&2
    exit 1
  fi
  sleep 1
done
output="$(TSM_KEY_HARNESS_CONTROL="http://127.0.0.1:$CONTROL" dart test --tags harness 2>&1)" || { printf '%s\n' "$output"; exit 1; }
printf '%s\n' "$output"
if printf '%s' "$output" | grep -q 'All tests skipped'; then
  echo "Every harness test skipped: the key harness never answered — treating as failure." >&2
  exit 1
fi
