#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/reports/exam"
TEMP_REPORT="$(mktemp)"
trap 'rm -f "$TEMP_REPORT"' EXIT
cd "$ROOT/exam/bruno"
BRUNO_BIN="$ROOT/exam/node_modules/.bin/bru"
if [ ! -x "$BRUNO_BIN" ]; then
    npm ci --prefix "$ROOT/exam"
fi
for ENVIRONMENT in Before After; do
    "$BRUNO_BIN" run --env "$ENVIRONMENT" --output "$TEMP_REPORT"
    python3 "$ROOT/exam/sanitize_bruno.py" "$TEMP_REPORT" "$ROOT/reports/exam/bruno-${ENVIRONMENT,,}.json"
done
