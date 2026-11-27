#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/reports/exam"
TEMP_REPORT="$(mktemp)"
trap 'rm -f "$TEMP_REPORT"' EXIT
cd "$ROOT/exam/bruno"
for ENVIRONMENT in Before After; do
    npx --yes @usebruno/cli@4.4.0 run --env "$ENVIRONMENT" --output "$TEMP_REPORT"
    python3 "$ROOT/exam/sanitize_bruno.py" "$TEMP_REPORT" "$ROOT/reports/exam/bruno-${ENVIRONMENT,,}.json"
done
