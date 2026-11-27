#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
else
    COMPOSE=(docker-compose)
fi
"${COMPOSE[@]}" -f exam/compose.yaml down --volumes --remove-orphans
"${COMPOSE[@]}" -f exam/compose.yaml up --build -d --wait
python3 exam/compare.py
