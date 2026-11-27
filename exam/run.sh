#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker compose -f exam/compose.yaml down --volumes --remove-orphans
docker compose -f exam/compose.yaml up --build -d --wait
python3 exam/compare.py
