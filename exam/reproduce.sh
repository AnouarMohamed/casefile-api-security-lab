#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
bash exam/run.sh
npm ci --prefix exam
bash exam/run-bruno.sh
node exam/capture.mjs
