#!/usr/bin/env bash
# reset-db.sh — Drop, recreate, migrate, and seed the noteslab database.
set -euo pipefail

DB_NAME="${DB_NAME:-noteslab}"
DB_USER="${DB_USER:-$(whoami)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "==> Dropping database '$DB_NAME' (if exists)…"
dropdb --if-exists "$DB_NAME" 2>/dev/null || true

echo "==> Creating database '$DB_NAME'…"
createdb "$DB_NAME"

echo "==> Running migrations…"
psql -d "$DB_NAME" -f "$PROJECT_ROOT/migrations/0001_init.sql"

echo "==> Seeding data…"
psql -d "$DB_NAME" -f "$PROJECT_ROOT/fixtures/seed.sql"

echo "==> Done. Database '$DB_NAME' is ready."
echo "    Connection string: postgres://localhost/$DB_NAME"
