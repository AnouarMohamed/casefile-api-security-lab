# Phase 1 Tasks: Scaffolding & Foundations (T001–T010)

This phase establishes the workspace skeleton, data layer, configuration, and shared types.

---

### Task T001: Workspace Initialization
- **Goal**: Initialize Cargo workspace and directory hierarchy.
- **Touched Files**: `Cargo.toml`, `.gitignore`, `README.md`.
- **Acceptance Criteria**: Running `git status` shows all workspace directories present.

---

### Task T002: Nix Flake & Toolchain Pinning
- **Goal**: Pin Rust toolchain, PostgreSQL, sqlx-cli, Python, and attack utilities.
- **Touched Files**: `flake.nix`.
- **Acceptance Criteria**: Entering `nix develop` provides `cargo`, `rustc`, `psql`, and `python3`.

---

### Task T003: Database Migration Setup
- **Goal**: Define PostgreSQL relational tables for users, notes, shares, and audit logs.
- **Touched Files**: `migrations/0001_init.sql`.
- **Acceptance Criteria**: Schema runs cleanly via `psql` and creates all tables with constraints.

---

### Task T004: Test Seed Data
- **Goal**: Populate deterministic test fixtures with known UUIDs and credentials.
- **Touched Files**: `fixtures/seed.sql`.
- **Acceptance Criteria**: Includes `alice` (admin), `bob` (user), and `eve` (attacker) with precomputed SHA-256 hashes.

---

### Task T005: Application Configuration
- **Goal**: Load environment variables (`DATABASE_URL`, `JWT_SECRET`, ports) with localhost safety enforcement.
- **Touched Files**: `crates/common/src/config.rs`.
- **Acceptance Criteria**: Panics if bound to non-loopback interface without `LAB_I_UNDERSTAND=1`.

---

### Task T006: Domain Error Representations
- **Goal**: Implement `AppError` enum with Axum `IntoResponse` converting to JSON `{"error": "..."}`.
- **Touched Files**: `crates/common/src/error.rs`.
- **Acceptance Criteria**: Returns correct HTTP status codes (400, 401, 403, 404, 409, 500).

---

### Task T007: Database Entity Models
- **Goal**: Define typed structs for `User`, `Note`, `Share`, `AuditEntry`.
- **Touched Files**: `crates/common/src/models.rs`.
- **Acceptance Criteria**: All models derive `sqlx::FromRow`, `Serialize`, and `Deserialize`.

---

### Task T008: Request/Response DTOs
- **Goal**: Define validation-ready transfer objects for all endpoints.
- **Touched Files**: `crates/common/src/dto.rs`.
- **Acceptance Criteria**: `UserPublic` strictly omits `password_hash`.

---

### Task T009: Database Reset Automation
- **Goal**: Provide automated shell script to recreate and seed the database.
- **Touched Files**: `scripts/reset-db.sh`.
- **Acceptance Criteria**: Executing `./scripts/reset-db.sh` resets the lab database to pristine state.

---

### Task T010: OpenAPI Contract Synchronization
- **Goal**: Validate that OpenAPI 3.1 YAML matches the markdown endpoint catalog.
- **Touched Files**: `scripts/check-openapi.py`, `docs/03-api-spec/openapi.yaml`, `docs/03-api-spec/endpoints.md`.
- **Acceptance Criteria**: `python3 scripts/check-openapi.py` outputs `0 error(s)` and exits with code 0.
