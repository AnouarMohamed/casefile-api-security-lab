# Development Roadmap & Task Index

This roadmap outlines the complete development trajectory for the Notes API Security Lab, structured into five consecutive phases.

---

## Phase Overview

```mermaid
flowchart TD
    P1["Phase 1: Scaffolding & Shared Foundations<br>(Tasks T001–T010)"]
    P2["Phase 2: Vulnerable API Implementation<br>(Tasks T011–T025)"]
    P3["Phase 3: Exploitation Suite & Security Analysis<br>(Tasks T026–T039)"]
    P4["Phase 4: Hardened API Implementation<br>(Tasks T040–T055)"]
    P5["Phase 5: Automated Comparison, Nix VM Tests & CI<br>(Tasks T056–T060)"]

    P1 --> P2
    P2 --> P3
    P3 --> P4
    P4 --> P5
```

---

## Detailed Task Index

### [Phase 1: Scaffolding & Foundations](phase-1-scaffolding.md)
- `T001`: Initialize Cargo workspace, directories, and git repository.
- `T002`: Author flake.nix, pin dependencies in Cargo.lock and flake.lock.
- `T003`: Configure database migrations (`migrations/0001_init.sql`).
- `T004`: Populate deterministic fixtures (`fixtures/seed.sql`).
- `T005`: Implement shared application configuration (`crates/common/src/config.rs`).
- `T006`: Implement domain error types & JSON converters (`crates/common/src/error.rs`).
- `T007`: Implement database models (`crates/common/src/models.rs`).
- `T008`: Implement request/response DTOs (`crates/common/src/dto.rs`).
- `T009`: Write database setup script (`scripts/reset-db.sh`).
- `T010`: Validate OpenAPI contract vs documentation (`scripts/check-openapi.py`).

### [Phase 2: Vulnerable API Implementation (`crates/api-vulnerable`)](phase-2-vulnerable-api.md)
- `T011`: Setup Axum router, database connection pool, and loopback listener on port 8080.
- `T012`: Implement vulnerable authentication handlers (V02: weak secret, alg:none, user enum).
- `T013`: Implement insecure password hashing (V12: unsalted SHA-256).
- `T014`: Implement user profile handlers with data leakage and mass assignment (V03).
- `T015`: Implement note creation with missing body size limits (V04).
- `T016`: Implement note listing with unbounded pagination parameters (V04).
- `T017`: Implement note retrieval, update, and deletion with BOLA/IDOR (V01).
- `T018`: Implement note sharing with broken object property checks (V06).
- `T019`: Implement notes search handler with SQL injection (V10).
- `T020`: Implement URL import handler with SSRF vulnerability (V07).
- `T021`: Implement unauthenticated legacy routes `/v0/notes` (V09).
- `T022`: Implement misconfigured debug route `/debug/config` (V08).
- `T023`: Implement broken function-level auth on `/admin/users` (V05).
- `T024`: Omit security headers and enable wildcard CORS (V08).
- `T025`: Verify complete v1 service functionality and health check.

### [Phase 3: Exploitation Suite & Security Analysis](phase-3-exploits-analysis.md)
- `T026`: Implement shared exploit client library (`exploits/lib/helpers.py`).
- `T027`: Implement exploit `E01_bola.py` (V01).
- `T028`: Implement exploit `E02_auth_jwt.py` (V02).
- `T029`: Implement exploit `E03_auth_enum.py` (V02).
- `T030`: Implement exploit `E04_auth_bruteforce.py` (V02).
- `T031`: Implement exploit `E05_data_exposure.py` (V03).
- `T032`: Implement exploit `E06_mass_assignment.py` (V03).
- `T033`: Implement exploit `E07_pagination.py` (V04).
- `T034`: Implement exploit `E08_bfla.py` (V05).
- `T035`: Implement exploit `E09_share_escalation.py` (V06).
- `T036`: Implement exploit `E10_ssrf.py` (V07).
- `T037`: Implement exploit `E11_sqli.py` (V10).
- `T038`: Implement exploit `E12_legacy.py` (V09).
- `T039`: Implement master exploit runner (`exploits/run_all.sh`) and verify 12/12 on v1.

### [Phase 4: Hardened API Implementation (`crates/api-secure`)](phase-4-secure-api.md)
- `T040`: Setup Axum router on port 8081 with Tower middleware (rate-limit, timeout, headers).
- `T041`: Implement Argon2id password hashing and verification (F12).
- `T042`: Implement secure JWT authentication with strict HS256 validation (F02).
- `T043`: Implement generic credential error messages and login rate limiting (F02).
- `T044`: Implement sanitized profile DTO omitting password hashes (F03).
- `T045`: Implement strict profile update deserialization preventing mass assignment (F03).
- `T046`: Implement bounded pagination and 1MB request body limit (F04).
- `T047`: Implement BOLA-safe note access and modification with ownership checks (F01).
- `T048`: Implement ownership-enforced note sharing (F06).
- `T049`: Implement parameterized search query preventing SQL injection (F10).
- `T050`: Implement SSRF-safe URL importer with private IP validation (F07).
- `T051`: Decommission legacy `/v0/` routes returning 404 (F09).
- `T052`: Remove debug routes and configure strict CORS and defensive headers (F08).
- `T053`: Implement `RequireAdmin` role extractor for `/admin/*` routes (F05).
- `T054`: Implement audit logging for security events (F11).
- `T055`: Verify all 12 exploit scripts return `BLOCKED` against v2.

### [Phase 5: Automated Comparison, Nix VM Tests & CI](phase-5-comparison-ci.md)
- `T056`: Implement functional parity test suite (`tests/functional/test_parity.py`).
- `T057`: Verify 100% functional test pass rate against both v1 and v2.
- `T058`: Author custom Semgrep SAST rules (`semgrep/rules.yaml`).
- `T059`: Build NixOS VM test (`nix/tests/vm-test.nix`) orchestrating the entire lifecycle.
- `T060`: Generate final comparison report (`reports/comparison.md`).
