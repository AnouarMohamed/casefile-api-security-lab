# Project Overview

## Goal

The **Notes API Security Lab** is a hands-on security case study built around a single team-notes REST API. The project implements two versions of the same API:

- **v1 (api-vulnerable)**: A deliberately insecure implementation containing 12 planted security flaws, each mapped to a specific category from the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/).
- **v2 (api-secure)**: A hardened implementation that fixes every flaw while maintaining 100% functional parity with v1.

The purpose is educational: build the vulnerable version, analyse it systematically, fix each flaw, and demonstrate the difference with reproducible exploit scripts and automated tests.

## Scope

| Dimension | Boundary |
|---|---|
| API surface | One team-notes REST API, 17 endpoints |
| Versions | Two: v1 (vulnerable) and v2 (secure) |
| Vulnerabilities | 12 planted flaws covering all 10 OWASP API Top 10 categories |
| Stack | Rust + Axum + PostgreSQL + Nix |
| Deployment | Localhost only — this is a lab, never production |
| Comparison | Reproducible: same seed data, same endpoint contract, scripted exploits |

### What Is In Scope

- User registration and authentication (JWT-based)
- CRUD operations on notes
- Note sharing with read/edit permissions
- Full-text search of notes
- Note import from external URL
- Admin user management
- Audit logging

### What Is Out of Scope

- Frontend / UI
- Multi-tenancy beyond the single lab database
- Real deployment, TLS termination, or production hardening beyond v2's fixes
- Vulnerabilities outside the OWASP API Security Top 10

## Deliverables

### 1. v1 — Vulnerable API (`crates/api-vulnerable`)

A fully functional notes API with 12 intentional security flaws. Every flaw is documented, mapped to an OWASP category, and exploitable via a scripted attack.

### 2. Security Analysis Report (`docs/05-vulnerabilities/`)

Per-vulnerability documentation:
- OWASP category and risk rating
- Affected endpoint(s)
- Root cause in the v1 code (with file/line references)
- Proof-of-concept exploit (curl or Python script)
- Impact assessment

### 3. v2 — Secure API (`crates/api-secure`)

The same API contract, with every flaw fixed. Each fix is documented with a rationale explaining the defence applied.

### 4. Comparison Report (`docs/08-comparison/`)

A side-by-side comparison including:
- **Exploit matrix**: 12 rows, showing each exploit's result against v1 (succeeds) and v2 (blocked)
- Functional parity evidence: identical response shapes for legitimate requests
- Performance notes (e.g., argon2 vs. sha256 hashing cost)

## Definition of Done

The project is complete when all of the following hold:

| Criterion | Measurement |
|---|---|
| All 12 exploits succeed against v1 | `scripts/run-exploits.sh v1` → 12/12 pass |
| All 12 exploits are blocked by v2 | `scripts/run-exploits.sh v2` → 0/12 pass (all blocked) |
| 100% functional parity | The same integration test suite passes against both v1 and v2 for all legitimate operations |
| Reproducible environment | `nix develop` provides all dependencies; `nix flake check` runs the full NixOS VM test |
| Documentation complete | All docs in `docs/` are written, reviewed, and consistent with the code |

## Repository Structure

```
notes-api-security-lab/
├── crates/
│   ├── common/          # Shared types, config, error handling
│   ├── api-vulnerable/  # v1 — deliberately insecure
│   └── api-secure/      # v2 — hardened
├── migrations/          # SQL migrations (shared schema)
├── fixtures/            # Seed data
├── scripts/             # Reset-db, run-exploits, comparison tools
├── docs/                # All project documentation
│   ├── 00-overview.md
│   ├── 01-architecture.md
│   ├── 02-threat-model.md
│   ├── 03-api-spec/     # Endpoint docs + OpenAPI spec
│   ├── 04-database.md
│   ├── 05-vulnerabilities/
│   ├── 06-fixes/
│   ├── 07-testing/
│   ├── 08-comparison/
│   ├── 09-tasks/
│   ├── 10-report/
│   ├── decisions/       # ADRs
│   └── lab-safety.md
└── flake.nix            # Nix flake for reproducible dev environment
```
