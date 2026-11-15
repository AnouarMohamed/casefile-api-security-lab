# 🔐 Notes API Security Lab

A hands-on **OWASP API Security Top 10** learning lab built with Rust. Two versions of the same team-notes REST API live side-by-side in one repository: a **deliberately vulnerable** implementation (v1) and a **hardened** implementation (v2). Run exploits against both, compare results, and understand *why* each fix works.

> [!CAUTION]
> **Lab Safety** — The vulnerable API (`api-vulnerable`) contains *intentional* security flaws including broken authentication, SQL injection, IDOR, SSRF, and more. **Never deploy it outside a local dev environment.** The safety guard requires `LAB_I_UNDERSTAND=true` to bind to non-localhost addresses.

---

## Stack

| Layer | Technology |
|-------|-----------|
| Language | Rust 1.82+ |
| Web framework | Axum 0.8 |
| Database | PostgreSQL 16 |
| Dev environment | Nix Flakes + direnv |
| Auth | JWT (jsonwebtoken) + argon2 / sha256 |
| Testing | Cargo test + Python exploit scripts |

## Quick Start

```bash
# 1. Enter the dev shell (installs Rust, Postgres, Python, tools)
nix develop

# 2. Reset the database (create, migrate, seed)
./scripts/reset-db.sh

# 3. Run the vulnerable API on :8080
cargo run -p api-vulnerable

# 4. In another terminal — run the secure API on :8081
cargo run -p api-secure

# 5. Run the full test + lint suite
nix flake check
```

## Repository Map

| Path | Description |
|------|-------------|
| `crates/common/` | Shared types: models, DTOs, config, error handling |
| `crates/api-vulnerable/` | v1 — deliberately insecure API (port 8080) |
| `crates/api-secure/` | v2 — hardened API with all fixes (port 8081) |
| `migrations/` | PostgreSQL schema migrations |
| `fixtures/` | Seed data for the lab |
| `scripts/` | Helper scripts (DB reset, etc.) |
| `exploits/` | Python exploit scripts targeting v1 |
| `tests/` | Integration & security regression tests |
| `reports/` | Generated comparison reports |
| `semgrep/` | Custom Semgrep rules for static analysis |
| `docs/decisions/` | Architecture Decision Records (ADRs) |

## Expected Results

| Suite | api-vulnerable (v1) | api-secure (v2) |
|-------|---------------------|-----------------|
| Exploit scripts | **12 / 12 succeed** ✅ | **0 / 12 succeed** 🛡️ |
| Security tests | 12 failures | 0 failures |
| Semgrep rules | Multiple findings | Clean |

## OWASP API Security Top 10 Coverage

| # | Risk | Vulnerable? | Fixed? |
|---|------|:-----------:|:------:|
| API1 | Broken Object-Level Authorization | ✅ | ✅ |
| API2 | Broken Authentication | ✅ | ✅ |
| API3 | Broken Object Property-Level Authorization | ✅ | ✅ |
| API4 | Unrestricted Resource Consumption | ✅ | ✅ |
| API5 | Broken Function-Level Authorization | ✅ | ✅ |
| API6 | Unrestricted Access to Sensitive Business Flows | ✅ | ✅ |
| API7 | Server-Side Request Forgery (SSRF) | ✅ | ✅ |
| API8 | Security Misconfiguration | ✅ | ✅ |
| API9 | Improper Inventory Management | ✅ | ✅ |
| API10 | Unsafe Consumption of APIs | ✅ | ✅ |

## License

MIT
