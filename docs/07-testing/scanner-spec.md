# Testing Specification — Static & Dynamic Scanners

This document specifies the automated scanning pipeline integrated into the lab for vulnerability discovery, supply-chain auditing, and regression tracking.

---

## 1. Scanner Suite Overview

| Scanner | Type | Scope | Target |
|---|---|---|---|
| **Semgrep** | SAST (Source Code Analysis) | Custom AST rules | `crates/api-vulnerable`, `crates/api-secure` |
| **cargo-audit** | SCA (Dependency Vulnerabilities) | RustSec Advisory Database | `Cargo.lock` dependencies |
| **cargo-deny** | SCA & License Compliance | Licenses, bans, advisories | Workspace dependency graph |
| **Nuclei** | DAST (Dynamic API Scanner) | OWASP API & CVE templates | Running HTTP endpoints |
| **OWASP ZAP / ffuf** | DAST / Fuzzing | Endpoint discovery & headers | Running HTTP endpoints |

---

## 2. Semgrep SAST Engine

Custom rules are located in `semgrep/rules.yaml`. They detect:
1. **Unsafe String Concatenation in SQL**: Detects `format!("... SELECT ...")` passed to SQL query builders.
2. **Missing Authorization Extractor**: Flags Axum handlers under `/notes/` that omit user validation.
3. **Weak Password Hashing**: Detects direct invocations of SHA-256 for password storage.
4. **Debug Endpoints in Production**: Flags routes exposing internal environment or configuration.
5. **Wildcard CORS Configuration**: Flags `CorsLayer::permissive()` or `allow_origin(Any)`.

### Running Semgrep:
```bash
# Scan vulnerable crate (expect multiple findings)
semgrep scan --config semgrep/rules.yaml crates/api-vulnerable/

# Scan secure crate (expect 0 findings)
semgrep scan --config semgrep/rules.yaml crates/api-secure/
```

---

## 3. Dependency Auditing (`cargo-audit` & `cargo-deny`)

Ensures that neither crate introduces vulnerable transitive dependencies:
```bash
cargo audit
cargo deny check advisories
```

---

## 4. Nuclei DAST Scans

Nuclei scans the running API instances using targeted API security templates:
- Tests for unauthorized endpoint access.
- Tests for information disclosure in headers and error pages.
- Tests for weak JWT tokens.

```bash
nuclei -target http://127.0.0.1:8080 -tags api,misconfig -jsonl -o reports/v1-nuclei.jsonl
nuclei -target http://127.0.0.1:8081 -tags api,misconfig -jsonl -o reports/v2-nuclei.jsonl
```

---

## 5. Metrics Aggregation

Scanner results are aggregated into `reports/scanner-comparison.json`, providing a quantifiable metric of vulnerability reduction between v1 and v2.
