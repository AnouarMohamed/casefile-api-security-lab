# Notes API Security Lab — Final Report Outline

This document defines the formal outline and grading criteria for the final technical report.

---

## 1. Executive Summary
- Brief statement of problem and educational objectives.
- High-level overview of the API under study.
- Summary of findings: 12 OWASP API Top 10 vulnerabilities discovered and exploited in v1; 100% remediated in v2 with zero functional regression.
- Key takeaways on security overhead vs memory-safe systems.

---

## 2. Threat Modeling & Scope Definition
- Target application context (Team Notes with multi-user sharing).
- Architecture diagram and trust boundaries.
- Threat actor personas:
  - Anonymous remote attacker.
  - Authenticated regular tenant (unprivileged).
  - Malicious collaborator (read-only share recipient).
  - Malicious insider / compromised admin.
- Identified attack surfaces across HTTP routes, database queries, and external outbound connections.

---

## 3. Vulnerability Analysis & Exploitation (v1: `api-vulnerable`)
Detailed deep dive into each of the 12 vulnerabilities:
- **Flaw Dossier Structure**:
  1. OWASP API Security Top 10 (2023) Category.
  2. Vulnerable code excerpt and root cause breakdown.
  3. Exploit methodology and Proof of Concept (PoC) walkthrough.
  4. Observed impact and severity assessment (CVSS 3.1).
- **Categories Covered**:
  - API1: BOLA / IDOR on Notes (`V01`).
  - API2: Broken Authentication & User Enumeration (`V02`).
  - API3: Excessive Data Exposure & Mass Assignment (`V03`).
  - API4: Unrestricted Resource Consumption & DoS (`V04`).
  - API5: Broken Function Level Authorization (`V05`).
  - API3/API1: Broken Object Property Authorization (`V06`).
  - API7: Server-Side Request Forgery (`V07`).
  - API8: Security Misconfiguration (`V08`).
  - API9: Improper Inventory Management (`V09`).
  - Injection: SQL Injection in Search (`V10`).
  - API10: Insufficient Logging & Monitoring (`V11`).
  - Crypto: Weak Password Storage (`V12`).

---

## 4. Remediation & Hardening Architecture (v2: `api-secure`)
Systematic explanation of defense-in-depth principles applied:
- Axum type-state and extractor-based authorization (`RequireAdmin`, `NoteAccess`).
- Parameterized SQL execution via `sqlx`.
- Argon2id key derivation and secure JWT verification.
- Tower middleware defense stack (rate-limiting, timeout, payload bounding, CORS, defensive headers).
- Outbound network egress filtering and DNS pinning for SSRF mitigation.
- Audit event instrumentation and logging.

---

## 5. Comparative Evaluation & Empirical Results
- **Exploit Matrix**: Side-by-side table comparing `EXPLOITED` vs `BLOCKED` states.
- **Functional Parity Matrix**: Proof that security changes did not impair legitimate business logic.
- **Automated Scanner Comparison**:
  - Semgrep SAST before/after findings.
  - Dependency advisory audit (`cargo-audit`, `cargo-deny`).
- **Performance & Latency Overhead**:
  - Benchmark measurements via `oha` ($p_{50}$, $p_{95}$, $p_{99}$ latency, throughput).
  - Cost analysis of memory-hard KDFs vs unsalted hashes.

---

## 6. Reproducibility & Supply Chain Integrity
- Nix flake declarative specification.
- Hermetic build properties and pinned dependencies.
- NixOS VM integration test harness architecture.
- Step-by-step reproduction instructions for evaluators.

---

## 7. Lessons Learned & Practical Recommendations
- The role of memory-safe languages in modern API security (memory safety vs business logic vulnerabilities).
- The power of compile-time type-level security guarantees in Rust.
- Best practices for continuous API security regression testing.

---

## Appendices
- **Appendix A**: Complete OpenAPI 3.1 Contract.
- **Appendix B**: Automated Exploit Test Scripts (`exploits/E01`–`E12`).
- **Appendix C**: Software Bill of Materials (SBOM).
