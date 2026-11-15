# Phase 4 Tasks: Hardened API Implementation (T040–T055)

This phase implements `crates/api-secure` (v2), systematically remediating every flaw while maintaining functional parity.

---

### Task T040: Hardened Listener & Middleware Architecture
- **Goal**: Initialize Axum app on port `8081` with Tower defensive middleware.
- **Components**: `RateLimitLayer`, `TimeoutLayer(30s)`, `RequestBodyLimitLayer(1MB)`, secure headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`).

---

### Task T041: Memory-Hard Password Hashing (F12)
- **Goal**: Use `argon2` crate with recommended parameters ($m=19456$, $t=2$, $p=1$).
- **Acceptance Criteria**: Passwords stored as standard Argon2id PHC strings.

---

### Task T042: Robust Token Verification (F02)
- **Goal**: Strict JWT algorithm validation (HS256 only), reject `alg: none`, enforce cryptographic secret entropy.

---

### Task T043: Account Protection & Rate Limiting (F02)
- **Goal**: Return constant generic message `"Invalid username or password"`; apply per-IP and per-account rate limits.

---

### Task T044: Sanitized Profile Serialization (F03)
- **Goal**: Return `UserPublic` DTO from `GET /users/me`, ensuring `password_hash` is never exposed.

---

### Task T045: Strict Mass Assignment Defense (F03)
- **Goal**: Bind `UpdateProfileRequest` exclusively to mutable fields (`bio`, `email`); completely disallow `role` modifications.

---

### Task T046: Resource Limits Enforcement (F04)
- **Goal**: Enforce `per_page <= 100` ceiling and reject payloads exceeding 1MB.

---

### Task T047: Ownership & Authorization Extractor (F01)
- **Goal**: Ensure `GET`, `PUT`, `DELETE /notes/{id}` check `owner_id = caller_id OR EXISTS(shares)`. Return `403 Forbidden` on unauthorized access.

---

### Task T048: Enforced Share Permissions (F06)
- **Goal**: Verify caller owns the note before allowing any `POST /notes/{id}/share` operation.

---

### Task T049: Parameterized Search Queries (F10)
- **Goal**: Use `sqlx::query_as!` parameterized queries, eliminating SQL injection.

---

### Task T050: SSRF Defense & IP Filtering (F07)
- **Goal**: Parse requested URL, resolve DNS, and reject loopback (`127.0.0.0/8`, `::1`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and cloud metadata (`169.254.169.254`) ranges.

---

### Task T051: Shadow Route Decommissioning (F09)
- **Goal**: Completely remove `/v0/*` routes; return `404 Not Found`.

---

### Task T052: Diagnostic Route Removal & Strict CORS (F08)
- **Goal**: Remove `/debug/config` route and restrict CORS to designated origins.

---

### Task T053: Role-Based Function Authorization (F05)
- **Goal**: Implement `RequireAdmin` Axum extractor verifying `claims.role == "admin"`.

---

### Task T054: Comprehensive Audit Logging (F11)
- **Goal**: Record authentication events, note access, and administrative actions into `audit_log`.

---

### Task T055: Exploit Resistance Verification
- **Goal**: Execute `exploits/run_all.sh http://127.0.0.1:8081`.
- **Acceptance Criteria**: 0/12 exploits succeed; all 12 return `BLOCKED`.
