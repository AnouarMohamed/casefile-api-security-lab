# Phase 2 Tasks: Vulnerable API Implementation (T011–T025)

This phase implements `crates/api-vulnerable` (v1) with 12 deliberately planted security flaws.

---

### Task T011: Service Initialization & Router
- **Goal**: Build Axum HTTP application listening on `127.0.0.1:8080`.
- **Touched Files**: `crates/api-vulnerable/src/main.rs`.
- **Acceptance Criteria**: Responds with `200 OK` on `GET /health`.

---

### Task T012: Insecure Authentication (V02)
- **Goal**: Implement `POST /auth/register` and `POST /auth/login` with weak JWT signing and user enumeration.
- **Flaws**: Signs with hardcoded secret `secret123`, permits `alg: none`, returns different errors for non-existent user vs bad password.

---

### Task T013: Weak Password Hashing (V12)
- **Goal**: Hash passwords using unsalted SHA-256.
- **Flaws**: Passwords stored directly as SHA-256 hex string without salt or work factor.

---

### Task T014: Sensitive Data Leakage & Mass Assignment (V03)
- **Goal**: Implement `GET /users/me` and `PATCH /users/me`.
- **Flaws**: `GET` returns full database row including `password_hash`; `PATCH` accepts `{"role": "admin"}`.

---

### Task T015: Unbounded Request Body (V04)
- **Goal**: Implement `POST /notes` without `RequestBodyLimitLayer`.
- **Flaws**: Server accepts multi-megabyte payloads, exposing memory exhaustion vectors.

---

### Task T016: Unbounded Pagination (V04)
- **Goal**: Implement `GET /notes`.
- **Flaws**: `per_page` query parameter accepts arbitrary values (e.g. `999999`) without ceiling.

---

### Task T017: BOLA / IDOR Handlers (V01)
- **Goal**: Implement `GET /notes/{id}`, `PUT /notes/{id}`, `DELETE /notes/{id}`.
- **Flaws**: SQL queries filter only on `WHERE id = $1`, completely ignoring `owner_id` or `shares`.

---

### Task T018: Broken Object Property Authorization (V06)
- **Goal**: Implement `POST /notes/{id}/share`.
- **Flaws**: Does not check if the caller is the owner of the note before granting shares.

---

### Task T019: SQL Injection in Search (V10)
- **Goal**: Implement `GET /notes/search`.
- **Flaws**: Constructs queries via `format!("SELECT ... WHERE title LIKE '%{}%'", q)`.

---

### Task T020: Server-Side Request Forgery (V07)
- **Goal**: Implement `POST /notes/import`.
- **Flaws**: Fetches user-supplied URL directly via `reqwest::get(url)` without validating internal IP ranges.

---

### Task T021: Legacy Shadow Route (V09)
- **Goal**: Mount `GET /v0/notes` without authentication middleware.
- **Flaws**: Legacy endpoint exposes all notes to anonymous callers.

---

### Task T022: Exposed Diagnostic Endpoint (V08)
- **Goal**: Mount `GET /debug/config`.
- **Flaws**: Dumps runtime database credentials and JWT signing secret.

---

### Task T023: Broken Function-Level Authorization (V05)
- **Goal**: Implement `GET /admin/users` and `DELETE /admin/users/{id}`.
- **Flaws**: Verifies authentication token presence, but fails to check `role == 'admin'`.

---

### Task T024: Permissive CORS & Missing Headers (V08)
- **Goal**: Configure HTTP middleware stack.
- **Flaws**: `CorsLayer::permissive()`, no `X-Content-Type-Options`, no `X-Frame-Options`.

---

### Task T025: End-to-End Validation of v1
- **Goal**: Smoke-test vulnerable API.
- **Acceptance Criteria**: All 17 endpoints functional; ready for exploit verification.
