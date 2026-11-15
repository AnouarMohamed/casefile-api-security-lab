# Threat Model

This document identifies the assets, actors, trust boundaries, and attack paths for the Notes API Security Lab. Every attack path listed here is **intentionally exploitable in v1** and **mitigated in v2**.

## Assets

| Asset | Sensitivity | Location |
|---|---|---|
| User credentials (email, password hash) | **Critical** | `users` table |
| JWT signing secret | **Critical** | Environment variable (v2) / hardcoded (v1) |
| Note content | **High** | `notes` table |
| Share permissions | **High** | `shares` table |
| Admin role flag | **High** | `users.role` column / JWT claims (v1) |
| Audit log | **Medium** | `audit_log` table |
| Server configuration / debug info | **Medium** | Environment, `/debug/config` endpoint (v1) |
| Internal network topology | **Medium** | Reachable via SSRF through `/notes/import` (v1) |

## Actors

| Actor | Capabilities | Trust Level |
|---|---|---|
| **Anonymous** | Can call unauthenticated endpoints (`/auth/*`, `/health`, `/debug/config`) | None |
| **Authenticated User** | Has a valid JWT; can manage own notes, share, search, import | Low — the attacker model assumes a valid account |
| **Admin** | Authenticated with `role = "admin"`; can manage all users | Medium |
| **Attacker** | Has a valid user account (like Eve in seed data); actively probing for flaws | Adversarial |

## Trust Boundaries

```mermaid
flowchart TB
    subgraph External["External / Untrusted"]
        Client([Client / Attacker])
        ExtURL([External URLs])
    end

    subgraph API["API Server (127.0.0.1)"]
        Router[Axum Router]
        MW[Middleware]
        AuthZ[Auth & AuthZ]
        Handlers[Handlers]
        HTTPClient[reqwest HTTP Client]
    end

    subgraph Data["Data Tier / Trusted"]
        PG[(PostgreSQL)]
        ENV[Environment / Config]
    end

    Client -->|"TB1: HTTP Request\n(untrusted input)"| Router
    Router --> MW --> AuthZ --> Handlers
    Handlers -->|"TB2: SQL Query\n(must be parameterised)"| PG
    Handlers -->|"TB3: Outbound HTTP\n(SSRF surface)"| HTTPClient
    HTTPClient -->|"Fetches"| ExtURL
    HTTPClient -.->|"TB3: Can reach\ninternal services"| PG
    ENV -.->|"Config loaded\nat startup"| API

    style External fill:#fee,stroke:#c00
    style Data fill:#efe,stroke:#0a0
    style API fill:#eef,stroke:#00c
```

### Trust Boundary Descriptions

| Boundary | From → To | What Crosses | Risk |
|---|---|---|---|
| **TB1** | Client → API | HTTP requests with user-supplied headers, path params, query params, and JSON bodies | All OWASP API Top 10 categories |
| **TB2** | API → PostgreSQL | SQL queries constructed from user input | SQL injection (API10) if queries are not parameterised |
| **TB3** | API → External URLs | Outbound HTTP requests triggered by user-supplied URLs in `/notes/import` | SSRF (API7) — can reach internal services, cloud metadata endpoints |

## Attack Paths by OWASP API Top 10

### API1 — Broken Object Level Authorization (BOLA)

| Property | Detail |
|---|---|
| **Category** | API1:2023 |
| **Affected Endpoints** | `GET /notes/{id}`, `PUT /notes/{id}`, `DELETE /notes/{id}` |
| **Flaw in v1** | Handler fetches note by ID without checking `owner_id` matches the authenticated user. Any user can read, update, or delete any note by guessing/enumerating UUIDs. |
| **Attack Path** | Eve authenticates → iterates note UUIDs → reads/modifies/deletes Alice's notes |
| **v2 Mitigation** | Query includes `WHERE (owner_id = $user OR EXISTS shared_with)` ownership/permission check |

### API2 — Broken Authentication

| Property | Detail |
|---|---|
| **Category** | API2:2023 |
| **Affected Endpoints** | `POST /auth/register`, `POST /auth/login` |
| **Flaw in v1** | (a) User enumeration via different error messages ("user not found" vs "wrong password"). (b) No login rate limiting. (c) Passwords hashed with unsalted SHA-256. (d) JWT signed with hardcoded secret `"secret"`, no algorithm restriction. |
| **Attack Path** | Enumerate valid emails → brute-force passwords (no throttle) → forge JWTs with known secret |
| **v2 Mitigation** | Generic error, per-IP rate limiting, argon2id hashing, random JWT secret, explicit algorithm |

### API3 — Broken Object Property Level Authorization

| Property | Detail |
|---|---|
| **Category** | API3:2023 |
| **Affected Endpoints** | `GET /users/me`, `PATCH /users/me` |
| **Flaw in v1** | (a) `GET /users/me` includes `password_hash` in response. (b) `PATCH /users/me` accepts any field including `role`, allowing privilege escalation to admin. |
| **Attack Path** | Read own profile → extract hash → crack password. Or: PATCH `{"role": "admin"}` → become admin. |
| **v2 Mitigation** | Response DTO excludes hash; update handler whitelists allowed fields (`name`, `email` only) |

### API4 — Unrestricted Resource Consumption

| Property | Detail |
|---|---|
| **Category** | API4:2023 |
| **Affected Endpoints** | `GET /notes`, `POST /notes` |
| **Flaw in v1** | (a) `GET /notes` has no pagination limit — `?limit=999999` dumps all notes. (b) `POST /notes` has no request body size limit — upload multi-GB payloads. |
| **Attack Path** | Exfiltrate all notes in one request. Or: DoS via oversized POST bodies. |
| **v2 Mitigation** | Max page size (50), mandatory pagination, 1 MB body limit via `RequestBodyLimitLayer` |

### API5 — Broken Function Level Authorization (BFLA)

| Property | Detail |
|---|---|
| **Category** | API5:2023 |
| **Affected Endpoints** | `GET /admin/users`, `DELETE /admin/users/{id}` |
| **Flaw in v1** | No role check on admin endpoints. Any authenticated user can list and delete users. |
| **Attack Path** | Eve (role=user) calls `GET /admin/users` → gets all user data → calls `DELETE /admin/users/{alice_id}` |
| **v2 Mitigation** | Admin middleware checks `role = "admin"` from DB (not from JWT claims) |

### API6 — Unrestricted Access to Sensitive Business Flows

| Property | Detail |
|---|---|
| **Category** | API6:2023 |
| **Affected Endpoints** | `POST /notes/{id}/share` |
| **Flaw in v1** | Any authenticated user can share any note, not just their own. No check that the requester owns the note being shared. |
| **Attack Path** | Eve shares Alice's note to herself with "edit" permission → gains write access |
| **v2 Mitigation** | Share handler verifies `owner_id = authenticated_user` before creating share |

### API7 — Server-Side Request Forgery (SSRF)

| Property | Detail |
|---|---|
| **Category** | API7:2023 |
| **Affected Endpoints** | `POST /notes/import` |
| **Flaw in v1** | Accepts arbitrary URL, fetches it with `reqwest`, and stores the response body as a note. No URL validation — can reach `http://127.0.0.1:5432`, cloud metadata (`http://169.254.169.254`), internal services. |
| **Attack Path** | `POST /notes/import {"url": "http://169.254.169.254/latest/meta-data/"}` |
| **v2 Mitigation** | URL allowlist (HTTPS only, public IPs only, blocked private ranges and metadata endpoints) |

### API8 — Security Misconfiguration

| Property | Detail |
|---|---|
| **Category** | API8:2023 |
| **Affected Endpoints** | `GET /debug/config` |
| **Flaw in v1** | Exposes server configuration (database URL, JWT secret, internal paths) on an unauthenticated endpoint. No security headers. Permissive CORS (`*`). |
| **Attack Path** | `curl http://localhost:8080/debug/config` → extract DB credentials and JWT secret |
| **v2 Mitigation** | Endpoint removed; security headers added; CORS restricted to explicit origins |

### API9 — Improper Inventory Management

| Property | Detail |
|---|---|
| **Category** | API9:2023 |
| **Affected Endpoints** | `GET /v0/notes` |
| **Flaw in v1** | A legacy endpoint is left mounted, undocumented, and functional. It returns all notes without authentication or authorization. |
| **Attack Path** | Discover `/v0/notes` via path fuzzing → dump all notes without a token |
| **v2 Mitigation** | Legacy endpoint removed; only versioned, documented routes are mounted |

### API10 — Unsafe Consumption of APIs / Injection

| Property | Detail |
|---|---|
| **Category** | API10:2023 |
| **Affected Endpoints** | `GET /notes/search` |
| **Flaw in v1** | Search query is interpolated directly into a SQL string using `format!()` instead of parameterised queries. |
| **Attack Path** | `GET /notes/search?q=' OR '1'='1` → dumps all notes; `'; DROP TABLE notes; --` → data destruction |
| **v2 Mitigation** | Parameterised query: `WHERE title ILIKE $1 OR content ILIKE $1` with `%{query}%` binding |

## Vulnerability-to-Endpoint Matrix

| ID | OWASP Category | Endpoint(s) | v1 Exploitable | v2 Mitigated |
|---|---|---|---|---|
| V01 | API1 — BOLA | `/notes/{id}` (GET, PUT, DELETE) | ✅ | ✅ |
| V02 | API2 — Broken Auth | `/auth/register`, `/auth/login` | ✅ | ✅ |
| V03 | API3 — Broken Property Auth | `/users/me` (GET, PATCH) | ✅ | ✅ |
| V04 | API4 — Resource Consumption | `/notes` (GET, POST) | ✅ | ✅ |
| V05 | API5 — BFLA | `/admin/users`, `/admin/users/{id}` | ✅ | ✅ |
| V06 | API6 — Sensitive Flows | `/notes/{id}/share` | ✅ | ✅ |
| V07 | API7 — SSRF | `/notes/import` | ✅ | ✅ |
| V08 | API8 — Misconfiguration | `/debug/config` | ✅ | ✅ |
| V09 | API9 — Improper Inventory | `/v0/notes` | ✅ | ✅ |
| V10 | API10 — Injection | `/notes/search` | ✅ | ✅ |
