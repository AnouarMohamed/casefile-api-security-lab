# Architecture

## Stack Overview

| Layer | Technology | Rationale |
|---|---|---|
| Language | **Rust** | Memory safety without GC; strong type system catches entire classes of bugs at compile time |
| Web framework | **Axum 0.8** | Tokio-native, tower middleware ecosystem, type-safe extractors |
| Database | **PostgreSQL** | Mature RDBMS; `sqlx` provides compile-time query verification |
| DB driver | **sqlx 0.8** | Async, compile-time checked queries, built-in migration support |
| Auth | **jsonwebtoken** | Industry-standard JWT creation and validation |
| Hashing (v1) | **sha2** | Deliberately weak — the vulnerability is the point |
| Hashing (v2) | **argon2** | Memory-hard KDF; current best practice for password storage |
| HTTP client | **reqwest** | Used in the `/notes/import` endpoint; demonstrates SSRF surface |
| Dev environment | **Nix (flake)** | Reproducible toolchain, Postgres service, NixOS VM integration tests |

> See [ADR-001](decisions/ADR-001-rust-axum.md), [ADR-002](decisions/ADR-002-nix.md), [ADR-003](decisions/ADR-003-single-repo.md) for full decision records.

## Crate Layout

The project is a Cargo workspace with three crates:

```
crates/
├── common/            # Shared library crate
│   └── src/
│       ├── lib.rs     # Re-exports modules
│       ├── config.rs  # Config from env vars (DATABASE_URL, JWT_SECRET, ports, etc.)
│       ├── error.rs   # AppError enum → JSON error responses
│       ├── models.rs  # DB row types: User, Note, Share, AuditEntry
│       └── dto.rs     # Request/response DTOs: RegisterRequest, LoginResponse, etc.
│
├── api-vulnerable/    # v1 binary crate (port 8080)
│   └── src/
│       └── main.rs    # Axum app with deliberately insecure handlers
│
└── api-secure/        # v2 binary crate (port 8081)
    └── src/
        └── main.rs    # Axum app with hardened handlers
```

### Dependency Direction

```
api-vulnerable ──┐
                 ├──▶ common
api-secure ──────┘
```

Both API crates depend on `common`. They never depend on each other. The `common` crate is a pure library — no binary, no IO, no side effects at import time.

## Request Flow

```mermaid
flowchart LR
    Client([Client])
    Router[Axum Router]
    MW[Middleware Stack]
    Auth[Auth Extractor]
    Handler[Handler Function]
    SQLx[sqlx Query]
    PG[(PostgreSQL)]

    Client -->|HTTP Request| Router
    Router --> MW
    MW -->|tower layers:\ntrace, CORS,\nrate-limit, body-limit| Auth
    Auth -->|Extract & validate\nJWT Bearer token| Handler
    Handler -->|Build query| SQLx
    SQLx -->|async query| PG
    PG -->|rows| SQLx
    SQLx -->|typed result| Handler
    Handler -->|JSON response| Client
```

### Middleware Stack (per version)

| Layer | v1 (Vulnerable) | v2 (Secure) |
|---|---|---|
| Tracing | ✅ `tower-http TraceLayer` | ✅ `tower-http TraceLayer` |
| CORS | ✅ Permissive (`*`) | ✅ Restrictive (explicit origins) |
| Rate limiting | ❌ None | ✅ `tower::limit::RateLimitLayer` |
| Body size limit | ❌ None | ✅ `tower-http RequestBodyLimitLayer` (1 MB) |
| Request timeout | ❌ None | ✅ `tower::timeout::TimeoutLayer` (30s) |
| Security headers | ❌ None | ✅ `tower-http SetResponseHeaderLayer` |

## Authentication Flow

Both versions use JWT Bearer token authentication. The critical difference is in the **security properties** of the token and the validation logic.

### Token Lifecycle

```mermaid
sequenceDiagram
    participant C as Client
    participant A as API
    participant DB as PostgreSQL

    C->>A: POST /auth/login {email, password}
    A->>DB: SELECT user WHERE email = ?
    DB-->>A: User row (with password_hash)
    A->>A: Verify password against hash
    A->>A: Sign JWT with claims {sub, role, exp}
    A-->>C: 200 {token: "eyJ..."}

    Note over C,A: Subsequent requests

    C->>A: GET /notes (Authorization: Bearer eyJ...)
    A->>A: Validate JWT signature & expiry
    A->>A: Extract user_id and role from claims
    A->>DB: SELECT notes WHERE owner_id = ?
    DB-->>A: Note rows
    A-->>C: 200 [{id, title, content, ...}]
```

### v1 vs v2 Auth Differences

| Property | v1 (Vulnerable) | v2 (Secure) |
|---|---|---|
| Password hash | SHA-256 (unsalted) | Argon2id (salted, memory-hard) |
| JWT secret | Hardcoded `"secret"` | Random 256-bit from env var |
| JWT algorithm | HS256 (no `alg` restriction on verify) | HS256 (explicit algorithm whitelist) |
| JWT expiry | 24 hours | 1 hour (configurable) |
| JWT claims | `{sub, role}` — role in token | `{sub}` — role looked up from DB |
| Login throttle | None | Rate-limited per IP |
| User enumeration | Different error for "no user" vs "wrong password" | Generic "invalid credentials" |

## Two-Version Strategy

Both crates implement the **identical API contract** defined in [docs/03-api-spec/openapi.yaml](03-api-spec/openapi.yaml). For any legitimate request (valid auth, valid input, proper authorization), both versions return the same response shape and status code.

The differences are exclusively in:

1. **Security properties** — how auth is implemented, how inputs are validated, how access is checked
2. **Error messages** — v1 leaks internal details; v2 returns generic errors
3. **Middleware** — v1 lacks rate limiting, body limits, timeouts, and security headers
4. **Side effects** — v2 writes audit log entries; v1 does not

This strategy enables the exploit matrix: run the same attack script against both ports and compare outcomes.

```
cargo run -p api-vulnerable   # http://127.0.0.1:8080  (v1)
cargo run -p api-secure       # http://127.0.0.1:8081  (v2)
```
