# ADR-001: Rust + Axum as the API Framework

## Status

Accepted

## Context

The security lab needs a web framework to build two versions of a REST API (one
deliberately vulnerable, one hardened). The framework must be approachable
enough for learners yet powerful enough to demonstrate real-world patterns.

## Decision

Use **Rust** with the **Axum** web framework.

### Rationale

- **Type safety** — Rust's type system prevents entire classes of memory bugs,
  letting the lab focus on *application-level* vulnerabilities (auth, authz,
  injection, SSRF) rather than language-level ones.
- **Axum 0.8** — Built on `tower` and `hyper`, Axum provides composable
  middleware, extractors, and a clean async model. Middleware differences
  between v1 and v2 are easy to isolate.
- **Performance** — Low overhead lets us run both APIs and Postgres on a single
  laptop without resource contention.
- **Ecosystem** — `sqlx` (compile-time SQL checks), `jsonwebtoken`, `argon2`,
  and `tower-http` are mature and well-documented.

## Consequences

- Contributors need Rust experience or willingness to learn.
- Compile times are longer than interpreted languages; mitigated by the Nix
  dev shell caching and incremental builds.
