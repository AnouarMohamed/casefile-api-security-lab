# Dependency Inventory

All workspace dependencies, their versions, and justifications.

| Crate | Version | Used By | Purpose |
|-------|---------|---------|---------|
| `axum` | 0.8 (macros) | api-vulnerable, api-secure | Async web framework built on tower/hyper |
| `tokio` | 1 (full) | api-vulnerable, api-secure | Async runtime |
| `serde` | 1 (derive) | all | Serialization / deserialization |
| `serde_json` | 1 | all | JSON support |
| `sqlx` | 0.8 (runtime-tokio, tls-rustls, postgres, uuid, chrono) | all | Async PostgreSQL driver with compile-time query checks |
| `jsonwebtoken` | 9 | api-vulnerable, api-secure | JWT encoding / decoding |
| `argon2` | 0.5 | api-secure | Secure password hashing (PHC winner) |
| `sha2` | 0.10 | api-vulnerable | Deliberately weak password hashing for v1 |
| `reqwest` | 0.12 (rustls-tls, json) | api-vulnerable, api-secure | HTTP client for note import (SSRF demo surface) |
| `uuid` | 1 (v4, serde) | all | UUID generation and serialization |
| `chrono` | 0.4 (serde) | all | Timestamp handling |
| `tower` | 0.5 (timeout, limit) | api-vulnerable, api-secure | Middleware framework (rate limiting, timeouts) |
| `tower-http` | 0.6 (cors, trace, set-header, limit) | api-vulnerable, api-secure | HTTP-specific middleware (CORS, tracing, body limits) |
| `tracing` | 0.1 | api-vulnerable, api-secure | Structured logging facade |
| `tracing-subscriber` | 0.3 (env-filter, json) | api-vulnerable, api-secure | Log output formatting and filtering |
| `dotenvy` | 0.15 | api-vulnerable, api-secure | `.env` file loading |
| `thiserror` | 2 | all | Ergonomic error type derivation |
| `validator` | 0.19 (derive) | common, api-secure | Input validation (v2 only uses it in handlers) |

## Security-Relevant Notes

- **`sha2`** is used *only* in `api-vulnerable` to demonstrate the weakness of
  unsalted fast hashing. The secure API uses `argon2` exclusively.
- **`reqwest`** is the HTTP client used by the "import note from URL" feature.
  In v1 it has no URL allowlist (SSRF). In v2 it validates against a strict
  allowlist.
- **`validator`** is a workspace dependency but only actively enforced in
  `api-secure` handlers. `api-vulnerable` deliberately skips validation.
