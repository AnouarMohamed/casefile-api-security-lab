# F09 — Improper Inventory Management Fix

| Field | Value |
|-------|-------|
| **ID** | F09 |
| **Title** | Improper Inventory Management Fix |
| **Fixes** | [V09 — Improper Inventory Management](../05-vulnerabilities/V09-improper-inventory.md) |

## Changes Required

| File | Function / Area |
|------|----------------|
| `crates/api-secure/src/main.rs` | Router — remove all `/v0` route registrations |
| `crates/api-secure/src/routes.rs` | Remove `v0_routes()` function entirely |
| `tests/integration/test_v0_removed.rs` (new) | Integration test proving `/v0/*` returns 404 |

## Fixed Code Pattern (Rust)

### Remove `/v0` Routes

The fix is deletion: the secure API simply does **not register** any `/v0` routes.

```rust
// crates/api-secure/src/main.rs

use axum::Router;

pub fn app(pool: PgPool) -> Router {
    Router::new()
        // Only the current, secured API version is exposed
        .nest("/api/v1", v1_routes())
        // ❌ NO .nest("/v0", ...) — removed entirely
        // ❌ NO .nest("/api/v0", ...) — removed entirely
        .with_state(pool)
}

// The v0_routes() function and its module are deleted from the codebase.
// Any v0-specific handlers (e.g., the unauthenticated notes dump) are deleted.
```

### Integration Test Verifying Removal

```rust
// tests/integration/test_v0_removed.rs

use axum::http::StatusCode;
use axum_test::TestServer;

#[tokio::test]
async fn test_v0_routes_return_404() {
    let app = create_test_app().await;
    let server = TestServer::new(app).unwrap();

    // All known v0 endpoints must be gone
    let v0_paths = vec![
        "/v0/notes",
        "/v0/notes/1",
        "/api/v0/notes",
        "/api/v0/notes/1",
        "/v0/users",
        "/api/v0/users",
    ];

    for path in v0_paths {
        let resp = server.get(path).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::NOT_FOUND,
            "Expected 404 for deprecated path {path}, got {}",
            resp.status_code()
        );
    }
}

#[tokio::test]
async fn test_v1_routes_still_accessible() {
    let app = create_test_app().await;
    let server = TestServer::new(app).unwrap();

    // v1 health check or notes endpoint should NOT be 404
    let resp = server
        .get("/api/v1/notes")
        .add_header("Authorization", "Bearer <valid_token>")
        .await;

    // Should be 200 or 401 (if no auth), but NOT 404
    assert_ne!(
        resp.status_code(),
        StatusCode::NOT_FOUND,
        "/api/v1/notes should exist"
    );
}
```

## Verification

| Check | Expected |
|-------|----------|
| **Exploit `V09-legacy-endpoint`** | Must flip to **BLOCKED** — `GET /v0/notes` returns `404 Not Found` |
| **Exploit `V09-unauthenticated-dump`** | Must flip to **BLOCKED** — no unauthenticated endpoint returns note data |
| **Test `test_v0_routes_return_404`** | Must **PASS** — all v0 paths return 404 |
| **Test `test_v1_routes_still_accessible`** | Must **PASS** — current API version is unaffected |
| **Functional test `test_list_notes_authenticated`** | Must still **PASS** — `/api/v1/notes` works for authenticated users |
