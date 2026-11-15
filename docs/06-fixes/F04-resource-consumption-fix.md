# F04 — Unrestricted Resource Consumption Fix

## ID
F04

## Title
Enforce Pagination Limits, Body Size Limits, and Global Rate Limiting

## Fixes
[V04 — Unrestricted Resource Consumption](../05-vulnerabilities/V04-resource-consumption.md)

## Changes Required

| File | Function / Area | Change |
|---|---|---|
| `crates/api-secure/src/handlers/notes.rs` | `list_notes()` | Cap `per_page` at 100, default to 20 |
| `crates/api-secure/src/main.rs` | Router layers | Add `tower_http::limit::RequestBodyLimitLayer(1MB)` |
| `crates/api-secure/src/main.rs` | Router layers | Add global rate limiter |

## Fixed Code Pattern (Rust)

### (a) Pagination cap — per_page ≤ 100, default 20

```rust
// crates/common/src/dto.rs
#[derive(Debug, Deserialize)]
pub struct PaginationParams {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

impl PaginationParams {
    /// Returns validated (page, per_page) with safe defaults and caps.
    pub fn validated(&self) -> (i64, i64) {
        let per_page = self.per_page
            .unwrap_or(20)    // default: 20
            .min(100)          // cap: 100
            .max(1) as i64;   // minimum: 1
        let page = self.page
            .unwrap_or(1)
            .max(1) as i64;
        (page, per_page)
    }
}
```

```rust
// In handler
async fn list_notes(
    State(pool): State<PgPool>,
    claims: Claims,
    Query(params): Query<PaginationParams>,
) -> Result<Json<PaginatedResponse<NoteResponse>>, AppError> {
    let (page, per_page) = params.validated();
    let offset = (page - 1) * per_page;

    let notes = sqlx::query_as!(
        Note,
        r#"
        SELECT n.*
          FROM notes n
         WHERE n.owner_id = $1
            OR EXISTS (SELECT 1 FROM shares s WHERE s.note_id = n.id AND s.user_id = $1)
         ORDER BY n.created_at DESC
         LIMIT $2 OFFSET $3
        "#,
        claims.sub,
        per_page,
        offset,
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(PaginatedResponse {
        data: notes.into_iter().map(NoteResponse::from).collect(),
        page: page as u32,
        per_page: per_page as u32,
    }))
}
```

### (b) Request body size limit — 1 MB via tower-http

```rust
use tower_http::limit::RequestBodyLimitLayer;

// In main.rs router setup
let app = Router::new()
    .merge(api_routes)
    // … other layers …
    .layer(RequestBodyLimitLayer::new(1024 * 1024)); // 1 MB
```

### (c) Global rate limiter

```rust
use axum::middleware;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::time::{Duration, Instant};
use std::net::IpAddr;

#[derive(Clone)]
pub struct GlobalRateLimiter {
    /// Max requests per window per IP
    max_requests: usize,
    window: Duration,
    state: Arc<Mutex<HashMap<IpAddr, Vec<Instant>>>>,
}

impl GlobalRateLimiter {
    pub fn new(max_requests: usize, window_secs: u64) -> Self {
        Self {
            max_requests,
            window: Duration::from_secs(window_secs),
            state: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

async fn global_rate_limit(
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    State(limiter): State<GlobalRateLimiter>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> Result<axum::response::Response, AppError> {
    let ip = addr.ip();
    let now = Instant::now();
    let mut state = limiter.state.lock().await;

    let entry = state.entry(ip).or_insert_with(Vec::new);
    entry.retain(|t| now.duration_since(*t) < limiter.window);

    if entry.len() >= limiter.max_requests {
        return Err(AppError::BadRequest("Rate limit exceeded".into()));
    }

    entry.push(now);
    drop(state);

    Ok(next.run(request).await)
}

// In main.rs — 100 requests per minute per IP
let global_rl = GlobalRateLimiter::new(100, 60);
let app = Router::new()
    .merge(api_routes)
    .layer(middleware::from_fn_with_state(global_rl, global_rate_limit))
    .layer(RequestBodyLimitLayer::new(1024 * 1024));
```

## Verification

| Check | Expected Result |
|---|---|
| **Exploit `exploit_v04_resource_consumption`** | Must flip from ✅ EXPLOITED → 🚫 BLOCKED |
| **GET /notes?per_page=999999** | `per_page` clamped to 100, returns at most 100 items |
| **POST with >1 MB body** | HTTP 413 Payload Too Large |
| **Rapid-fire requests** | HTTP 400 after 100 requests/min from same IP |
| **Functional test `test_list_notes_paginated`** | Must still pass — normal pagination works |
| **Functional test `test_create_note`** | Must still pass — normal-size requests accepted |
