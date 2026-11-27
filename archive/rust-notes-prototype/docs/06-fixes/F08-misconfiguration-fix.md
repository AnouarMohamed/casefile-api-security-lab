# F08 — Security Misconfiguration Fix

| Field | Value |
|-------|-------|
| **ID** | F08 |
| **Title** | Security Misconfiguration Fix |
| **Fixes** | [V08 — Security Misconfiguration](../05-vulnerabilities/V08-misconfiguration.md) |

## Changes Required

| File | Function / Area |
|------|----------------|
| `crates/api-secure/src/main.rs` | CORS layer — restrict to explicit origins |
| `crates/api-secure/src/main.rs` | Router — remove `/debug/config` route entirely |
| `crates/api-secure/src/main.rs` | Error middleware — generic messages in production |
| `crates/api-secure/src/middleware/security_headers.rs` (new) | Security headers via tower-http |
| `crates/common/src/error.rs` | `IntoResponse` — hide internal details in production |

## Fixed Code Pattern (Rust)

### (a) Restrict CORS to Explicit Origins

```rust
use tower_http::cors::{CorsLayer, AllowOrigin};
use http::{HeaderValue, Method};

fn cors_layer() -> CorsLayer {
    let allowed_origins = std::env::var("ALLOWED_ORIGINS")
        .unwrap_or_else(|_| "http://localhost:3000".into());

    let origins: Vec<HeaderValue> = allowed_origins
        .split(',')
        .filter_map(|o| o.trim().parse().ok())
        .collect();

    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            http::header::CONTENT_TYPE,
            http::header::AUTHORIZATION,
        ])
        .allow_credentials(false)
        .max_age(std::time::Duration::from_secs(3600))
}
```

### (b) Generic Error Messages in Production

```rust
use std::env;
use axum::response::{IntoResponse, Response};
use axum::http::StatusCode;
use serde_json::json;

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let is_production = env::var("APP_ENV")
            .map(|v| v == "production")
            .unwrap_or(false);

        let (status, message) = match &self {
            AppError::NotFound => (StatusCode::NOT_FOUND, "Not found".to_string()),
            AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()),
            AppError::Forbidden => (StatusCode::FORBIDDEN, "Forbidden".to_string()),
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg.clone()),
            AppError::Conflict(msg) => (StatusCode::CONFLICT, msg.clone()),
            AppError::Validation(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                msg.clone(),
            ),
            AppError::Internal(msg) => {
                // Always log the real error for ops
                tracing::error!("Internal error: {msg}");
                let safe_msg = if is_production {
                    "An internal error occurred".to_string()
                } else {
                    msg.clone()
                };
                (StatusCode::INTERNAL_SERVER_ERROR, safe_msg)
            }
        };

        let body = json!({ "error": message });
        (status, axum::Json(body)).into_response()
    }
}
```

### (c) Remove `/debug/config` Route

```rust
// In api-secure/src/main.rs — the /debug/config route is simply NOT registered.
// The secure router has NO debug routes at all:

let app = Router::new()
    .nest("/api/v1", api_routes())
    // NO .route("/debug/config", ...) — removed entirely
    .layer(cors_layer())
    .layer(security_headers_layer())
    .with_state(pool);
```

### (d) Security Headers via tower-http Middleware

```rust
use axum::http::HeaderName;
use tower_http::set_header::SetResponseHeaderLayer;

fn security_headers_layer() -> tower::util::BoxLayer<
    tower::util::BoxService<
        http::Request<axum::body::Body>,
        http::Response<axum::body::Body>,
        std::convert::Infallible,
    >,
    http::Request<axum::body::Body>,
    http::Response<axum::body::Body>,
    std::convert::Infallible,
> {
    // Alternative: use a custom middleware for cleaner layering
    todo!()
}

// Practical approach — add headers in a middleware function:

use axum::middleware::{self, Next};
use axum::http::{Request, header};
use axum::response::Response;

pub async fn security_headers_middleware(
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        "nosniff".parse().unwrap(),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        "DENY".parse().unwrap(),
    );
    headers.insert(
        HeaderName::from_static("x-xss-protection"),
        "0".parse().unwrap(),
    );
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        "max-age=63072000; includeSubDomains; preload".parse().unwrap(),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        "strict-origin-when-cross-origin".parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; frame-ancestors 'none'".parse().unwrap(),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        "camera=(), microphone=(), geolocation=()".parse().unwrap(),
    );

    response
}

// Register in the router:
// let app = Router::new()
//     .nest("/api/v1", api_routes())
//     .layer(middleware::from_fn(security_headers_middleware))
//     .layer(cors_layer())
//     .with_state(pool);
```

## Verification

| Check | Expected |
|-------|----------|
| **Exploit `V08-cors-wildcard`** | Must flip to **BLOCKED** — `Origin: http://evil.com` gets no `Access-Control-Allow-Origin` header back |
| **Exploit `V08-debug-config`** | Must flip to **BLOCKED** — `GET /debug/config` returns `404 Not Found` |
| **Exploit `V08-stack-trace`** | Must flip to **BLOCKED** — internal errors in production return generic message, no stack trace |
| **Functional test `test_cors_allowed_origin`** | Must still **PASS** — configured origin receives proper CORS headers |
| **Functional test `test_security_headers`** | Must **PASS** — all responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security`, etc. |
