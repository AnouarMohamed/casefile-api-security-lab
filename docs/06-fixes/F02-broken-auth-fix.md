# F02 — Broken Authentication Fix

## ID
F02

## Title
Harden JWT Authentication and Login Security

## Fixes
[V02 — Broken Authentication](../05-vulnerabilities/V02-broken-auth.md)

## Changes Required

| File | Function / Area | Change |
|---|---|---|
| `crates/api-secure/src/auth.rs` | JWT validation | Enforce `alg: HS256`, reject all other algorithms |
| `crates/api-secure/src/auth.rs` | `decode_token()` | Use strong random `JWT_SECRET` (≥256 bits) |
| `crates/api-secure/src/handlers/auth.rs` | `login()` | Generic error message for both wrong email and wrong password |
| `crates/api-secure/src/handlers/auth.rs` | `login()` | Account lockout after 10 consecutive failures |
| `crates/api-secure/src/main.rs` | Router | Rate limit `/login` to 5 requests/min per IP |

## Fixed Code Pattern (Rust)

### (a) Strong JWT Secret

```rust
// config.rs — loaded at startup
impl Config {
    pub fn from_env() -> Self {
        let jwt_secret = std::env::var("JWT_SECRET")
            .expect("JWT_SECRET must be set");

        // Enforce minimum 256-bit (32-byte) secret
        if jwt_secret.len() < 32 {
            panic!("JWT_SECRET must be at least 32 bytes (256 bits)");
        }

        // …
    }
}
```

### (b) Explicit algorithm validation on decode

```rust
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};

pub fn decode_token(token: &str, secret: &str) -> Result<Claims, AppError> {
    // Explicitly allow ONLY HS256 — rejects none, RS256, etc.
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    // Reject tokens that specify a different algorithm in their header
    validation.algorithms = vec![Algorithm::HS256];

    let token_data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|_| AppError::Unauthorized)?;

    Ok(token_data.claims)
}
```

### (c) Rate limit login — 5 requests/min per IP

```rust
use axum::middleware;
use tower::ServiceBuilder;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::time::{Duration, Instant};
use std::net::IpAddr;

#[derive(Clone)]
struct RateLimitState {
    attempts: Arc<Mutex<HashMap<IpAddr, Vec<Instant>>>>,
}

async fn rate_limit_login(
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    State(rl): State<RateLimitState>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> Result<axum::response::Response, AppError> {
    let ip = addr.ip();
    let mut attempts = rl.attempts.lock().await;
    let window = Duration::from_secs(60);
    let now = Instant::now();

    let entry = attempts.entry(ip).or_insert_with(Vec::new);
    entry.retain(|t| now.duration_since(*t) < window);

    if entry.len() >= 5 {
        return Err(AppError::BadRequest(
            "Too many login attempts. Try again later.".into(),
        ));
    }
    entry.push(now);
    drop(attempts);

    Ok(next.run(request).await)
}

// In router setup:
let login_route = Router::new()
    .route("/login", post(login))
    .layer(middleware::from_fn_with_state(rl_state.clone(), rate_limit_login));
```

### (d) Generic error message — no user enumeration

```rust
async fn login(
    State(pool): State<PgPool>,
    Json(body): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    // Look up user — if not found, return generic error
    let user = sqlx::query_as!(User, "SELECT * FROM users WHERE email = $1", body.email)
        .fetch_optional(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let user = match user {
        Some(u) => u,
        None => return Err(AppError::Unauthorized), // generic "invalid credentials"
    };

    // Check lockout
    if user.failed_login_attempts >= 10 {
        return Err(AppError::BadRequest(
            "Account locked. Contact an administrator.".into(),
        ));
    }

    // Verify password — if wrong, return same generic error
    if !verify_password(&body.password, &user.password_hash)? {
        // Increment failed attempts
        sqlx::query!(
            "UPDATE users SET failed_login_attempts = failed_login_attempts + 1 WHERE id = $1",
            user.id,
        )
        .execute(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

        return Err(AppError::Unauthorized); // same generic "invalid credentials"
    }

    // Reset failed attempts on success
    sqlx::query!(
        "UPDATE users SET failed_login_attempts = 0 WHERE id = $1",
        user.id,
    )
    .execute(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let token = create_token(&user, secret)?;
    Ok(Json(LoginResponse { token }))
}
```

### (e) Account lockout after 10 failures

Handled in the login handler above. Requires a migration to add the counter:

```sql
-- Add lockout counter to users table
ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0;
```

## Verification

| Check | Expected Result |
|---|---|
| **Exploit `exploit_v02_broken_auth`** | Must flip from ✅ EXPLOITED → 🚫 BLOCKED |
| **Algorithm confusion (alg:none)** | Token rejected, HTTP 401 |
| **Brute-force login** | Blocked after 5 attempts/min (HTTP 400) |
| **User enumeration** | Same error message for wrong email and wrong password |
| **Account lockout** | Account locked after 10 failed attempts |
| **Functional test `test_valid_login`** | Must still pass — legitimate users can log in |
| **Functional test `test_token_auth`** | Must still pass — valid tokens are accepted |
