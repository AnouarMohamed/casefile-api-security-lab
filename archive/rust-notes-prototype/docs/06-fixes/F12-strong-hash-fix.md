# F12 — Strong Password Hashing Fix

| Field | Value |
|-------|-------|
| **ID** | F12 |
| **Title** | Strong Password Hashing (Argon2id) Fix |
| **Fixes** | [V12 — Weak Password Storage](../05-vulnerabilities/V12-weak-hash.md) |

## Changes Required

| File | Function / Area |
|------|----------------|
| `crates/api-secure/src/auth/password.rs` (new) | `hash_password()` and `verify_password()` using `argon2` crate |
| `crates/api-secure/src/handlers/auth.rs` | `register` — use `hash_password()` instead of SHA-256 |
| `crates/api-secure/src/handlers/auth.rs` | `login` — use `verify_password()` instead of SHA-256 comparison |
| `crates/api-secure/Cargo.toml` | Dependency: `argon2 = { workspace = true }` (remove `sha2`) |

## Fixed Code Pattern (Rust)

### Password Hashing Module (`crates/api-secure/src/auth/password.rs`)

```rust
use argon2::{
    password_hash::{
        rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
    },
    Algorithm, Argon2, Params, Version,
};

use common::error::AppError;

/// Create an Argon2id hasher with OWASP-recommended parameters.
///
/// Parameters (OWASP 2023 recommendation):
///   - Algorithm: Argon2id (resistant to both side-channel and GPU attacks)
///   - Memory (m): 19456 KiB (19 MiB)
///   - Iterations (t): 2
///   - Parallelism (p): 1
fn argon2_hasher() -> Argon2<'static> {
    let params = Params::new(
        19_456,  // m_cost: 19 MiB memory
        2,       // t_cost: 2 iterations
        1,       // p_cost: 1 parallel lane
        None,    // output length: default (32 bytes)
    )
    .expect("valid Argon2 params");

    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hash a plaintext password using Argon2id.
///
/// Returns a PHC-format string:
/// `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`
pub fn hash_password(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = argon2_hasher();

    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(format!("Password hashing failed: {e}")))?;

    Ok(hash.to_string())
}

/// Verify a plaintext password against a stored Argon2id hash.
///
/// Returns `Ok(true)` if the password matches, `Ok(false)` otherwise.
pub fn verify_password(password: &str, stored_hash: &str) -> Result<bool, AppError> {
    let parsed_hash = PasswordHash::new(stored_hash)
        .map_err(|e| AppError::Internal(format!("Invalid stored hash format: {e}")))?;

    let argon2 = argon2_hasher();

    Ok(argon2
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}
```

### Usage in Registration

```rust
use crate::auth::password::hash_password;

pub async fn register(
    State(pool): State<PgPool>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<UserPublic>), AppError> {
    // ✅ Argon2id hash instead of SHA-256
    let password_hash = hash_password(&req.password)?;

    let user = sqlx::query_as!(
        User,
        r#"INSERT INTO users (id, email, display_name, password_hash, role, created_at)
           VALUES ($1, $2, $3, $4, 'user', NOW())
           RETURNING *"#,
        uuid::Uuid::new_v4(),
        req.email,
        req.display_name,
        password_hash,
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.is_unique_violation() => {
            AppError::Conflict("Email already registered".into())
        }
        _ => AppError::Internal(e.to_string()),
    })?;

    Ok((StatusCode::CREATED, Json(UserPublic::from(user))))
}
```

### Usage in Login

```rust
use crate::auth::password::verify_password;

pub async fn login(
    State(pool): State<PgPool>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let user = sqlx::query_as!(User, "SELECT * FROM users WHERE email = $1", req.email)
        .fetch_optional(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or(AppError::Unauthorized)?;

    // ✅ Argon2id verification instead of SHA-256 comparison
    if !verify_password(&req.password, &user.password_hash)? {
        return Err(AppError::Unauthorized);
    }

    let token = create_jwt(&user)?;
    Ok(Json(LoginResponse { token }))
}
```

### Comparison: Vulnerable vs. Secure

| Aspect | Vulnerable (SHA-256) | Secure (Argon2id) |
|--------|---------------------|-------------------|
| Algorithm | SHA-256 | Argon2id |
| Salt | None | 16-byte random per password |
| Memory cost | N/A | 19 MiB |
| Time cost | ~microseconds | ~100ms (tunable) |
| GPU resistance | None | High (memory-hard) |
| Rainbow tables | Fully vulnerable | Infeasible (unique salt) |
| Output format | `sha256$<hex>` | PHC string `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>` |

## Verification

| Check | Expected |
|-------|----------|
| **Exploit `V12-rainbow-crack`** | Must flip to **BLOCKED** — password hashes in DB start with `$argon2id$`, not `sha256$`; rainbow tables are useless |
| **Exploit `V12-hash-comparison`** | Must flip to **BLOCKED** — two users with the same password have different hashes (unique salts) |
| **Functional test `test_register_stores_argon2_hash`** | Must **PASS** — after registration, `password_hash` column starts with `$argon2id$` |
| **Functional test `test_login_correct_password`** | Must still **PASS** — user can log in with the correct password |
| **Functional test `test_login_wrong_password`** | Must still **PASS** — wrong password returns 401 |
| **Functional test `test_password_hash_uniqueness`** | Must **PASS** — hashing the same password twice produces different hashes |
