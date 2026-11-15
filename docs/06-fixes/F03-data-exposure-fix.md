# F03 — Excessive Data Exposure Fix

## ID
F03

## Title
Restrict Serialized Fields and Input Fields on User Endpoints

## Fixes
[V03 — Excessive Data Exposure](../05-vulnerabilities/V03-data-exposure.md)

## Changes Required

| File | Function / Area | Change |
|---|---|---|
| `crates/common/src/dto.rs` | `UserPublic` | DTO that omits `password_hash` — used in all user-facing responses |
| `crates/api-secure/src/handlers/users.rs` | `get_profile()` | Return `UserPublic` instead of `User` |
| `crates/api-secure/src/handlers/users.rs` | `update_profile()` | Accept only `UpdateProfileRequest { display_name }`, reject unknown fields |
| `crates/api-secure/src/handlers/users.rs` | `list_users()` (admin) | Return `Vec<UserPublic>` |

## Fixed Code Pattern (Rust)

### (a) UserPublic DTO — never serialize password_hash

```rust
// crates/common/src/dto.rs

/// Public-facing user representation — password_hash is NEVER included.
#[derive(Debug, Serialize)]
pub struct UserPublic {
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub created_at: chrono::NaiveDateTime,
}

impl From<User> for UserPublic {
    fn from(u: User) -> Self {
        Self {
            id: u.id,
            email: u.email,
            display_name: u.display_name,
            role: u.role,
            created_at: u.created_at,
        }
    }
}
```

### Handler returning UserPublic

```rust
/// GET /users/me
async fn get_profile(
    State(pool): State<PgPool>,
    claims: Claims,
) -> Result<Json<UserPublic>, AppError> {
    let user = sqlx::query_as!(User, "SELECT * FROM users WHERE id = $1", claims.sub)
        .fetch_one(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    // Convert to UserPublic — password_hash is dropped
    Ok(Json(UserPublic::from(user)))
}
```

### (b) Strict input — only allow display_name in profile updates

```rust
// crates/common/src/dto.rs

/// Only `display_name` is accepted for profile updates.
/// serde(deny_unknown_fields) rejects any extra keys (e.g. role, email).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileRequest {
    pub display_name: String,
}
```

### Handler using strict DTO

```rust
/// PATCH /users/me — only display_name can be changed.
async fn update_profile(
    State(pool): State<PgPool>,
    claims: Claims,
    Json(body): Json<UpdateProfileRequest>,
) -> Result<Json<UserPublic>, AppError> {
    let user = sqlx::query_as!(
        User,
        r#"
        UPDATE users
           SET display_name = $1
         WHERE id = $2
        RETURNING *
        "#,
        body.display_name,
        claims.sub,
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(UserPublic::from(user)))
}
```

## Verification

| Check | Expected Result |
|---|---|
| **Exploit `exploit_v03_data_exposure`** | Must flip from ✅ EXPLOITED → 🚫 BLOCKED |
| **GET /users/me response** | Must NOT contain `password_hash` field |
| **PATCH /users/me with `{ "role": "admin" }`** | Must return HTTP 422 (unknown field rejected) |
| **PATCH /users/me with `{ "display_name": "New Name" }`** | Must succeed — functional test passes |
| **Functional test `test_get_profile`** | Must still pass |
| **Functional test `test_update_display_name`** | Must still pass |
