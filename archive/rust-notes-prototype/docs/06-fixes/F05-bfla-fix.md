# F05 — BFLA Fix (Broken Function Level Authorization)

## ID
F05

## Title
Add Admin Role Check Middleware / Extractor

## Fixes
[V05 — Broken Function Level Authorization](../05-vulnerabilities/V05-bfla.md)

## Changes Required

| File | Function / Area | Change |
|---|---|---|
| `crates/api-secure/src/auth.rs` | `RequireAdmin` extractor | New extractor that verifies `claims.role == "admin"` |
| `crates/api-secure/src/handlers/admin.rs` | All admin handlers | Use `RequireAdmin` instead of plain `Claims` |
| `crates/api-secure/src/main.rs` | Admin routes | Apply the extractor to `/admin/*` routes |

## Fixed Code Pattern (Rust)

### RequireAdmin extractor

```rust
// crates/api-secure/src/auth.rs

use axum::{
    async_trait,
    extract::FromRequestParts,
    http::request::Parts,
};

/// JWT claims with role information.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: Uuid,       // user id
    pub email: String,
    pub role: String,    // "admin" or "user"
    pub exp: usize,
}

/// Extractor that requires the caller to be an admin.
/// Use this instead of `Claims` on any admin-only handler.
pub struct RequireAdmin(pub Claims);

#[async_trait]
impl<S> FromRequestParts<S> for RequireAdmin
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // First, extract and validate the JWT claims
        let claims = Claims::from_request_parts(parts, state).await?;

        // Then, check that the role is "admin"
        if claims.role != "admin" {
            return Err(AppError::Forbidden);
        }

        Ok(RequireAdmin(claims))
    }
}
```

### Admin handler using RequireAdmin

```rust
// crates/api-secure/src/handlers/admin.rs

/// GET /admin/users — list all users (admin only).
async fn list_all_users(
    State(pool): State<PgPool>,
    RequireAdmin(claims): RequireAdmin,  // ← rejects non-admin with 403
) -> Result<Json<Vec<UserPublic>>, AppError> {
    let users = sqlx::query_as!(User, "SELECT * FROM users ORDER BY created_at")
        .fetch_all(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(users.into_iter().map(UserPublic::from).collect()))
}

/// PUT /admin/users/:id/role — change a user's role (admin only).
async fn change_user_role(
    State(pool): State<PgPool>,
    RequireAdmin(claims): RequireAdmin,  // ← rejects non-admin with 403
    Path(user_id): Path<Uuid>,
    Json(body): Json<ChangeRoleRequest>,
) -> Result<Json<UserPublic>, AppError> {
    let valid_roles = ["admin", "user"];
    if !valid_roles.contains(&body.role.as_str()) {
        return Err(AppError::BadRequest("Invalid role".into()));
    }

    let user = sqlx::query_as!(
        User,
        "UPDATE users SET role = $1 WHERE id = $2 RETURNING *",
        body.role,
        user_id,
    )
    .fetch_optional(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .ok_or(AppError::NotFound)?;

    Ok(Json(UserPublic::from(user)))
}
```

### Route registration

```rust
// crates/api-secure/src/main.rs

let admin_routes = Router::new()
    .route("/admin/users", get(list_all_users))
    .route("/admin/users/:id/role", put(change_user_role));
// No additional middleware needed — RequireAdmin extractor handles it per-handler.
```

## Verification

| Check | Expected Result |
|---|---|
| **Exploit `exploit_v05_bfla`** | Must flip from ✅ EXPLOITED → 🚫 BLOCKED (non-admin gets HTTP 403) |
| **Regular user calls GET /admin/users** | HTTP 403 Forbidden |
| **Regular user calls PUT /admin/users/:id/role** | HTTP 403 Forbidden |
| **Admin calls GET /admin/users** | HTTP 200 with user list |
| **Admin calls PUT /admin/users/:id/role** | HTTP 200, role updated |
| **Functional test `test_admin_list_users`** | Must still pass — admin can list users |
| **Functional test `test_admin_change_role`** | Must still pass — admin can change roles |
