# F11 — Audit Logging Fix

| Field | Value |
|-------|-------|
| **ID** | F11 |
| **Title** | Audit Logging & Monitoring Fix |
| **Fixes** | [V11 — Insufficient Logging & Monitoring](../05-vulnerabilities/V11-insufficient-logging.md) |

## Changes Required

| File | Function / Area |
|------|----------------|
| `crates/common/src/audit.rs` (new) | `AuditLogger` — helper for writing to `audit_log` table |
| `crates/api-secure/src/handlers/auth.rs` | `login`, `register` — add audit log entries |
| `crates/api-secure/src/handlers/notes.rs` | `create_note`, `delete_note` — add audit log entries |
| `crates/api-secure/src/handlers/shares.rs` | `create_share`, `delete_share` — add audit log entries |
| `crates/api-secure/src/handlers/admin.rs` | `change_role`, `delete_user`, etc. — add audit log entries |
| `migrations/0001_init.sql` | `audit_log` table (already exists in schema) |

## Fixed Code Pattern (Rust)

### Audit Log Table (Reference)

```sql
-- Already in migrations/0001_init.sql
CREATE TABLE audit_log (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id    UUID,                           -- NULL for unauthenticated actions
    action      VARCHAR(100) NOT NULL,          -- e.g., "login.success", "note.delete"
    target_type VARCHAR(50),                    -- e.g., "user", "note", "share"
    target_id   UUID,                           -- ID of the affected resource
    detail      JSONB DEFAULT '{}',             -- additional context
    ip_address  VARCHAR(45),                    -- client IP
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_log_actor ON audit_log(actor_id);
CREATE INDEX idx_audit_log_action ON audit_log(action);
CREATE INDEX idx_audit_log_created ON audit_log(created_at);
```

### Audit Helper (`crates/common/src/audit.rs`)

```rust
use sqlx::PgPool;
use uuid::Uuid;

/// Predefined audit actions for consistency.
pub mod actions {
    pub const LOGIN_SUCCESS: &str = "login.success";
    pub const LOGIN_FAILURE: &str = "login.failure";
    pub const REGISTER: &str = "user.register";
    pub const ROLE_CHANGE: &str = "user.role_change";
    pub const NOTE_CREATE: &str = "note.create";
    pub const NOTE_UPDATE: &str = "note.update";
    pub const NOTE_DELETE: &str = "note.delete";
    pub const SHARE_CREATE: &str = "share.create";
    pub const SHARE_DELETE: &str = "share.delete";
    pub const ADMIN_DELETE_USER: &str = "admin.delete_user";
    pub const ADMIN_LIST_USERS: &str = "admin.list_users";
}

/// Write an audit log entry to the database.
///
/// This function intentionally does NOT return errors to the caller —
/// a logging failure must not break the business operation.
pub async fn audit_log(
    pool: &PgPool,
    actor_id: Option<Uuid>,
    action: &str,
    target_type: Option<&str>,
    target_id: Option<Uuid>,
    detail: serde_json::Value,
    ip_address: Option<&str>,
) {
    let result = sqlx::query!(
        r#"INSERT INTO audit_log (actor_id, action, target_type, target_id, detail, ip_address)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
        actor_id,
        action,
        target_type,
        target_id,
        detail,
        ip_address,
    )
    .execute(pool)
    .await;

    if let Err(e) = result {
        // Log the failure via tracing — never silently swallow
        tracing::error!(
            action = action,
            error = %e,
            "Failed to write audit log entry"
        );
    }
}
```

### Usage in Handlers

#### Login (success & failure)

```rust
use common::audit::{self, actions};
use serde_json::json;

pub async fn login(
    State(pool): State<PgPool>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let ip = addr.ip().to_string();

    let user = sqlx::query_as!(User, "SELECT * FROM users WHERE email = $1", req.email)
        .fetch_optional(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let Some(user) = user else {
        // ── Failed login: unknown email ──
        audit::audit_log(
            &pool, None, actions::LOGIN_FAILURE,
            Some("user"), None,
            json!({ "email": req.email, "reason": "unknown_email" }),
            Some(&ip),
        ).await;
        return Err(AppError::Unauthorized);
    };

    if !verify_password(&req.password, &user.password_hash)? {
        // ── Failed login: wrong password ──
        audit::audit_log(
            &pool, Some(user.id), actions::LOGIN_FAILURE,
            Some("user"), Some(user.id),
            json!({ "reason": "wrong_password" }),
            Some(&ip),
        ).await;
        return Err(AppError::Unauthorized);
    }

    // ── Successful login ──
    audit::audit_log(
        &pool, Some(user.id), actions::LOGIN_SUCCESS,
        Some("user"), Some(user.id),
        json!({}),
        Some(&ip),
    ).await;

    let token = create_jwt(&user)?;
    Ok(Json(LoginResponse { token }))
}
```

#### Note Deletion

```rust
pub async fn delete_note(
    State(pool): State<PgPool>,
    claims: Claims,
    Path(note_id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let result = sqlx::query!(
        "DELETE FROM notes WHERE id = $1 AND owner_id = $2",
        note_id, claims.sub,
    )
    .execute(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    audit::audit_log(
        &pool, Some(claims.sub), actions::NOTE_DELETE,
        Some("note"), Some(note_id),
        json!({}),
        None,
    ).await;

    Ok(StatusCode::NO_CONTENT)
}
```

#### Role Change (Admin)

```rust
pub async fn change_role(
    State(pool): State<PgPool>,
    claims: Claims,  // must be admin (checked by RequireAdmin extractor)
    Path(user_id): Path<Uuid>,
    Json(req): Json<ChangeRoleRequest>,
) -> Result<Json<UserPublic>, AppError> {
    let user = sqlx::query_as!(
        User,
        "UPDATE users SET role = $1 WHERE id = $2 RETURNING *",
        req.role, user_id,
    )
    .fetch_optional(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .ok_or(AppError::NotFound)?;

    audit::audit_log(
        &pool, Some(claims.sub), actions::ROLE_CHANGE,
        Some("user"), Some(user_id),
        json!({ "new_role": req.role }),
        None,
    ).await;

    Ok(Json(UserPublic::from(user)))
}
```

## Verification

| Check | Expected |
|-------|----------|
| **Exploit `V11-no-logging`** | Must flip to **BLOCKED** — after 10 failed logins, `SELECT * FROM audit_log WHERE action = 'login.failure'` returns 10 rows |
| **Functional test `test_audit_login_success`** | Must **PASS** — successful login creates an audit entry with `action = 'login.success'` |
| **Functional test `test_audit_login_failure`** | Must **PASS** — failed login creates an audit entry with `action = 'login.failure'` |
| **Functional test `test_audit_note_delete`** | Must **PASS** — deleting a note creates an audit entry with `action = 'note.delete'` and the correct `target_id` |
| **Functional test `test_audit_role_change`** | Must **PASS** — changing a user's role creates an audit entry with `action = 'user.role_change'` and `detail` containing the new role |
| **Functional test `test_audit_does_not_break_operations`** | Must **PASS** — even if audit_log table is unavailable, business operations still succeed (logging failure is non-fatal) |
