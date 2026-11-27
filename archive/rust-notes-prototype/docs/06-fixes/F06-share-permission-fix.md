# F06 — Share Permission Fix

## ID
F06

## Title
Restrict Note Sharing to Note Owner Only

## Fixes
[V06 — Share Permission Bypass](../05-vulnerabilities/V06-share-permission.md)

## Changes Required

| File | Function / Area | Change |
|---|---|---|
| `crates/api-secure/src/handlers/shares.rs` | `create_share()` | Verify caller is the note owner before creating share |

## Fixed Code Pattern (Rust)

### Fixed share handler — owner check before creating share

```rust
/// POST /notes/:id/shares — only the note owner can share.
async fn create_share(
    State(pool): State<PgPool>,
    claims: Claims,
    Path(note_id): Path<Uuid>,
    Json(body): Json<ShareRequest>,
) -> Result<(StatusCode, Json<Share>), AppError> {
    // Step 1: Verify the caller owns this note
    let note = sqlx::query_as!(
        Note,
        "SELECT * FROM notes WHERE id = $1 AND owner_id = $2",
        note_id,
        claims.sub,
    )
    .fetch_optional(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .ok_or(AppError::NotFound)?;  // 404 if not owner (or note doesn't exist)

    // Step 2: Ensure the target user exists
    let target_exists = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)",
        body.user_id,
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .unwrap_or(false);

    if !target_exists {
        return Err(AppError::BadRequest("Target user not found".into()));
    }

    // Step 3: Prevent sharing with self
    if body.user_id == claims.sub {
        return Err(AppError::BadRequest("Cannot share a note with yourself".into()));
    }

    // Step 4: Create the share (ignore conflict if already shared)
    let share = sqlx::query_as!(
        Share,
        r#"
        INSERT INTO shares (note_id, user_id, permission)
        VALUES ($1, $2, $3)
        ON CONFLICT (note_id, user_id) DO UPDATE SET permission = $3
        RETURNING *
        "#,
        note_id,
        body.user_id,
        body.permission.unwrap_or_else(|| "read".to_string()),
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok((StatusCode::CREATED, Json(share)))
}

/// DELETE /notes/:id/shares/:user_id — only the note owner can revoke.
async fn delete_share(
    State(pool): State<PgPool>,
    claims: Claims,
    Path((note_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, AppError> {
    // Verify ownership first
    let _note = sqlx::query_as!(
        Note,
        "SELECT * FROM notes WHERE id = $1 AND owner_id = $2",
        note_id,
        claims.sub,
    )
    .fetch_optional(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .ok_or(AppError::NotFound)?;

    let result = sqlx::query!(
        "DELETE FROM shares WHERE note_id = $1 AND user_id = $2",
        note_id,
        user_id,
    )
    .execute(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(StatusCode::NO_CONTENT)
}
```

### Key difference from vulnerable version

```rust
// ❌ VULNERABLE: no ownership check — any authenticated user can share any note
async fn create_share_vulnerable(
    claims: Claims,
    Path(note_id): Path<Uuid>,
    Json(body): Json<ShareRequest>,
) -> Result<…> {
    // Jumps straight to INSERT — no owner_id check!
    sqlx::query!("INSERT INTO shares (note_id, user_id, permission) VALUES ($1, $2, $3)",
        note_id, body.user_id, body.permission);
}

// ✅ FIXED: ownership verified before any mutation
async fn create_share_fixed(
    claims: Claims,
    Path(note_id): Path<Uuid>,
    Json(body): Json<ShareRequest>,
) -> Result<…> {
    // First: verify caller owns the note
    sqlx::query!("SELECT * FROM notes WHERE id = $1 AND owner_id = $2",
        note_id, claims.sub)
        .fetch_optional(&pool).await?
        .ok_or(AppError::NotFound)?;
    // Then: create share
    sqlx::query!("INSERT INTO shares …", note_id, body.user_id, body.permission);
}
```

## Verification

| Check | Expected Result |
|---|---|
| **Exploit `exploit_v06_share_permission`** | Must flip from ✅ EXPLOITED → 🚫 BLOCKED (non-owner gets HTTP 404) |
| **Non-owner tries POST /notes/:id/shares** | HTTP 404 — note not found (for non-owner) |
| **Owner shares note with another user** | HTTP 201 — share created |
| **Owner revokes share** | HTTP 204 — share deleted |
| **Functional test `test_owner_shares_note`** | Must still pass — owners can share their notes |
| **Functional test `test_shared_user_reads_note`** | Must still pass — shared users can read |
