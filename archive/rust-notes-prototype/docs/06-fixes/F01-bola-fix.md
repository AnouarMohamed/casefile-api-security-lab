# F01 — BOLA Fix (Broken Object Level Authorization)

## ID
F01

## Title
Enforce Object-Level Authorization on All Note Endpoints

## Fixes
[V01 — Broken Object Level Authorization](../05-vulnerabilities/V01-bola.md)

## Changes Required

| File | Function / Handler | Change |
|---|---|---|
| `crates/api-secure/src/handlers/notes.rs` | `get_note()` | Add `WHERE (owner_id = $1 OR EXISTS (SELECT 1 FROM shares …))` |
| `crates/api-secure/src/handlers/notes.rs` | `list_notes()` | Scope listing to owned + shared notes only |
| `crates/api-secure/src/handlers/notes.rs` | `update_note()` | Require `owner_id = $1` (shared users cannot edit) |
| `crates/api-secure/src/handlers/notes.rs` | `delete_note()` | Require `owner_id = $1` (shared users cannot delete) |

## Fixed Code Pattern (Rust)

### Read access — owner OR share recipient

```rust
/// GET /notes/:id — returns the note only if the caller owns it or has a share.
async fn get_note(
    State(pool): State<PgPool>,
    claims: Claims,
    Path(note_id): Path<Uuid>,
) -> Result<Json<NoteResponse>, AppError> {
    let note = sqlx::query_as!(
        Note,
        r#"
        SELECT n.*
          FROM notes n
         WHERE n.id = $1
           AND (
                 n.owner_id = $2
                 OR EXISTS (
                     SELECT 1 FROM shares s
                      WHERE s.note_id = n.id
                        AND s.user_id = $2
                 )
               )
        "#,
        note_id,
        claims.sub,  // authenticated user's UUID
    )
    .fetch_optional(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .ok_or(AppError::NotFound)?;

    Ok(Json(NoteResponse::from(note)))
}
```

### List access — only own + shared notes

```rust
/// GET /notes — returns only notes the caller owns or has been shared.
async fn list_notes(
    State(pool): State<PgPool>,
    claims: Claims,
    Query(params): Query<PaginationParams>,
) -> Result<Json<PaginatedResponse<NoteResponse>>, AppError> {
    let per_page = params.per_page.unwrap_or(20).min(100) as i64;
    let page = params.page.unwrap_or(1).max(1) as i64;
    let offset = (page - 1) * per_page;

    let notes = sqlx::query_as!(
        Note,
        r#"
        SELECT n.*
          FROM notes n
         WHERE n.owner_id = $1
            OR EXISTS (
                SELECT 1 FROM shares s
                 WHERE s.note_id = n.id AND s.user_id = $1
            )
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

### Write / delete — owner only

```rust
/// PUT /notes/:id — only the owner may update.
async fn update_note(
    State(pool): State<PgPool>,
    claims: Claims,
    Path(note_id): Path<Uuid>,
    Json(body): Json<NoteUpdateRequest>,
) -> Result<Json<NoteResponse>, AppError> {
    let note = sqlx::query_as!(
        Note,
        r#"
        UPDATE notes
           SET title   = COALESCE($1, title),
               content = COALESCE($2, content),
               updated_at = now()
         WHERE id = $3
           AND owner_id = $4
        RETURNING *
        "#,
        body.title,
        body.content,
        note_id,
        claims.sub,
    )
    .fetch_optional(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .ok_or(AppError::NotFound)?;

    Ok(Json(NoteResponse::from(note)))
}

/// DELETE /notes/:id — only the owner may delete.
async fn delete_note(
    State(pool): State<PgPool>,
    claims: Claims,
    Path(note_id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let result = sqlx::query!(
        "DELETE FROM notes WHERE id = $1 AND owner_id = $2",
        note_id,
        claims.sub,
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

## Verification

| Check | Expected Result |
|---|---|
| **Exploit `exploit_v01_bola`** | Must flip from ✅ EXPLOITED → 🚫 BLOCKED (HTTP 404 returned for another user's note) |
| **Functional test `test_owner_reads_own_note`** | Must still pass — owners can read their own notes |
| **Functional test `test_shared_user_reads_note`** | Must still pass — share recipients can read shared notes |
| **Functional test `test_shared_user_cannot_edit`** | Must pass — share recipients get 404 on PUT |
| **Functional test `test_shared_user_cannot_delete`** | Must pass — share recipients get 404 on DELETE |
