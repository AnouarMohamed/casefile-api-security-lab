# V01 — BOLA / IDOR on Notes

## Metadata

| Field              | Value                                        |
|--------------------|----------------------------------------------|
| **ID**             | V01                                          |
| **Title**          | Broken Object Level Authorization (BOLA/IDOR) on Notes |
| **OWASP Mapping**  | API1:2023 — Broken Object Level Authorization |
| **Affected Endpoint(s)** | `GET /notes/{id}`, `PUT /notes/{id}`, `DELETE /notes/{id}` |
| **Severity**       | Critical (CVSS 9.1)                          |

## Description

The notes API performs no ownership verification when a user accesses, modifies, or deletes a note. Handlers look up notes by their UUID alone, without checking whether the requesting user is the note's owner or has been granted access via a share. Any authenticated user who can guess or enumerate a note UUID can read, overwrite, or delete another user's notes.

## Vulnerable Code Pattern

```rust
// GET /notes/{id} — no ownership check
async fn get_note(
    State(pool): State<PgPool>,
    Path(note_id): Path<Uuid>,
    claims: Claims, // authenticated, but claims.sub is never used
) -> Result<Json<NoteResponse>, AppError> {
    // BUG: queries by note ID only — any authenticated user matches
    let note = sqlx::query_as!(
        Note,
        "SELECT * FROM notes WHERE id = $1",
        note_id
    )
    .fetch_optional(&pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Json(note.into()))
}

// PUT /notes/{id} — same pattern
async fn update_note(
    State(pool): State<PgPool>,
    Path(note_id): Path<Uuid>,
    claims: Claims,
    Json(body): Json<NoteUpdateRequest>,
) -> Result<Json<NoteResponse>, AppError> {
    let note = sqlx::query_as!(
        Note,
        "UPDATE notes SET title = $1, body = $2, updated_at = now()
         WHERE id = $3 RETURNING *",
        body.title, body.body, note_id   // no owner_id filter
    )
    .fetch_optional(&pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Json(note.into()))
}

// DELETE /notes/{id} — same pattern
async fn delete_note(
    State(pool): State<PgPool>,
    Path(note_id): Path<Uuid>,
    claims: Claims,
) -> Result<StatusCode, AppError> {
    sqlx::query!("DELETE FROM notes WHERE id = $1", note_id)
        .execute(&pool)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}
```

## Exploitation Steps

1. **Alice** registers and creates a note via `POST /notes` with title "My Secret Note". The API returns the note's UUID (e.g. `aaa…`).
2. **Eve** registers and obtains her own JWT.
3. Eve sends `GET /notes/aaa…` using her JWT.
4. The server returns Alice's note to Eve — no `403 Forbidden`, no ownership check.
5. Eve sends `PUT /notes/aaa…` with `{"title": "pwned", "body": "overwritten"}` — Alice's note is overwritten.
6. Eve sends `DELETE /notes/aaa…` — Alice's note is permanently deleted.

## Expected PoC Output

```text
# Eve reads Alice's note
GET /notes/aaa... HTTP/1.1
Authorization: Bearer <eve_jwt>

HTTP/1.1 200 OK
{
  "id": "aaa...",
  "owner_id": "<alice_uuid>",
  "title": "My Secret Note",
  "body": "This is private!",
  "created_at": "2025-01-01T00:00:00Z"
}
```

## Root Cause Analysis

The SQL query filters only on `notes.id` and never includes `AND owner_id = $2` or checks share membership. The handler trusts that possessing a valid JWT (authentication) is sufficient, conflating **authentication** with **authorization**. UUIDs are sometimes assumed to be unguessable, but they appear in URLs, logs, and other API responses, making enumeration trivial.

## Impact

- **Confidentiality**: Any authenticated user can read all notes in the system.
- **Integrity**: Any authenticated user can overwrite or corrupt any note.
- **Availability**: Any authenticated user can delete any note.
- Full horizontal privilege escalation across all notes for any authenticated actor.

## Fix Reference

→ See [F01 — BOLA Fix](../06-fixes/F01-bola-fix.md)

## Exploit Script Reference

→ See [`scripts/exploits/e01-bola.sh`](../../scripts/exploits/e01-bola.sh)
