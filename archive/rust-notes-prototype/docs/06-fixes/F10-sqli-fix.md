# F10 — SQL Injection Fix

| Field | Value |
|-------|-------|
| **ID** | F10 |
| **Title** | SQL Injection Fix |
| **Fixes** | [V10 — SQL Injection](../05-vulnerabilities/V10-sqli.md) |

## Changes Required

| File | Function / Area |
|------|----------------|
| `crates/api-secure/src/handlers/notes.rs` | `search_notes` handler — replace `format!()` query with parameterized `sqlx::query_as!` |

## Fixed Code Pattern (Rust)

### Vulnerable Code (Before — in `api-vulnerable`)

```rust
// ❌ VULNERABLE — string interpolation in SQL
pub async fn search_notes(
    State(pool): State<PgPool>,
    claims: Claims,
    Query(params): Query<SearchRequest>,
) -> Result<Json<Vec<NoteResponse>>, AppError> {
    let q = params.q.unwrap_or_default();

    // Direct string interpolation — SQL INJECTION!
    let query = format!(
        "SELECT * FROM notes WHERE owner_id = '{}' AND title LIKE '%{}%'",
        claims.sub, q
    );

    let notes = sqlx::query_as::<_, Note>(&query)
        .fetch_all(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(notes.into_iter().map(NoteResponse::from).collect()))
}
```

### Fixed Code (After — in `api-secure`)

```rust
// ✅ SECURE — parameterized query via sqlx::query_as!
pub async fn search_notes(
    State(pool): State<PgPool>,
    claims: Claims,
    Query(params): Query<SearchRequest>,
) -> Result<Json<Vec<NoteResponse>>, AppError> {
    let q = params.q.unwrap_or_default();

    // Parameterized query — sqlx escapes all inputs automatically
    let notes = sqlx::query_as!(
        Note,
        r#"SELECT id, owner_id, title, content, created_at, updated_at
           FROM notes
           WHERE owner_id = $1
             AND title ILIKE $2
           ORDER BY created_at DESC"#,
        claims.sub,
        format!("%{}%", q)  // The format! here is safe: $2 is a bind parameter
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(notes.into_iter().map(NoteResponse::from).collect()))
}
```

### Why This Is Safe

1. **`$1` and `$2` are bind parameters** — PostgreSQL receives the query structure and values separately. The database engine never interprets the user input as SQL.
2. **`sqlx::query_as!` is a compile-time checked macro** — it validates the query against the database schema at build time, catching type mismatches and syntax errors early.
3. **`ILIKE` instead of `LIKE`** — provides case-insensitive search, improving UX without sacrificing security.
4. **`format!("%{}%", q)` is safe** because the result is passed as a bind parameter value, not interpolated into SQL text.

## Verification

| Check | Expected |
|-------|----------|
| **Exploit `V10-sqli-extract`** | Must flip to **BLOCKED** — `GET /api/v1/notes/search?q=' OR 1=1 --` returns empty results or only the user's matching notes, not all data |
| **Exploit `V10-sqli-union`** | Must flip to **BLOCKED** — `q=' UNION SELECT * FROM users --` returns an error or empty results, not user data |
| **Exploit `V10-sqli-password-dump`** | Must flip to **BLOCKED** — cannot extract password hashes via SQL injection |
| **Functional test `test_search_notes_by_title`** | Must still **PASS** — searching for "meeting" returns notes with "meeting" in the title |
| **Functional test `test_search_notes_no_results`** | Must still **PASS** — searching for a nonexistent term returns an empty array |
| **Functional test `test_search_notes_special_chars`** | Must **PASS** — searching for `%` or `'` does not cause errors |
