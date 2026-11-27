# V11 — Insufficient Logging & Monitoring

| Field              | Value                                                 |
|--------------------|-------------------------------------------------------|
| **ID**             | V11                                                   |
| **Title**          | No Audit Logging for Security-Critical Events         |
| **OWASP Mapping**  | API10:2023 predecessor — Insufficient Logging & Monitoring |
| **Affected Endpoint(s)** | All endpoints (systemic gap)                    |
| **Severity**       | Medium (CVSS 5.3)                                     |

---

## Description

The vulnerable API performs **no audit logging** whatsoever. Security-critical
events — failed login attempts, privilege changes, admin actions, note
deletions, and share modifications — produce no persistent record. An attacker
can brute-force passwords, escalate privileges, exfiltrate data, and delete
evidence without any trail.

The `audit_log` table exists in the database schema (from the migration), but
**no code ever writes to it**. There is no way to detect an ongoing attack,
perform post-incident forensics, or satisfy compliance requirements.

---

## Vulnerable Code Pattern

```rust
// crates/api-vulnerable/src/handlers/auth.rs

pub async fn login(
    State(pool): State<PgPool>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    let user = sqlx::query_as!(User, "SELECT * FROM users WHERE email = $1", req.email)
        .fetch_optional(&pool)
        .await?;

    let user = match user {
        Some(u) => u,
        None => return Err(AppError::Unauthorized),  // ⚠️ No log of failed attempt
    };

    if !verify_password(&req.password, &user.password_hash) {
        return Err(AppError::Unauthorized);  // ⚠️ No log of failed attempt
    }

    // ⚠️ No log of successful login either
    let token = create_jwt(&user)?;
    Ok(Json(LoginResponse { token }))
}
```

```rust
// crates/api-vulnerable/src/handlers/notes.rs

pub async fn delete_note(
    State(pool): State<PgPool>,
    claims: Claims,
    Path(note_id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    sqlx::query!("DELETE FROM notes WHERE id = $1", note_id)
        .execute(&pool)
        .await?;

    // ⚠️ No audit record of deletion
    Ok(StatusCode::NO_CONTENT)
}
```

```rust
// crates/api-vulnerable/src/handlers/admin.rs

pub async fn change_user_role(
    State(pool): State<PgPool>,
    claims: Claims,
    Path(user_id): Path<Uuid>,
    Json(req): Json<RoleChangeRequest>,
) -> Result<Json<UserPublic>, AppError> {
    let user = sqlx::query_as!(
        User,
        "UPDATE users SET role = $1 WHERE id = $2 RETURNING *",
        req.role, user_id
    )
    .fetch_one(&pool)
    .await?;

    // ⚠️ No audit record of privilege change
    Ok(Json(UserPublic::from(user)))
}
```

**Pattern:** Every handler performs its action and returns. None of them write
to the `audit_log` table or emit structured log events.

---

## Exploitation Steps

1. **Launch a brute-force attack** against the login endpoint:
   ```bash
   for pw in $(cat /usr/share/wordlists/rockyou-top1000.txt); do
     curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/login \
       -H "Content-Type: application/json" \
       -d "{\"email\":\"alice@lab.local\",\"password\":\"$pw\"}"
   done
   ```

2. **Verify no evidence exists** — check the audit_log table:
   ```bash
   psql noteslab -c "SELECT COUNT(*) FROM audit_log;"
   # → 0 rows — nothing was recorded
   ```

3. **Escalate privileges** (via V05 or V10) and confirm no alert fires.

4. **Delete notes** to cover tracks:
   ```bash
   curl -s -X DELETE http://localhost:8080/notes/$NOTE_ID \
     -H "Authorization: Bearer $TOKEN"
   ```

5. **Check again** — still zero audit records:
   ```bash
   psql noteslab -c "SELECT * FROM audit_log;"
   # → empty
   ```

---

## Expected PoC Output

```
$ psql noteslab -c "SELECT COUNT(*) FROM audit_log;"
 count
-------
     0
(1 row)
```

After a full attack chain (brute-force → login → privilege escalation → data
exfiltration → deletion), the audit log remains completely empty.

---

## Root Cause Analysis

1. **No audit middleware or helper** — there is no `log_audit_event()` function
   or middleware that automatically records security events.
2. **Table exists but is unused** — the migration creates `audit_log`, but no
   application code references it for writes.
3. **No monitoring integration** — no alerts, no log aggregation, no anomaly
   detection. Even if logs were written somewhere, nobody would be watching.
4. **No structured logging** — `tracing` is configured for HTTP request logs
   only, not for security events.

---

## Impact

| Impact Area               | Detail                                             |
|---------------------------|----------------------------------------------------|
| **Undetectable Attacks**  | Brute-force, SQLi, privilege escalation go unseen  |
| **No Forensics**          | Impossible to reconstruct what happened post-breach|
| **Compliance Failure**    | Violates SOC 2, HIPAA, GDPR audit requirements    |
| **No Alerting**           | No mechanism to trigger incident response          |
| **Evidence Destruction**  | Attacker can delete data with no trace             |

---

## Fix Reference

→ [F11 — Audit Logging Fix](../06-fixes/F11-audit-logging-fix.md)

---

## Exploit Script Reference

→ `scripts/exploits/e11_insufficient_logging.py`
