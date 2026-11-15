# V05 — Broken Function Level Authorization

## Metadata

| Field              | Value                                        |
|--------------------|----------------------------------------------|
| **ID**             | V05                                          |
| **Title**          | Broken Function Level Authorization (BFLA)   |
| **OWASP Mapping**  | API5:2023 — Broken Function Level Authorization |
| **Affected Endpoint(s)** | `GET /admin/users`, `DELETE /admin/users/{id}` |
| **Severity**       | Critical (CVSS 9.1)                          |

## Description

The admin endpoints check only that the caller is **authenticated** (possesses a valid JWT), but never verify that the caller's role is `admin`. Any regular user can list all user accounts and delete arbitrary users, including the admin account itself.

## Vulnerable Code Pattern

```rust
// Admin routes — only require a valid JWT, no role check
let admin_routes = Router::new()
    .route("/admin/users", get(list_all_users))
    .route("/admin/users/:id", delete(delete_user))
    .layer(middleware::from_fn(require_auth));  // ← checks JWT, NOT role

// The auth middleware only validates the token
async fn require_auth(
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let token = req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(AppError::Unauthorized)?;

    let claims = verify_jwt(token)?;  // valid token? ✓
    // BUG: no check for claims.role == "admin"
    req.extensions_mut().insert(claims);
    Ok(next.run(req).await)
}

// Handler — serves any authenticated user
async fn list_all_users(
    State(pool): State<PgPool>,
    claims: Claims,   // claims.role is ignored
) -> Result<Json<Vec<User>>, AppError> {
    let users = sqlx::query_as!(User, "SELECT * FROM users")
        .fetch_all(&pool)
        .await?;

    Ok(Json(users))
}

// Handler — deletes any user, no role check
async fn delete_user(
    State(pool): State<PgPool>,
    Path(user_id): Path<Uuid>,
    claims: Claims,   // claims.role is ignored
) -> Result<StatusCode, AppError> {
    sqlx::query!("DELETE FROM users WHERE id = $1", user_id)
        .execute(&pool)
        .await?;

    Ok(StatusCode::NO_CONTENT)
}
```

## Exploitation Steps

1. Eve registers as a regular user (`role: "user"`) and obtains a JWT.
2. Eve sends `GET /admin/users` with her JWT.
3. The server returns a list of **all** users (including emails, roles, and — due to V03 — password hashes).
4. Eve picks Alice's user UUID from the list.
5. Eve sends `DELETE /admin/users/<alice_uuid>` with her JWT.
6. Alice's account is permanently deleted.

## Expected PoC Output

```text
# Step 2: regular user lists all accounts
GET /admin/users HTTP/1.1
Authorization: Bearer <eve_jwt>    (role: "user")

HTTP/1.1 200 OK
[
  {
    "id": "alice-uuid",
    "email": "alice@lab.local",
    "display_name": "Alice",
    "role": "admin"
  },
  {
    "id": "bob-uuid",
    "email": "bob@lab.local",
    "display_name": "Bob",
    "role": "user"
  },
  {
    "id": "eve-uuid",
    "email": "eve@lab.local",
    "display_name": "Eve",
    "role": "user"
  }
]

# Step 5: regular user deletes admin
DELETE /admin/users/alice-uuid HTTP/1.1
Authorization: Bearer <eve_jwt>

HTTP/1.1 204 No Content
```

## Root Cause Analysis

The admin routes are placed under the `/admin` URL prefix, which gives a **cosmetic** sense of protection, but the middleware layer only validates JWT authenticity — it never inspects `claims.role`. There is no `RequireAdmin` extractor or guard, and the handlers themselves do not check the role either. The developer assumed the URL path itself constituted access control.

## Impact

- **Confidentiality**: Any authenticated user can list all user accounts and associated data.
- **Integrity / Availability**: Any authenticated user can delete arbitrary user accounts, including the admin.
- **Full vertical privilege escalation**: Combined with V03 (mass assignment to set role=admin), an attacker achieves permanent admin access.

## Fix Reference

→ See [F05 — BFLA Fix](../06-fixes/F05-bfla-fix.md)

## Exploit Script Reference

→ See [`scripts/exploits/e05-bfla.sh`](../../scripts/exploits/e05-bfla.sh)
