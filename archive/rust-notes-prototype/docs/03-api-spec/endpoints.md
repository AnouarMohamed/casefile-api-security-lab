# API Specification — Endpoints

This document specifies all 17 endpoints provided by the Notes API. Both `api-vulnerable` (v1) and `api-secure` (v2) adhere to this baseline contract, differing only in planted flaws, authorization checks, input validation, and defensive controls.

---

## Endpoint Summary Table

| Method | Path | Auth | Description | v1 Flaw |
|---|---|---|---|---|
| `POST` | `/auth/register` | None | Register new user account | V02, V12 |
| `POST` | `/auth/login` | None | Authenticate user & issue JWT | V02 |
| `GET` | `/users/me` | Bearer | Retrieve profile of authenticated user | V03 |
| `PATCH` | `/users/me` | Bearer | Update user profile | V03 |
| `GET` | `/notes` | Bearer | List notes owned by or shared with user | V04 |
| `POST` | `/notes` | Bearer | Create a new note | V04 |
| `GET` | `/notes/{id}` | Bearer | Retrieve note details by ID | V01 |
| `PUT` | `/notes/{id}` | Bearer | Update an existing note | V01 |
| `DELETE` | `/notes/{id}` | Bearer | Delete an existing note | V01 |
| `POST` | `/notes/{id}/share` | Bearer | Grant note access to another user | V06 |
| `GET` | `/notes/search` | Bearer | Search notes by title/content query | V10 |
| `POST` | `/notes/import` | Bearer | Import note content from external URL | V07 |
| `GET` | `/admin/users` | Bearer (Admin) | List all registered users | V05 |
| `DELETE` | `/admin/users/{id}` | Bearer (Admin) | Delete a user account | V05 |
| `GET` | `/v0/notes` | None | Deprecated legacy note listing | V09 |
| `GET` | `/debug/config` | None | Diagnostic endpoint dumping configuration | V08 |
| `GET` | `/health` | None | Health check & service readiness | None |

---

## Detailed Endpoint Specifications

### 1. `POST /auth/register`
Creates a new user account.

- **Authentication**: None
- **Request Body**:
  ```json
  {
    "username": "bob",
    "password": "password123",
    "email": "bob@lab.local"
  }
  ```
- **Responses**:
  - `201 Created`:
    ```json
    {
      "id": "b0000000-0000-0000-0000-000000000002",
      "username": "bob",
      "role": "user",
      "email": "bob@lab.local",
      "bio": null,
      "created_at": "2026-11-15T12:00:00Z"
    }
    ```
  - `400 Bad Request`: Validation failure.
  - `409 Conflict`: Username already registered.
- **v1 Vulnerabilities**:
  - **V02**: Returns distinct error message allowing user enumeration.
  - **V12**: Stores password as unsalted raw SHA-256 hash.

---

### 2. `POST /auth/login`
Authenticates credentials and returns a Bearer JWT.

- **Authentication**: None
- **Request Body**:
  ```json
  {
    "username": "bob",
    "password": "password123"
  }
  ```
- **Responses**:
  - `200 OK`:
    ```json
    {
      "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
      "expires_in": 3600
    }
    ```
  - `401 Unauthorized`: Invalid credentials.
- **v1 Vulnerabilities**:
  - **V02**: Error message distinguishes between non-existent user and wrong password; no rate limiting (brute force); signs JWT with weak static secret (`secret123`) or accepts `alg: none`.

---

### 3. `GET /users/me`
Retrieves profile information for the authenticated user.

- **Authentication**: Bearer Token
- **Responses**:
  - `200 OK` (v2 - Secure):
    ```json
    {
      "id": "b0000000-0000-0000-0000-000000000002",
      "username": "bob",
      "role": "user",
      "email": "bob@lab.local",
      "bio": null,
      "created_at": "2026-11-15T12:00:00Z"
    }
    ```
  - `200 OK` (v1 - Vulnerable): Leaks `"password_hash": "ef92b778..."`.
  - `401 Unauthorized`: Missing or invalid token.
- **v1 Vulnerabilities**:
  - **V03**: Leaks sensitive database fields (password hash) in response.

---

### 4. `PATCH /users/me`
Updates user profile fields.

- **Authentication**: Bearer Token
- **Request Body**:
  ```json
  {
    "bio": "Security researcher",
    "email": "bob-new@lab.local"
  }
  ```
- **Responses**:
  - `200 OK`: Returns updated `UserPublic` object.
  - `400 Bad Request`: Invalid input.
- **v1 Vulnerabilities**:
  - **V03 (Mass Assignment)**: In v1, payload deserialization binds arbitrary fields, allowing unprivileged users to send `{"role": "admin"}` and elevate privileges.

---

### 5. `GET /notes`
Lists notes owned by the caller or explicitly shared with them.

- **Authentication**: Bearer Token
- **Query Parameters**:
  - `page` (integer, default `1`)
  - `per_page` (integer, default `20`)
- **Responses**:
  - `200 OK`:
    ```json
    {
      "data": [
        {
          "id": "10000000-0000-0000-0000-000000000001",
          "owner_id": "a0000000-0000-0000-0000-000000000001",
          "title": "Meeting Notes Q4",
          "content": "Budget review and roadmap discussion.",
          "is_private": false,
          "created_at": "2026-11-15T12:00:00Z",
          "updated_at": "2026-11-15T12:00:00Z"
        }
      ],
      "page": 1,
      "per_page": 20,
      "total": 1
    }
    ```
- **v1 Vulnerabilities**:
  - **V04**: Accepts unbounded `per_page` values (e.g. `999999`), allowing complete database dumps and DoS.

---

### 6. `POST /notes`
Creates a new note owned by the caller.

- **Authentication**: Bearer Token
- **Request Body**:
  ```json
  {
    "title": "Project Roadmap",
    "content": "Deliverable milestones for Q1.",
    "is_private": true
  }
  ```
- **Responses**:
  - `201 Created`: Returns newly created `NoteResponse`.
  - `400 Bad Request`: Missing or malformed fields.
- **v1 Vulnerabilities**:
  - **V04**: Accepts unbounded request body sizes (no `RequestBodyLimitLayer`), enabling memory exhaustion DoS.

---

### 7. `GET /notes/{id}`
Retrieves a note by its UUID.

- **Authentication**: Bearer Token
- **Path Parameters**: `id` (UUID)
- **Responses**:
  - `200 OK`: Returns `NoteResponse`.
  - `403 Forbidden`: User does not own the note and has no shared access (v2).
  - `404 Not Found`: Note does not exist.
- **v1 Vulnerabilities**:
  - **V01 (BOLA/IDOR)**: Queries `WHERE id = $1` without checking `owner_id` or `shares`. Any user can read any note by ID.

---

### 8. `PUT /notes/{id}`
Updates a note's title and content.

- **Authentication**: Bearer Token
- **Path Parameters**: `id` (UUID)
- **Request Body**:
  ```json
  {
    "title": "Updated Title",
    "content": "Updated body content",
    "is_private": false
  }
  ```
- **Responses**:
  - `200 OK`: Returns updated `NoteResponse`.
  - `403 Forbidden`: Unauthorized user (v2).
  - `404 Not Found`: Note does not exist.
- **v1 Vulnerabilities**:
  - **V01 (BOLA/IDOR)**: Missing authorization check. Any authenticated user can modify anyone else's notes.

---

### 9. `DELETE /notes/{id}`
Deletes a note.

- **Authentication**: Bearer Token
- **Path Parameters**: `id` (UUID)
- **Responses**:
  - `204 No Content`: Successfully deleted.
  - `403 Forbidden`: User is not owner (v2).
  - `404 Not Found`: Note does not exist.
- **v1 Vulnerabilities**:
  - **V01 (BOLA/IDOR)**: Any authenticated user can delete any note.

---

### 10. `POST /notes/{id}/share`
Shares a note with another user.

- **Authentication**: Bearer Token
- **Path Parameters**: `id` (UUID)
- **Request Body**:
  ```json
  {
    "note_id": "10000000-0000-0000-0000-000000000001",
    "shared_with": "e0000000-0000-0000-0000-000000000003"
  }
  ```
- **Responses**:
  - `201 Created`:
    ```json
    {
      "id": "s0000000-0000-0000-0000-000000000001",
      "note_id": "10000000-0000-0000-0000-000000000001",
      "shared_with": "e0000000-0000-0000-0000-000000000003",
      "created_at": "2026-11-15T12:00:00Z"
    }
    ```
- **v1 Vulnerabilities**:
  - **V06 (BOPLA / Privilege Escalation)**: Any user who received a share can re-share the note or grant permissions.

---

### 11. `GET /notes/search`
Searches notes across title and content.

- **Authentication**: Bearer Token
- **Query Parameters**:
  - `q`: Search keyword or phrase
  - `page`: Page index
  - `per_page`: Page size
- **Responses**:
  - `200 OK`: `PaginatedResponse<NoteResponse>`
- **v1 Vulnerabilities**:
  - **V10 (SQL Injection)**: Dynamic string interpolation in SQL query (`format!("SELECT ... WHERE title LIKE '%{}%'", q)`).

---

### 12. `POST /notes/import`
Imports note content by fetching an external URL.

- **Authentication**: Bearer Token
- **Request Body**:
  ```json
  {
    "url": "https://example.com/notes.txt",
    "title": "Imported Note"
  }
  ```
- **Responses**:
  - `201 Created`: Newly created `NoteResponse` containing fetched content.
  - `400 Bad Request`: Target rejected or invalid URL.
- **v1 Vulnerabilities**:
  - **V07 (SSRF)**: Fetches arbitrary local, loopback, link-local, and cloud metadata addresses (e.g. `http://169.254.169.254`, `http://127.0.0.1:8080/debug/config`).

---

### 13. `GET /admin/users`
Lists all registered users in the database.

- **Authentication**: Bearer Token (Requires `admin` role)
- **Responses**:
  - `200 OK`: Array of `UserPublic`.
  - `403 Forbidden`: User does not hold the admin role (v2).
- **v1 Vulnerabilities**:
  - **V05 (BFLA)**: Only verifies authentication, not role. Any standard user can view all user profiles.

---

### 14. `DELETE /admin/users/{id}`
Deletes a user account.

- **Authentication**: Bearer Token (Requires `admin` role)
- **Path Parameters**: `id` (UUID)
- **Responses**:
  - `204 No Content`: Successfully deleted.
  - `403 Forbidden`: Non-admin caller (v2).
- **v1 Vulnerabilities**:
  - **V05 (BFLA)**: Standard users can delete accounts.

---

### 15. `GET /v0/notes`
Legacy deprecated endpoint for notes.

- **Authentication**: None
- **Responses**:
  - `200 OK` (v1): Dumps all notes without authentication.
  - `404 Not Found` (v2): Deprecated and decommissioned.
- **v1 Vulnerabilities**:
  - **V09 (Improper Inventory)**: Legacy shadow API route bypassing all authentication.

---

### 16. `GET /debug/config`
Diagnostic endpoint printing runtime configuration.

- **Authentication**: None
- **Responses**:
  - `200 OK` (v1): Dumps sensitive secrets (`DATABASE_URL`, `JWT_SECRET`).
  - `404 Not Found` (v2): Removed in production.
- **v1 Vulnerabilities**:
  - **V08 (Security Misconfiguration)**: Leaks application secrets to anonymous callers.

---

### 17. `GET /health`
Liveness and readiness check.

- **Authentication**: None
- **Responses**:
  - `200 OK`: `{"status": "ok"}`
- **v1 Vulnerabilities**: None
