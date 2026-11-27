# V04 — Unrestricted Resource Consumption

## Metadata

| Field              | Value                                        |
|--------------------|----------------------------------------------|
| **ID**             | V04                                          |
| **Title**          | Unrestricted Resource Consumption            |
| **OWASP Mapping**  | API4:2023 — Unrestricted Resource Consumption |
| **Affected Endpoint(s)** | `GET /notes?per_page=N`, `POST /notes` |
| **Severity**       | High (CVSS 7.5)                              |

## Description

Two resource-consumption flaws allow attackers to exhaust server resources or exfiltrate the entire database:

1. **Unbounded pagination**: `GET /notes` accepts a `per_page` query parameter with no upper cap. An attacker can set `per_page=999999` to dump every note in a single request, causing excessive memory usage and database load.

2. **No request body size limit**: `POST /notes` (and other endpoints that accept a body) have no payload size restriction. An attacker can send a multi-gigabyte JSON body, consuming server memory and causing denial of service.

## Vulnerable Code Pattern

### (a) Unbounded Pagination

```rust
#[derive(Deserialize)]
pub struct ListParams {
    pub page: Option<i64>,
    pub per_page: Option<i64>,  // BUG: no upper bound
}

async fn list_notes(
    State(pool): State<PgPool>,
    Query(params): Query<ListParams>,
    claims: Claims,
) -> Result<Json<PaginatedResponse<NoteResponse>>, AppError> {
    let page = params.page.unwrap_or(1);
    let per_page = params.per_page.unwrap_or(20); // default is fine, but…

    // BUG: per_page can be 999999 — dumps entire table
    let offset = (page - 1) * per_page;

    let notes = sqlx::query_as!(
        Note,
        "SELECT * FROM notes ORDER BY created_at DESC LIMIT $1 OFFSET $2",
        per_page,   // attacker-controlled, no cap
        offset
    )
    .fetch_all(&pool)
    .await?;

    Ok(Json(PaginatedResponse {
        data: notes.into_iter().map(Into::into).collect(),
        page,
        per_page,
    }))
}
```

### (b) No Request Body Size Limit

```rust
// Router setup — no body-size middleware
let app = Router::new()
    .route("/notes", post(create_note))
    .route("/notes", get(list_notes))
    // BUG: no RequestBodyLimitLayer, axum default is no limit
    .with_state(pool);

async fn create_note(
    State(pool): State<PgPool>,
    claims: Claims,
    Json(body): Json<NoteCreateRequest>,  // deserializes arbitrarily large body
) -> Result<(StatusCode, Json<NoteResponse>), AppError> {
    // If body.body is 2 GB of text, the server allocates 2 GB
    let note = sqlx::query_as!(
        Note,
        "INSERT INTO notes (id, owner_id, title, body)
         VALUES ($1, $2, $3, $4) RETURNING *",
        Uuid::new_v4(), claims.user_id(), body.title, body.body
    )
    .fetch_one(&pool)
    .await?;

    Ok((StatusCode::CREATED, Json(note.into())))
}
```

## Exploitation Steps

1. **Data dump via pagination**:
   - Eve sends `GET /notes?per_page=999999` with her JWT.
   - The server executes `SELECT * FROM notes LIMIT 999999` — returns all notes in one response.
   - Combined with BOLA (V01), Eve reads every note in the database at once.

2. **DoS via large body**:
   - Eve sends `POST /notes` with a 500 MB JSON body: `{"title":"x","body":"AAAA…(500MB)"}`.
   - The server reads the entire body into memory before deserialization.
   - Repeated requests exhaust server memory, crashing the process or triggering OOM.

## Expected PoC Output

```text
# Data dump
GET /notes?per_page=999999 HTTP/1.1
Authorization: Bearer <eve_jwt>

HTTP/1.1 200 OK
{
  "data": [ ... 10000 notes ... ],
  "page": 1,
  "per_page": 999999
}

# DoS — large body
POST /notes HTTP/1.1
Authorization: Bearer <eve_jwt>
Content-Type: application/json
Content-Length: 524288000

{"title":"x","body":"AAAA...<500MB>..."}

→ Server runs out of memory / connection hangs / 503
```

## Root Cause Analysis

- **No pagination cap**: The `per_page` parameter is passed directly to the SQL `LIMIT` clause without validation. A maximum should be enforced (e.g., 100) and the default kept low (e.g., 20).
- **No body size limit**: The Axum router is not wrapped with `tower_http::limit::RequestBodyLimitLayer`. Without it, Axum will read the entire request body into memory, regardless of size.
- Both are cases of **trusting client-provided values** for resource-controlling parameters.

## Impact

- **Availability**: Denial of service through memory exhaustion (large body) or CPU/IO saturation (massive query).
- **Confidentiality**: Mass data exfiltration via unbounded pagination (especially combined with V01).
- **Cost**: In cloud environments, a single request fetching all rows can trigger expensive query costs and bandwidth charges.

## Fix Reference

→ See [F04 — Resource Consumption Fix](../06-fixes/F04-resource-consumption-fix.md)

## Exploit Script Reference

→ See [`scripts/exploits/e04-resource-consumption.sh`](../../scripts/exploits/e04-resource-consumption.sh)
