# F07 — SSRF Fix

| Field | Value |
|-------|-------|
| **ID** | F07 |
| **Title** | Server-Side Request Forgery (SSRF) Fix |
| **Fixes** | [V07 — SSRF](../05-vulnerabilities/V07-ssrf.md) |

## Changes Required

| File | Function / Area |
|------|----------------|
| `crates/api-secure/src/handlers/import.rs` | `import_note` handler — add URL validation before `reqwest::get()` |
| `crates/common/src/validators.rs` (new) | `validate_url_safe()` helper |

## Fixed Code Pattern (Rust)

### URL Validator (`crates/common/src/validators.rs`)

```rust
use std::net::{IpAddr, ToSocketAddrs};
use url::Url;

use crate::error::AppError;

/// Validates that a URL is safe for server-side fetching.
/// Rejects private/internal IPs, non-HTTP(S) schemes, and unresolvable hosts.
pub fn validate_url_safe(raw_url: &str) -> Result<Url, AppError> {
    let url = Url::parse(raw_url)
        .map_err(|_| AppError::BadRequest("Invalid URL".into()))?;

    // 1. Only allow http and https schemes
    match url.scheme() {
        "http" | "https" => {}
        _ => return Err(AppError::BadRequest(
            "Only http and https URLs are allowed".into(),
        )),
    }

    // 2. Must have a host
    let host = url.host_str()
        .ok_or_else(|| AppError::BadRequest("URL must have a host".into()))?;

    // 3. Resolve DNS and reject private/internal IPs
    let port = url.port_or_known_default().unwrap_or(443);
    let socket_addr = format!("{}:{}", host, port);
    let addrs: Vec<_> = socket_addr
        .to_socket_addrs()
        .map_err(|_| AppError::BadRequest("Cannot resolve URL host".into()))?
        .collect();

    if addrs.is_empty() {
        return Err(AppError::BadRequest("Cannot resolve URL host".into()));
    }

    for addr in &addrs {
        if is_private_ip(&addr.ip()) {
            return Err(AppError::BadRequest(
                "URLs pointing to private/internal networks are not allowed".into(),
            ));
        }
    }

    Ok(url)
}

fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()                          // 127.0.0.0/8
            || v4.is_private()                        // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            || v4.is_link_local()                     // 169.254.0.0/16
            || v4.is_broadcast()                      // 255.255.255.255
            || v4.is_unspecified()                     // 0.0.0.0
            || v4.octets()[0] == 100                   // 100.64.0.0/10 (CGN)
                && (v4.octets()[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()                          // ::1
            || v6.is_unspecified()                     // ::
            // IPv4-mapped ::ffff:x.x.x.x
            || v6.to_ipv4_mapped().map_or(false, |v4| {
                is_private_ip(&IpAddr::V4(v4))
            })
        }
    }
}
```

### Fixed Import Handler (`crates/api-secure/src/handlers/import.rs`)

```rust
use common::validators::validate_url_safe;

pub async fn import_note(
    State(pool): State<PgPool>,
    claims: Claims,
    Json(req): Json<NoteImportRequest>,
) -> Result<Json<NoteResponse>, AppError> {
    // ── 1. Validate URL before any network call ──
    let url = validate_url_safe(&req.url)?;

    // ── 2. Fetch with timeout and size limit ──
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none()) // no redirects to internal
        .build()
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let resp = client
        .get(url.as_str())
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("Fetch failed: {e}")))?;

    // ── 3. Limit response body to 1 MB ──
    const MAX_BODY: usize = 1_048_576;
    let content_length = resp.content_length().unwrap_or(0) as usize;
    if content_length > MAX_BODY {
        return Err(AppError::BadRequest("Response too large".into()));
    }

    let body = resp
        .bytes()
        .await
        .map_err(|e| AppError::BadRequest(format!("Failed to read body: {e}")))?;

    if body.len() > MAX_BODY {
        return Err(AppError::BadRequest("Response too large".into()));
    }

    let content = String::from_utf8_lossy(&body).to_string();

    // ── 4. Store as a note ──
    let note = sqlx::query_as!(
        Note,
        r#"INSERT INTO notes (id, owner_id, title, content, created_at, updated_at)
           VALUES ($1, $2, $3, $4, NOW(), NOW())
           RETURNING *"#,
        uuid::Uuid::new_v4(),
        claims.sub,
        req.title.unwrap_or_else(|| "Imported note".into()),
        content,
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(Json(NoteResponse::from(note)))
}
```

## Verification

| Check | Expected |
|-------|----------|
| **Exploit `V07-ssrf-exploit`** | Must flip to **BLOCKED** — request to `http://169.254.169.254/...` returns `400 Bad Request` with "private/internal networks" message |
| **Exploit variant `file:///etc/passwd`** | Must return `400 Bad Request` with "Only http and https URLs are allowed" |
| **Exploit variant redirect to internal** | Must be blocked — redirect policy is `none` |
| **Functional test `test_import_note_public_url`** | Must still **PASS** — importing from a legitimate public URL works |
| **Functional test `test_import_note_invalid_url`** | Must return 400 for malformed URLs |
