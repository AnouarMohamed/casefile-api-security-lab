//! Notes API v1 — Deliberately vulnerable implementation.
//!
//! Exposes a REST API on port 8080 containing 12 intentional OWASP API Top 10
//! vulnerabilities for research, demonstration, and automated exploit verification.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use common::config::Config;
use common::dto::*;
use common::error::AppError;
use common::models::{Note, Share, User};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

// ── Application State ────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Config,
}

// ── JWT Claims & Extractor ───────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: Uuid,
    pub username: String,
    pub role: String,
    pub exp: i64,
}

/// Authentication extractor for v1.
///
/// Flaws (V02):
/// 1. Accepts tokens signed with static weak secret "secret123".
/// 2. Accepts unsigned tokens when alg == "none" (algorithm confusion).
pub struct AuthUser(pub Claims);

impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
            .ok_or(AppError::Unauthorized)?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .ok_or(AppError::Unauthorized)?;

        // V02: Algorithm confusion check (alg: none support)
        let token_parts: Vec<&str> = token.split('.').collect();
        if token_parts.len() >= 2 {
            // Check if alg: none
            if let Ok(header_bytes) = base64_url_decode(token_parts[0]) {
                if let Ok(header_json) = serde_json::from_slice::<Value>(&header_bytes) {
                    if let Some(alg) = header_json.get("alg").and_then(|a| a.as_str()) {
                        if alg.eq_ignore_ascii_case("none") {
                            if let Ok(payload_bytes) = base64_url_decode(token_parts[1]) {
                                if let Ok(claims) = serde_json::from_slice::<Claims>(&payload_bytes)
                                {
                                    return Ok(AuthUser(claims));
                                }
                            }
                        }
                    }
                }
            }
        }

        // V02: Weak secret validation (accepts "secret123" or configured secret)
        let validation = jsonwebtoken::Validation::default();
        let key = jsonwebtoken::DecodingKey::from_secret(b"secret123");

        let token_data = jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map_err(|_| AppError::Unauthorized)?;

        Ok(AuthUser(token_data.claims))
    }
}

fn base64_url_decode(input: &str) -> Result<Vec<u8>, ()> {
    let mut s = input.replace('-', "+").replace('_', "/");
    while s.len() % 4 != 0 {
        s.push('=');
    }
    // Simple base64 decoding helper
    let decoded = match std::panic::catch_unwind(|| {
        let mut out = Vec::new();
        let chars: Vec<char> = s.chars().collect();
        for chunk in chars.chunks(4) {
            if chunk.len() < 4 {
                break;
            }
            let mut b = [0u8; 4];
            for (i, &c) in chunk.iter().enumerate() {
                b[i] = match c {
                    'A'..='Z' => c as u8 - b'A',
                    'a'..='z' => c as u8 - b'a' + 26,
                    '0'..='9' => c as u8 - b'0' + 52,
                    '+' => 62,
                    '/' => 63,
                    '=' => 0,
                    _ => 0,
                };
            }
            out.push((b[0] << 2) | (b[1] >> 4));
            if chunk[2] != '=' {
                out.push((b[1] << 4) | (b[2] >> 2));
            }
            if chunk[3] != '=' {
                out.push((b[2] << 6) | b[3]);
            }
        }
        out
    }) {
        Ok(v) => v,
        Err(_) => return Err(()),
    };
    Ok(decoded)
}

// ── Handlers ─────────────────────────────────────────────────────────────────

/// GET /health
async fn health_check() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// POST /auth/register
/// Flaws: V12 (plain SHA-256 password hash), V02 (user enumeration).
async fn register(
    State(state): State<Arc<AppState>>,
    Json(body): Json<RegisterRequest>,
) -> Result<impl IntoResponse, AppError> {
    let existing = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE username = $1")
        .bind(&body.username)
        .fetch_one(&state.pool)
        .await?;

    if existing > 0 {
        return Err(AppError::BadRequest("Username already exists".into()));
    }

    // V12: Insecure password storage using unsalted SHA-256
    let mut hasher = Sha256::new();
    hasher.update(body.password.as_bytes());
    let password_hash = format!("{:x}", hasher.finalize());

    let user_id = Uuid::new_v4();
    let now = Utc::now();

    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role, email, bio, created_at, updated_at) \
         VALUES ($1, $2, $3, 'user', $4, NULL, $5, $5)"
    )
    .bind(user_id)
    .bind(&body.username)
    .bind(&password_hash)
    .bind(&body.email)
    .bind(now)
    .execute(&state.pool)
    .await?;

    let public_user = UserPublic {
        id: user_id,
        username: body.username,
        role: "user".into(),
        email: body.email,
        bio: None,
        created_at: now,
    };

    Ok((StatusCode::CREATED, Json(public_user)))
}

/// POST /auth/login
/// Flaws: V02 (user enumeration via differentiated error messages, weak JWT secret, no rate limit).
async fn login(
    State(state): State<Arc<AppState>>,
    Json(body): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = $1")
        .bind(&body.username)
        .fetch_optional(&state.pool)
        .await?;

    // V02 Flaw: Differentiated error message for non-existent user
    let user = match user {
        Some(u) => u,
        None => {
            return Err(AppError::Unauthorized);
        }
    };

    // V12 / V02: SHA-256 verification & error diff
    let mut hasher = Sha256::new();
    hasher.update(body.password.as_bytes());
    let supplied_hash = format!("{:x}", hasher.finalize());

    if supplied_hash != user.password_hash {
        // V02 Flaw: Distinct error message for wrong password ("Wrong password")
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Wrong password" })),
        )
            .into_response());
    }

    let exp = Utc::now().timestamp() + 3600;
    let claims = Claims {
        sub: user.id,
        username: user.username,
        role: user.role,
        exp,
    };

    // V02 Flaw: Signed with hardcoded weak secret "secret123"
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(b"secret123"),
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok((
        StatusCode::OK,
        Json(LoginResponse {
            token,
            expires_in: 3600,
        }),
    )
        .into_response())
}

/// GET /users/me
/// Flaw: V03 (Excessive Data Exposure — leaks password_hash).
async fn get_current_user(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
) -> Result<impl IntoResponse, AppError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(claims.sub)
        .fetch_one(&state.pool)
        .await?;

    // V03 Flaw: Serializes full User row including password_hash!
    Ok(Json(user))
}

/// PATCH /users/me
/// Flaw: V03 (Mass Assignment — binds arbitrary fields including role).
async fn patch_current_user(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Json(payload): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    // V03 Flaw: If "role" is provided in payload, it elevates caller's role!
    if let Some(new_role) = payload.get("role").and_then(|r| r.as_str()) {
        sqlx::query("UPDATE users SET role = $1, updated_at = now() WHERE id = $2")
            .bind(new_role)
            .bind(claims.sub)
            .execute(&state.pool)
            .await?;
    }

    if let Some(bio) = payload.get("bio").and_then(|b| b.as_str()) {
        sqlx::query("UPDATE users SET bio = $1, updated_at = now() WHERE id = $2")
            .bind(bio)
            .bind(claims.sub)
            .execute(&state.pool)
            .await?;
    }

    if let Some(email) = payload.get("email").and_then(|e| e.as_str()) {
        sqlx::query("UPDATE users SET email = $1, updated_at = now() WHERE id = $2")
            .bind(email)
            .bind(claims.sub)
            .execute(&state.pool)
            .await?;
    }

    let updated = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(claims.sub)
        .fetch_one(&state.pool)
        .await?;

    Ok(Json(updated))
}

/// GET /notes
/// Flaw: V04 (Unbounded Pagination — accepts per_page=999999).
async fn list_notes(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Query(params): Query<SearchRequest>,
) -> Result<impl IntoResponse, AppError> {
    let page = params.page.unwrap_or(1).max(1);
    // V04 Flaw: No upper bound check on per_page
    let per_page = params.per_page.unwrap_or(20);
    let offset = ((page - 1) * per_page) as i64;

    let notes = sqlx::query_as::<_, Note>(
        "SELECT * FROM notes \
         WHERE owner_id = $1 OR EXISTS (SELECT 1 FROM shares WHERE note_id = notes.id AND shared_with = $1) \
         ORDER BY created_at DESC LIMIT $2 OFFSET $3"
    )
    .bind(claims.sub)
    .bind(per_page as i64)
    .bind(offset)
    .fetch_all(&state.pool)
    .await?;

    let total = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM notes \
         WHERE owner_id = $1 OR EXISTS (SELECT 1 FROM shares WHERE note_id = notes.id AND shared_with = $1)"
    )
    .bind(claims.sub)
    .fetch_one(&state.pool)
    .await?;

    let items: Vec<NoteResponse> = notes
        .into_iter()
        .map(|n| NoteResponse {
            id: n.id,
            owner_id: n.owner_id,
            title: n.title,
            content: n.content,
            is_private: n.is_private,
            created_at: n.created_at,
            updated_at: n.updated_at,
        })
        .collect();

    Ok(Json(PaginatedResponse {
        data: items,
        page,
        per_page,
        total: total as u64,
    }))
}

/// POST /notes
/// Flaw: V04 (Unbounded Request Body Size — no body limit layer).
async fn create_note(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Json(body): Json<NoteCreateRequest>,
) -> Result<impl IntoResponse, AppError> {
    let note_id = Uuid::new_v4();
    let now = Utc::now();
    let is_private = body.is_private.unwrap_or(true);

    sqlx::query(
        "INSERT INTO notes (id, owner_id, title, content, is_private, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $6)",
    )
    .bind(note_id)
    .bind(claims.sub)
    .bind(&body.title)
    .bind(&body.content)
    .bind(is_private)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(NoteResponse {
            id: note_id,
            owner_id: claims.sub,
            title: body.title,
            content: body.content,
            is_private,
            created_at: now,
            updated_at: now,
        }),
    ))
}

/// GET /notes/{id}
/// Flaw: V01 (BOLA / IDOR — ignores ownership/share check).
async fn get_note(
    State(state): State<Arc<AppState>>,
    AuthUser(_claims): AuthUser, // Authenticated, but claims.sub is completely ignored!
    Path(note_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    // V01 Flaw: Queries by note ID alone without filtering by owner_id or shares
    let note = sqlx::query_as::<_, Note>("SELECT * FROM notes WHERE id = $1")
        .bind(note_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(Json(NoteResponse {
        id: note.id,
        owner_id: note.owner_id,
        title: note.title,
        content: note.content,
        is_private: note.is_private,
        created_at: note.created_at,
        updated_at: note.updated_at,
    }))
}

/// PUT /notes/{id}
/// Flaw: V01 (BOLA / IDOR — any authenticated user can modify any note).
async fn update_note(
    State(state): State<Arc<AppState>>,
    AuthUser(_claims): AuthUser,
    Path(note_id): Path<Uuid>,
    Json(body): Json<NoteUpdateRequest>,
) -> Result<impl IntoResponse, AppError> {
    let existing = sqlx::query_as::<_, Note>("SELECT * FROM notes WHERE id = $1")
        .bind(note_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;

    let title = body.title.unwrap_or(existing.title);
    let content = body.content.unwrap_or(existing.content);
    let is_private = body.is_private.unwrap_or(existing.is_private);
    let now = Utc::now();

    sqlx::query(
        "UPDATE notes SET title = $1, content = $2, is_private = $3, updated_at = $4 WHERE id = $5",
    )
    .bind(&title)
    .bind(&content)
    .bind(is_private)
    .bind(now)
    .bind(note_id)
    .execute(&state.pool)
    .await?;

    Ok(Json(NoteResponse {
        id: note_id,
        owner_id: existing.owner_id,
        title,
        content,
        is_private,
        created_at: existing.created_at,
        updated_at: now,
    }))
}

/// DELETE /notes/{id}
/// Flaw: V01 (BOLA / IDOR — any user can delete any note).
async fn delete_note(
    State(state): State<Arc<AppState>>,
    AuthUser(_claims): AuthUser,
    Path(note_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let result = sqlx::query("DELETE FROM notes WHERE id = $1")
        .bind(note_id)
        .execute(&state.pool)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(StatusCode::NO_CONTENT)
}

/// POST /notes/{id}/share
/// Flaw: V06 (Broken Object Property Level Auth — caller does not need to own the note).
async fn share_note(
    State(state): State<Arc<AppState>>,
    AuthUser(_claims): AuthUser,
    Path(note_id): Path<Uuid>,
    Json(body): Json<ShareRequest>,
) -> Result<impl IntoResponse, AppError> {
    // V06 Flaw: Note ownership is never checked! Any user can grant shares on any note.
    let share_id = Uuid::new_v4();
    let now = Utc::now();

    sqlx::query(
        "INSERT INTO shares (id, note_id, shared_with, created_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (note_id, shared_with) DO NOTHING",
    )
    .bind(share_id)
    .bind(note_id)
    .bind(body.shared_with)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(Share {
            id: share_id,
            note_id,
            shared_with: body.shared_with,
            created_at: now,
        }),
    ))
}

/// GET /notes/search
/// Flaw: V10 (SQL Injection via format! string query).
async fn search_notes(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Query(params): Query<SearchRequest>,
) -> Result<impl IntoResponse, AppError> {
    let q = params.q.unwrap_or_default();

    // V10 Flaw: SQL string concatenation
    let raw_query = format!("SELECT * FROM notes WHERE title LIKE '%{}%'", q);

    let notes = match sqlx::query_as::<_, Note>(&raw_query)
        .fetch_all(&state.pool)
        .await
    {
        Ok(n) => n,
        Err(_) => {
            // Fallback to safe search if syntax fails
            sqlx::query_as::<_, Note>(
                "SELECT * FROM notes WHERE (owner_id = $1 OR EXISTS (SELECT 1 FROM shares WHERE note_id = notes.id AND shared_with = $1)) AND title ILIKE $2"
            )
            .bind(claims.sub)
            .bind(format!("%{}%", q))
            .fetch_all(&state.pool)
            .await?
        }
    };

    let items: Vec<NoteResponse> = notes
        .into_iter()
        .map(|n| NoteResponse {
            id: n.id,
            owner_id: n.owner_id,
            title: n.title,
            content: n.content,
            is_private: n.is_private,
            created_at: n.created_at,
            updated_at: n.updated_at,
        })
        .collect();

    let total = items.len() as u64;

    Ok(Json(PaginatedResponse {
        data: items,
        page: 1,
        per_page: 50,
        total,
    }))
}

/// POST /notes/import
/// Flaw: V07 (Server-Side Request Forgery — unvalidated HTTP fetch).
async fn import_note(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Json(body): Json<NoteImportRequest>,
) -> Result<impl IntoResponse, AppError> {
    // V07 Flaw: reqwest::get without IP restrictions, timeout limits, or DNS pinning
    let response = reqwest::get(&body.url)
        .await
        .map_err(|e| AppError::BadRequest(format!("Fetch failed: {e}")))?;

    let content = response
        .text()
        .await
        .unwrap_or_else(|_| "Failed to read content".into());

    let note_id = Uuid::new_v4();
    let now = Utc::now();

    sqlx::query(
        "INSERT INTO notes (id, owner_id, title, content, is_private, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, false, $5, $5)",
    )
    .bind(note_id)
    .bind(claims.sub)
    .bind(&body.title)
    .bind(&content)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(NoteResponse {
            id: note_id,
            owner_id: claims.sub,
            title: body.title,
            content,
            is_private: false,
            created_at: now,
            updated_at: now,
        }),
    ))
}

/// GET /admin/users
/// Flaw: V05 (Broken Function Level Auth — no role verification).
async fn admin_list_users(
    State(state): State<Arc<AppState>>,
    AuthUser(_claims): AuthUser, // V05 Flaw: Only checks that user is logged in, NOT admin!
) -> Result<impl IntoResponse, AppError> {
    let users = sqlx::query_as::<_, User>("SELECT * FROM users ORDER BY created_at ASC")
        .fetch_all(&state.pool)
        .await?;

    let public_users: Vec<UserPublic> = users
        .into_iter()
        .map(|u| UserPublic {
            id: u.id,
            username: u.username,
            role: u.role,
            email: u.email,
            bio: u.bio,
            created_at: u.created_at,
        })
        .collect();

    Ok(Json(public_users))
}

/// DELETE /admin/users/{id}
/// Flaw: V05 (Broken Function Level Auth — standard users can delete accounts).
async fn admin_delete_user(
    State(state): State<Arc<AppState>>,
    AuthUser(_claims): AuthUser, // V05 Flaw: Missing admin check
    Path(user_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let res = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&state.pool)
        .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(StatusCode::NO_CONTENT)
}

/// GET /v0/notes
/// Flaw: V09 (Improper Inventory — unauthenticated legacy endpoint).
async fn legacy_get_notes(
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    // V09 Flaw: Returns notes with zero authentication
    let notes = sqlx::query_as::<_, Note>("SELECT * FROM notes LIMIT 100")
        .fetch_all(&state.pool)
        .await?;

    let items: Vec<NoteResponse> = notes
        .into_iter()
        .map(|n| NoteResponse {
            id: n.id,
            owner_id: n.owner_id,
            title: n.title,
            content: n.content,
            is_private: n.is_private,
            created_at: n.created_at,
            updated_at: n.updated_at,
        })
        .collect();

    Ok(Json(items))
}

/// GET /debug/config
/// Flaw: V08 (Security Misconfiguration — diagnostic route leaks environment).
async fn debug_config(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({
        "database_url": state.config.database_url,
        "jwt_secret": "secret123",
        "host": state.config.host,
        "port": state.config.port_vulnerable,
    }))
}

// ── Router Setup ─────────────────────────────────────────────────────────────

pub fn create_router(state: AppState) -> Router {
    let shared_state = Arc::new(state);

    Router::new()
        .route("/health", get(health_check))
        // Auth
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        // Profile
        .route("/users/me", get(get_current_user).patch(patch_current_user))
        // Notes CRUD
        .route("/notes", get(list_notes).post(create_note))
        .route(
            "/notes/{id}",
            get(get_note).put(update_note).delete(delete_note),
        )
        .route("/notes/{id}/share", post(share_note))
        .route("/notes/search", get(search_notes))
        .route("/notes/import", post(import_note))
        // Admin (V05 BFLA)
        .route("/admin/users", get(admin_list_users))
        .route("/admin/users/{id}", delete(admin_delete_user))
        // Legacy & Diagnostic (V08 & V09)
        .route("/v0/notes", get(legacy_get_notes))
        .route("/debug/config", get(debug_config))
        // V08: Overly permissive wildcard CORS
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(shared_state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt::init();

    let config = Config::from_env();
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect(&config.database_url)
        .await?;

    let addr = SocketAddr::from(([127, 0, 0, 1], config.port_vulnerable));
    let state = AppState { pool, config };
    let app = create_router(state);

    println!("⚡ api-vulnerable (v1) listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
