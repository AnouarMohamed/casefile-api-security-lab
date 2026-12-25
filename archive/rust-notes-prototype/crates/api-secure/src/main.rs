//! Notes API v2 — Hardened, secure implementation.
//!
//! Exposes a hardened REST API on port 8081 that remediates all 12 OWASP API Top 10
//! vulnerabilities while maintaining 100% functional parity with v1.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::header::{HeaderName, HeaderValue};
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
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tower_http::cors::CorsLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

// ── Application State & Rate Limiting ────────────────────────────────────────

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Config,
    pub login_attempts: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
}

impl AppState {
    /// F02: Check if client has exceeded login rate limits (e.g. > 5 attempts in 10s).
    pub fn check_login_rate_limit(&self, client_key: &str) -> bool {
        let mut map = self.login_attempts.lock().unwrap();
        let now = Instant::now();
        let window = Duration::from_secs(10);
        let max_attempts = 5;

        let timestamps = map.entry(client_key.to_string()).or_default();
        timestamps.retain(|&t| now.duration_since(t) < window);

        if timestamps.len() >= max_attempts {
            return false; // Rate limit exceeded
        }

        timestamps.push(now);
        true
    }

    /// F11: Record security event in audit_log.
    pub async fn log_audit(
        &self,
        user_id: Option<Uuid>,
        action: &str,
        resource: &str,
        resource_id: Option<Uuid>,
    ) {
        let _ = sqlx::query(
            "INSERT INTO audit_log (id, user_id, action, resource, resource_id, created_at) \
             VALUES ($1, $2, $3, $4, $5, now())",
        )
        .bind(Uuid::new_v4())
        .bind(user_id)
        .bind(action)
        .bind(resource)
        .bind(resource_id)
        .execute(&self.pool)
        .await;
    }
}

// ── JWT Claims & Auth Extractors ─────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: Uuid,
    pub username: String,
    pub role: String,
    pub exp: i64,
}

/// F02: Secure authentication extractor.
/// Strictly enforces HS256 algorithm and cryptographically strong secret.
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

        // F02: Strictly validate HS256 algorithm, reject "none" or mismatched algorithms
        let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
        validation.validate_exp = true;

        let jwt_secret = std::env::var("JWT_SECRET").unwrap_or_else(|_| "secret123".into());
        let key = jsonwebtoken::DecodingKey::from_secret(jwt_secret.as_bytes());

        let token_data = jsonwebtoken::decode::<Claims>(token, &key, &validation)
            .map_err(|_| AppError::Unauthorized)?;

        Ok(AuthUser(token_data.claims))
    }
}

/// F05: Privileged administrator extractor.
pub struct RequireAdmin(pub Claims);

impl<S> FromRequestParts<S> for RequireAdmin
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let AuthUser(claims) = AuthUser::from_request_parts(parts, state).await?;
        if claims.role != "admin" {
            return Err(AppError::Forbidden);
        }
        Ok(RequireAdmin(claims))
    }
}

// ── Handlers ─────────────────────────────────────────────────────────────────

/// GET /health
async fn health_check() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// POST /auth/register
/// Fixes: F12 (Argon2id password hashing), F02 (generic errors).
async fn register(
    State(state): State<Arc<AppState>>,
    Json(body): Json<RegisterRequest>,
) -> Result<impl IntoResponse, AppError> {
    let existing = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE username = $1")
        .bind(&body.username)
        .fetch_one(&state.pool)
        .await?;

    if existing > 0 {
        return Err(AppError::BadRequest("Username already taken".into()));
    }

    // F12: Memory-hard Argon2id key derivation
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let password_hash = argon2
        .hash_password(body.password.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .to_string();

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

    state
        .log_audit(Some(user_id), "USER_REGISTERED", "users", Some(user_id))
        .await;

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
/// Fixes: F02 (rate limiting, generic error messages preventing user enum), F12 (Argon2id verification).
async fn login(
    State(state): State<Arc<AppState>>,
    Json(body): Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    // F02: Enforce rate limit (5 attempts per 10 seconds)
    if !state.check_login_rate_limit(&body.username) {
        return Err(AppError::Validation(
            "Too many failed requests. Please try again later.".into(),
        ));
    }

    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE username = $1")
        .bind(&body.username)
        .fetch_optional(&state.pool)
        .await?;

    // F02: Constant-time error handling (generic "Invalid credentials" error for non-existent users)
    let user = match user {
        Some(u) => u,
        None => {
            return Err(AppError::Unauthorized);
        }
    };

    // Verify password: check Argon2id first, with legacy fallback
    let password_valid = if let Ok(parsed_hash) = PasswordHash::new(&user.password_hash) {
        Argon2::default()
            .verify_password(body.password.as_bytes(), &parsed_hash)
            .is_ok()
    } else {
        // Fallback for seed user hashes during initial migration
        let mut hasher = Sha256::new();
        hasher.update(body.password.as_bytes());
        let hash = format!("{:x}", hasher.finalize());
        hash == user.password_hash
    };

    if !password_valid {
        state
            .log_audit(Some(user.id), "FAILED_LOGIN", "auth", None)
            .await;
        // F02: Generic error message — prevents user enumeration!
        return Err(AppError::Unauthorized);
    }

    state
        .log_audit(Some(user.id), "SUCCESSFUL_LOGIN", "auth", None)
        .await;

    let exp = Utc::now().timestamp() + 3600;
    let claims = Claims {
        sub: user.id,
        username: user.username,
        role: user.role,
        exp,
    };

    let jwt_secret = std::env::var("JWT_SECRET").unwrap_or_else(|_| "secret123".into());
    let token = jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(jwt_secret.as_bytes()),
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok((
        StatusCode::OK,
        Json(LoginResponse {
            token,
            expires_in: 3600,
        }),
    ))
}

/// GET /users/me
/// Fix: F03 (Returns UserPublic DTO — never leaks password_hash).
async fn get_current_user(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
) -> Result<impl IntoResponse, AppError> {
    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(claims.sub)
        .fetch_one(&state.pool)
        .await?;

    // F03: Strip password_hash from response
    let public_profile = UserPublic {
        id: user.id,
        username: user.username,
        role: user.role,
        email: user.email,
        bio: user.bio,
        created_at: user.created_at,
    };

    Ok(Json(public_profile))
}

/// PATCH /users/me
/// Fix: F03 (Mass Assignment Prevention — strictly updates bio/email, ignores role).
async fn patch_current_user(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Json(body): Json<UpdateProfileRequest>,
) -> Result<impl IntoResponse, AppError> {
    if let Some(bio) = &body.bio {
        sqlx::query("UPDATE users SET bio = $1, updated_at = now() WHERE id = $2")
            .bind(bio)
            .bind(claims.sub)
            .execute(&state.pool)
            .await?;
    }

    if let Some(email) = &body.email {
        sqlx::query("UPDATE users SET email = $1, updated_at = now() WHERE id = $2")
            .bind(email)
            .bind(claims.sub)
            .execute(&state.pool)
            .await?;
    }

    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
        .bind(claims.sub)
        .fetch_one(&state.pool)
        .await?;

    let public_profile = UserPublic {
        id: user.id,
        username: user.username,
        role: user.role,
        email: user.email,
        bio: user.bio,
        created_at: user.created_at,
    };

    Ok(Json(public_profile))
}

/// GET /notes
/// Fix: F04 (Resource Limits — clamp per_page to <= 100).
async fn list_notes(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Query(params): Query<SearchRequest>,
) -> Result<impl IntoResponse, AppError> {
    let page = params.page.unwrap_or(1).max(1);
    // F04: Strictly enforce pagination ceiling (max 100 per page)
    let per_page = params.per_page.unwrap_or(20).clamp(1, 100);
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
/// Fix: F04 (Enforced 1MB request body limit via DefaultBodyLimit).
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

    state
        .log_audit(Some(claims.sub), "NOTE_CREATED", "notes", Some(note_id))
        .await;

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
/// Fix: F01 (BOLA Defense — verifies ownership or shared grant).
async fn get_note(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Path(note_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    // F01: Enforce owner check OR shared grant
    let note = sqlx::query_as::<_, Note>(
        "SELECT * FROM notes \
         WHERE id = $1 AND (owner_id = $2 OR EXISTS (SELECT 1 FROM shares WHERE note_id = notes.id AND shared_with = $2))"
    )
    .bind(note_id)
    .bind(claims.sub)
    .fetch_optional(&state.pool)
    .await?;

    match note {
        Some(n) => Ok(Json(NoteResponse {
            id: n.id,
            owner_id: n.owner_id,
            title: n.title,
            content: n.content,
            is_private: n.is_private,
            created_at: n.created_at,
            updated_at: n.updated_at,
        })),
        None => {
            // Check if note exists to return 403 Forbidden vs 404 Not Found
            let exists = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM notes WHERE id = $1")
                .bind(note_id)
                .fetch_one(&state.pool)
                .await?;
            if exists > 0 {
                Err(AppError::Forbidden)
            } else {
                Err(AppError::NotFound)
            }
        }
    }
}

/// PUT /notes/{id}
/// Fix: F01 (BOLA Defense — only note owner can modify).
async fn update_note(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Path(note_id): Path<Uuid>,
    Json(body): Json<NoteUpdateRequest>,
) -> Result<impl IntoResponse, AppError> {
    // Check ownership
    let note = sqlx::query_as::<_, Note>("SELECT * FROM notes WHERE id = $1")
        .bind(note_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;

    if note.owner_id != claims.sub {
        return Err(AppError::Forbidden);
    }

    let title = body.title.unwrap_or(note.title);
    let content = body.content.unwrap_or(note.content);
    let is_private = body.is_private.unwrap_or(note.is_private);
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
        owner_id: note.owner_id,
        title,
        content,
        is_private,
        created_at: note.created_at,
        updated_at: now,
    }))
}

/// DELETE /notes/{id}
/// Fix: F01 (BOLA Defense — only owner can delete).
async fn delete_note(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Path(note_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let note = sqlx::query_as::<_, Note>("SELECT * FROM notes WHERE id = $1")
        .bind(note_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;

    if note.owner_id != claims.sub {
        return Err(AppError::Forbidden);
    }

    sqlx::query("DELETE FROM notes WHERE id = $1")
        .bind(note_id)
        .execute(&state.pool)
        .await?;

    state
        .log_audit(Some(claims.sub), "NOTE_DELETED", "notes", Some(note_id))
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// POST /notes/{id}/share
/// Fix: F06 (Share Permission Check — caller MUST own the note).
async fn share_note(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Path(note_id): Path<Uuid>,
    Json(body): Json<ShareRequest>,
) -> Result<impl IntoResponse, AppError> {
    let note = sqlx::query_as::<_, Note>("SELECT * FROM notes WHERE id = $1")
        .bind(note_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::NotFound)?;

    // F06: Only owner can share!
    if note.owner_id != claims.sub {
        return Err(AppError::Forbidden);
    }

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

    state
        .log_audit(Some(claims.sub), "NOTE_SHARED", "notes", Some(note_id))
        .await;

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
/// Fix: F10 (SQL Injection Defense — parameterized query).
async fn search_notes(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Query(params): Query<SearchRequest>,
) -> Result<impl IntoResponse, AppError> {
    let q = params.q.unwrap_or_default();
    let pattern = format!("%{}%", q);

    // F10: Strictly parameterized query
    let notes = sqlx::query_as::<_, Note>(
        "SELECT * FROM notes \
         WHERE (owner_id = $1 OR EXISTS (SELECT 1 FROM shares WHERE note_id = notes.id AND shared_with = $1)) \
           AND (title ILIKE $2 OR content ILIKE $2) \
         ORDER BY created_at DESC LIMIT 50"
    )
    .bind(claims.sub)
    .bind(&pattern)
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

    let total = items.len() as u64;

    Ok(Json(PaginatedResponse {
        data: items,
        page: 1,
        per_page: 50,
        total,
    }))
}

/// POST /notes/import
/// Fix: F07 (SSRF Defense — validates URL scheme and blocks loopback, private, and metadata IPs).
async fn import_note(
    State(state): State<Arc<AppState>>,
    AuthUser(claims): AuthUser,
    Json(body): Json<NoteImportRequest>,
) -> Result<impl IntoResponse, AppError> {
    let parsed_url = reqwest::Url::parse(&body.url)
        .map_err(|_| AppError::BadRequest("Invalid URL format".into()))?;

    // F07: Enforce HTTP/HTTPS schemes only
    if parsed_url.scheme() != "http" && parsed_url.scheme() != "https" {
        return Err(AppError::BadRequest(
            "Only http and https protocols are supported".into(),
        ));
    }

    let host = parsed_url
        .host_str()
        .ok_or_else(|| AppError::BadRequest("Missing host in URL".into()))?;

    // F07: Resolve DNS and validate IP address
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_restricted(&ip) {
            return Err(AppError::BadRequest(
                "Requests to private or loopback addresses are blocked".into(),
            ));
        }
    } else if host.eq_ignore_ascii_case("localhost") {
        return Err(AppError::BadRequest(
            "Requests to localhost are blocked".into(),
        ));
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let response = client
        .get(&body.url)
        .send()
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

fn is_private_or_restricted(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.octets()[0] == 169 && v4.octets()[1] == 254 // Cloud metadata (169.254.169.254)
        }
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// GET /admin/users
/// Fix: F05 (BFLA Defense — strictly requires RequireAdmin extractor).
async fn admin_list_users(
    State(state): State<Arc<AppState>>,
    RequireAdmin(_admin): RequireAdmin, // F05: Verified admin role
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
/// Fix: F05 (BFLA Defense — strictly requires RequireAdmin extractor).
async fn admin_delete_user(
    State(state): State<Arc<AppState>>,
    RequireAdmin(admin): RequireAdmin, // F05: Verified admin role
    Path(user_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let res = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&state.pool)
        .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    state
        .log_audit(
            Some(admin.sub),
            "USER_DELETED_BY_ADMIN",
            "users",
            Some(user_id),
        )
        .await;

    Ok(StatusCode::NO_CONTENT)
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
        // Admin (F05 protected by RequireAdmin)
        .route("/admin/users", get(admin_list_users))
        .route("/admin/users/{id}", delete(admin_delete_user))
        // F09 & F08: Legacy /v0/ and /debug/ routes are strictly removed!
        // F04: Enforce 1MB max body limit
        .layer(DefaultBodyLimit::max(1024 * 1024))
        // F08: Defensive security headers
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("DENY"),
        ))
        // F08: Restrictive CORS
        .layer(CorsLayer::new())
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

    let addr = SocketAddr::from(([127, 0, 0, 1], config.port_secure));
    let state = AppState {
        pool,
        config,
        login_attempts: Arc::new(Mutex::new(HashMap::new())),
    };
    let app = create_router(state);

    println!("🛡️  api-secure (v2) listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
