use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use validator::Validate;

// ── Auth ──────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(length(min = 3, max = 32))]
    pub username: String,
    #[validate(length(min = 8, max = 128))]
    pub password: String,
    #[validate(email)]
    pub email: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub expires_in: u64,
}

// ── Users ─────────────────────────────────────────────────────────────

/// Public view of a user — never exposes `password_hash`.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct UserPublic {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub email: Option<String>,
    pub bio: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct UpdateProfileRequest {
    #[validate(length(max = 500))]
    pub bio: Option<String>,
    #[validate(email)]
    pub email: Option<String>,
}

// ── Notes ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Validate)]
pub struct NoteCreateRequest {
    #[validate(length(min = 1, max = 200))]
    pub title: String,
    #[validate(length(max = 10_000))]
    pub content: String,
    pub is_private: Option<bool>,
}

#[derive(Debug, Deserialize, Validate)]
pub struct NoteUpdateRequest {
    #[validate(length(min = 1, max = 200))]
    pub title: Option<String>,
    #[validate(length(max = 10_000))]
    pub content: Option<String>,
    pub is_private: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct NoteResponse {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub title: String,
    pub content: String,
    pub is_private: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

// ── Sharing ───────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ShareRequest {
    pub note_id: Uuid,
    pub shared_with: Uuid,
}

// ── Import ────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Validate)]
pub struct NoteImportRequest {
    /// URL to fetch note content from (potential SSRF vector in v1).
    #[validate(url)]
    pub url: String,
    #[validate(length(min = 1, max = 200))]
    pub title: String,
}

// ── Search & Pagination ───────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct SearchRequest {
    pub q: Option<String>,
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T: Serialize> {
    pub data: Vec<T>,
    pub page: u32,
    pub per_page: u32,
    pub total: u64,
}
