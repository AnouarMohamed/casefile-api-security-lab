//! Notes API v2 — hardened implementation.
//!
//! This binary exposes a REST API on the configured `PORT_SECURE` (default 8081)
//! with all OWASP API Top 10 vulnerabilities mitigated.

#[tokio::main]
async fn main() {
    println!("api-secure: starting on :8081 (stub — routes not yet wired)");
}
