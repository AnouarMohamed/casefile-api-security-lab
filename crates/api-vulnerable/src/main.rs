//! Notes API v1 — deliberately vulnerable implementation.
//!
//! This binary exposes a REST API on the configured `PORT_VULNERABLE` (default 8080)
//! that contains intentional OWASP API Top 10 vulnerabilities for educational use.

#[tokio::main]
async fn main() {
    println!("api-vulnerable: starting on :8080 (stub — routes not yet wired)");
}
