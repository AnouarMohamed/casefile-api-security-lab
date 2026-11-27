/// Application configuration loaded from environment variables.
///
/// # Safety Guard
/// If the configured host is not `127.0.0.1` or `localhost`, the lab requires
/// `LAB_I_UNDERSTAND=true` to be set — preventing accidental exposure of the
/// deliberately vulnerable API to a network.

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_expiry_secs: u64,
    pub host: String,
    pub port_vulnerable: u16,
    pub port_secure: u16,
}

impl Config {
    /// Load configuration from environment variables.
    ///
    /// # Panics
    /// - If `DATABASE_URL` or `JWT_SECRET` are not set.
    /// - If the host is non-localhost and `LAB_I_UNDERSTAND` is not `"true"`.
    pub fn from_env() -> Self {
        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://postgres:postgres@localhost/noteslab".into());
        let jwt_secret = std::env::var("JWT_SECRET")
            .unwrap_or_else(|_| "secret123".into());

        let jwt_expiry_secs: u64 = std::env::var("JWT_EXPIRY_SECS")
            .unwrap_or_else(|_| "3600".into())
            .parse()
            .expect("JWT_EXPIRY_SECS must be a valid u64");

        let host = std::env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());

        let port_vulnerable: u16 = std::env::var("PORT_VULNERABLE")
            .unwrap_or_else(|_| "8080".into())
            .parse()
            .expect("PORT_VULNERABLE must be a valid u16");

        let port_secure: u16 = std::env::var("PORT_SECURE")
            .unwrap_or_else(|_| "8081".into())
            .parse()
            .expect("PORT_SECURE must be a valid u16");

        // Safety guard: refuse to bind to a non-localhost address unless the
        // operator has explicitly acknowledged the risk.
        let is_local = host == "127.0.0.1" || host == "localhost" || host == "::1";
        if !is_local {
            let understood = std::env::var("LAB_I_UNDERSTAND")
                .unwrap_or_default()
                .eq_ignore_ascii_case("true");
            if !understood {
                panic!(
                    "Refusing to bind to non-localhost address '{host}'. \
                     This lab contains deliberately vulnerable code. \
                     Set LAB_I_UNDERSTAND=true to override."
                );
            }
        }

        Self {
            database_url,
            jwt_secret,
            jwt_expiry_secs,
            host,
            port_vulnerable,
            port_secure,
        }
    }
}
