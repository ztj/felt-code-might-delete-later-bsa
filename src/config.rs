use anyhow::{Context, Result};

/// Runtime configuration, read from the environment.
#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: String,
    pub db_max_connections: u32,
    pub run_migrations: bool,
    /// PEM-encoded Ed25519 public key of the identity provider that signs tokens.
    pub jwt_public_key_path: String,
    pub jwt_issuer: String,
    pub jwt_audience: String,
}

pub const DEFAULT_ISSUER: &str = "notes-dev-issuer";
pub const DEFAULT_AUDIENCE: &str = "notes-service";

impl Config {
    /// # Errors
    ///
    /// Fails if a required variable is missing or a value does not parse.
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            database_url: required("DATABASE_URL")?,
            bind_addr: optional("BIND_ADDR", "127.0.0.1:8080"),
            db_max_connections: optional("DB_MAX_CONNECTIONS", "10")
                .parse()
                .context("DB_MAX_CONNECTIONS must be a positive integer")?,
            run_migrations: optional("RUN_MIGRATIONS", "true")
                .parse()
                .context("RUN_MIGRATIONS must be true or false")?,
            jwt_public_key_path: required("JWT_PUBLIC_KEY_PATH")?,
            jwt_issuer: optional("JWT_ISSUER", DEFAULT_ISSUER),
            jwt_audience: optional("JWT_AUDIENCE", DEFAULT_AUDIENCE),
        })
    }
}

fn required(key: &str) -> Result<String> {
    std::env::var(key).with_context(|| format!("environment variable {key} is required"))
}

fn optional(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}
