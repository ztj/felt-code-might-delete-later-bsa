pub mod auth;
pub mod config;
pub mod error;
pub mod notes;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower_http::trace::TraceLayer;

use crate::auth::{JwtVerifier, Principal};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Largest accepted request body. A max-size note body is 100k chars (up to ~400 KB UTF-8).
const MAX_REQUEST_BYTES: usize = 512 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub verifier: Arc<JwtVerifier>,
}

pub fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .nest(
            "/v1",
            Router::new().route("/me", get(me)).merge(notes::routes()),
        )
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Liveness + database reachability. Unauthenticated.
async fn health(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    match sqlx::query("SELECT 1").execute(&state.pool).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "status": "ok" }))),
        Err(e) => {
            tracing::warn!(error = %e, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "database unavailable" })),
            )
        }
    }
}

/// Echo the caller's identity as this service understands it. Handy for debugging tokens.
async fn me(p: Principal) -> Json<Value> {
    Json(json!({
        "username": p.username,
        "teams": p.teams,
        "permissions": p.perms,
    }))
}
