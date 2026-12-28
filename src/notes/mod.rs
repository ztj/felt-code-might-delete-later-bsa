pub mod handlers;
pub mod model;
pub mod pagination;
pub mod policy;
pub mod repo;

use axum::{
    Router,
    routing::{get, post, put},
};

use crate::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/notes", get(handlers::list).post(handlers::create))
        .route(
            "/notes/{id}",
            get(handlers::get)
                .patch(handlers::update)
                .delete(handlers::delete),
        )
        .route("/notes/{id}/sharing", put(handlers::update_sharing))
        .route("/notes/{id}/restore", post(handlers::restore))
}

/// A note's ETag is its version number, quoted (a strong validator).
pub fn etag(version: i64) -> String {
    format!("\"{version}\"")
}
