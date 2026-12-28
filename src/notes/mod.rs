pub mod handlers;
pub mod model;
pub mod pagination;
pub mod policy;
pub mod repo;
pub mod revisions;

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
        .route("/notes/{id}/revisions", get(revisions::list))
        .route("/notes/{id}/revisions/{version}", get(revisions::get))
        .route(
            "/notes/{id}/revisions/{version}/revert",
            post(revisions::revert),
        )
}

/// A note's ETag is its version number, quoted (a strong validator).
pub fn etag(version: i64) -> String {
    format!("\"{version}\"")
}
