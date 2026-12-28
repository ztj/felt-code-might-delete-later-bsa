pub mod handlers;
pub mod model;
pub mod pagination;
pub mod policy;
pub mod repo;
pub mod revisions;

use utoipa_axum::{router::OpenApiRouter, routes};

use crate::AppState;

/// Routes are registered through `utoipa_axum::routes!`, which adds each
/// handler to the router AND its `#[utoipa::path]` to the `OpenAPI` document in
/// one step, so the published spec cannot drift from what is actually served.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(handlers::list, handlers::create))
        .routes(routes!(handlers::get, handlers::update, handlers::delete))
        .routes(routes!(handlers::update_sharing))
        .routes(routes!(handlers::restore))
        .routes(routes!(revisions::list))
        .routes(routes!(revisions::get))
        .routes(routes!(revisions::revert))
}

/// A note's `ETag` is its version number, quoted (a strong validator).
pub fn etag(version: i64) -> String {
    format!("\"{version}\"")
}
