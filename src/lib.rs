pub mod auth;
pub mod config;
pub mod error;
mod notes;
mod spec;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{StatusCode, header},
    response::Html,
    routing::get,
};
use serde::Serialize;
use sqlx::PgPool;
use tower_http::trace::TraceLayer;
use utoipa::{
    Modify, OpenApi, ToSchema,
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    auth::{JwtVerifier, Principal},
    error::{AppError, Problem},
    spec::Facts,
};

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Largest accepted request body. A max-size note body is 100k chars (up to ~400 KB UTF-8).
const MAX_REQUEST_BYTES: usize = 512 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub verifier: Arc<JwtVerifier>,
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "notes-service",
        description = "Notes shared among small teams. Every endpoint except /healthz \
                       needs a bearer JWT issued by the identity provider; identity, \
                       team membership and permissions come from its claims. Writes to \
                       an existing note require If-Match with the note's current ETag.",
    ),
    modifiers(&BearerJwt),
    security(("bearer" = [])),
    tags(
        (name = "notes", description = "Create, read, update, share and delete notes"),
        (name = "revisions", description = "Version history of a note (editors only)"),
        (name = "meta", description = "Identity and health"),
    )
)]
struct ApiDoc;

struct BearerJwt;

impl Modify for BearerJwt {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                "bearer",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT")
                        .description(Some(
                            "EdDSA-signed JWT with `sub`, `teams` and `perms` claims",
                        ))
                        .build(),
                ),
            );
    }
}

fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(health))
        .nest(
            "/v1",
            OpenApiRouter::new()
                .routes(routes!(me))
                .merge(notes::routes()),
        )
}

/// The router with its finished `OpenAPI` document. [`Facts`] runs here, not
/// as an `#[openapi(modifiers)]`, because those run before routes are added.
fn router_and_spec() -> (Router<AppState>, utoipa::openapi::OpenApi) {
    let (router, mut spec) = api_router().split_for_parts();
    Facts.modify(&mut spec);
    (router, spec)
}

/// The `OpenAPI` document for exactly the routes [`build_app`] serves.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    router_and_spec().1
}

/// The complete HTTP service: API routes, `/openapi.json`, `/docs`, and middleware.
///
/// # Panics
///
/// Only if the generated `OpenAPI` document cannot be serialized to JSON, which
/// would be a bug in the annotations caught by the test suite.
pub fn build_app(state: AppState) -> Router {
    let (router, spec) = router_and_spec();
    let spec_json = spec.to_pretty_json().expect("OpenAPI document serializes");

    router
        .route(
            "/openapi.json",
            get(move || async move { ([(header::CONTENT_TYPE, "application/json")], spec_json) }),
        )
        .route("/docs", get(|| async { Html(SWAGGER_UI) }))
        // Off the documented surface errors are still problem+json.
        .fallback(|| async { AppError::NotFound })
        .method_not_allowed_fallback(|| async { AppError::MethodNotAllowed })
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Swagger UI loaded from a CDN: keeps the build free of asset downloads.
/// Paste a token from dev/tokens/ into "Authorize" to try requests.
const SWAGGER_UI: &str = r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>notes-service API</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    SwaggerUIBundle({ url: "/openapi.json", dom_id: "#swagger-ui", persistAuthorization: true });
  </script>
</body>
</html>"##;

#[derive(Serialize, ToSchema)]
struct Health {
    #[schema(example = "ok")]
    status: &'static str,
}

/// Liveness + database reachability. Unauthenticated.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "meta",
    summary = "Health check",
    security(()),
    responses(
        (status = OK, description = "Service and database are up", body = Health),
        (status = SERVICE_UNAVAILABLE, description = "Database unreachable", body = Health),
    )
)]
async fn health(State(state): State<AppState>) -> (StatusCode, Json<Health>) {
    match sqlx::query("SELECT 1").execute(&state.pool).await {
        Ok(_) => (StatusCode::OK, Json(Health { status: "ok" })),
        Err(e) => {
            tracing::warn!(error = %e, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(Health {
                    status: "database unavailable",
                }),
            )
        }
    }
}

#[derive(Serialize, ToSchema)]
struct Me {
    username: String,
    teams: Vec<String>,
    permissions: Vec<String>,
}

/// Echo the caller's identity as this service understands it. Handy for debugging tokens.
#[utoipa::path(
    get,
    path = "/me",
    tag = "meta",
    summary = "Who am I",
    responses(
        (status = OK, description = "The caller's identity from the token", body = Me),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token",
         body = Problem, content_type = "application/problem+json"),
    )
)]
async fn me(p: Principal) -> Json<Me> {
    Json(Me {
        username: p.username().to_owned(),
        teams: p.teams().to_vec(),
        permissions: p.perms().to_vec(),
    })
}
