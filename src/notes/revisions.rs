//! Revision history: every version of a note, who produced it, and what changed.
//!
//! History is visible only to people who can *edit* the note (owner and owning
//! team). Read-only viewers from other teams see the current version only:
//! older revisions may hold content that was deliberately removed before the
//! note was shared.

use axum::{Json, extract::State, http::HeaderMap, response::Response};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{
    handlers::{
        ApiPath, ApiQuery, check_version, content_changes, load_visible, lost_race, note_response,
        parse_if_match,
    },
    model::{NoteResponse, NoteRow, Page, Sharing},
    pagination::clamp_limit,
    policy::Access,
    repo::{self, Audit, ContentChange},
};
use crate::{
    AppState,
    auth::Principal,
    error::Problem,
    error::{AppError, AppResult},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevisionAction {
    Created,
    Edited,
    Shared,
    Reverted,
    Deleted,
    Restored,
}

/// Recorded only by the migration that introduced history, for notes that
/// already existed. Never written by the service.
pub const BASELINE_ACTION: &str = "baseline";

/// Every value a revision's `changed` list can hold.
pub const CHANGEABLE_FIELDS: [&str; 5] = ["title", "body", "tags", "team", "sharing"];

impl RevisionAction {
    pub const ALL: [Self; 6] = [
        Self::Created,
        Self::Edited,
        Self::Shared,
        Self::Reverted,
        Self::Deleted,
        Self::Restored,
    ];

    /// Must match the `note_revisions_action` CHECK constraint.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Edited => "edited",
            Self::Shared => "shared",
            Self::Reverted => "reverted",
            Self::Deleted => "deleted",
            Self::Restored => "restored",
        }
    }
}

/// History entry without the snapshot, as listed.
#[derive(Debug, Serialize, sqlx::FromRow, ToSchema)]
pub struct RevisionMeta {
    pub version: i64,
    pub action: String,
    pub editor: String,
    pub changed: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
pub struct RevisionRow {
    #[sqlx(flatten)]
    pub meta: RevisionMeta,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub team: Option<String>,
    pub org_visible: bool,
    pub shared_teams: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RevisionResponse {
    pub note_id: Uuid,
    #[serde(flatten)]
    pub meta: RevisionMeta,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub team: Option<String>,
    pub sharing: Sharing,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct RevisionListParams {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// `GET /v1/notes/{id}/revisions`: newest first, keyset-paginated on version.
#[utoipa::path(
    get,
    path = "/notes/{id}/revisions",
    tag = "revisions",
    summary = "List a note's revisions",
    description = "Newest first. Only for people who can edit the note.",
    params(("id" = Uuid, Path, description = "Note id"), RevisionListParams),
    responses(
        (status = OK, description = "One page of revisions", body = Page<RevisionMeta>),
        (status = BAD_REQUEST, description = "Invalid input", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = FORBIDDEN, description = "Read-only access: history is for editors only", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn list(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(params): ApiQuery<RevisionListParams>,
) -> AppResult<Json<Page<RevisionMeta>>> {
    load_editable(&state, &p, id).await?;
    let limit = clamp_limit(params.limit)?;
    // The cursor is the last version seen. Still opaque to clients by contract.
    let before = params
        .cursor
        .as_deref()
        .map(|c| {
            c.parse::<i64>()
                .map_err(|_| AppError::BadRequest("invalid cursor".into()))
        })
        .transpose()?;

    let mut items = repo::list_revisions(&state.pool, id, before, limit).await?;
    let next_cursor = if items.len() > limit as usize {
        items.truncate(limit as usize);
        items.last().map(|r| r.version.to_string())
    } else {
        None
    };
    Ok(Json(Page { items, next_cursor }))
}

/// `GET /v1/notes/{id}/revisions/{version}`: the full snapshot at that version.
#[utoipa::path(
    get,
    path = "/notes/{id}/revisions/{version}",
    tag = "revisions",
    summary = "Fetch one revision",
    description = "Full snapshot of the note at that version.",
    params(("id" = Uuid, Path, description = "Note id"), ("version" = i64, Path, description = "Revision (note version) number")),
    responses(
        (status = OK, description = "The revision", body = RevisionResponse),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = FORBIDDEN, description = "Read-only access: history is for editors only", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn get(
    State(state): State<AppState>,
    p: Principal,
    ApiPath((id, version)): ApiPath<(Uuid, i64)>,
) -> AppResult<Json<RevisionResponse>> {
    load_editable(&state, &p, id).await?;
    let rev = repo::find_revision(&state.pool, id, version)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(RevisionResponse {
        note_id: id,
        meta: rev.meta,
        title: rev.title,
        body: rev.body,
        tags: rev.tags,
        team: rev.team,
        sharing: Sharing {
            org_wide: rev.org_visible,
            teams: rev.shared_teams,
        },
    }))
}

/// `POST /v1/notes/{id}/revisions/{version}/revert`: restore that version's
/// title, body and tags as a NEW version (history is append-only). Team and
/// sharing are deliberately left alone: reverting content must not silently
/// change who can see the note. Requires `If-Match` like any other write.
#[utoipa::path(
    post,
    path = "/notes/{id}/revisions/{version}/revert",
    tag = "revisions",
    summary = "Revert to a revision",
    description = "Restores that version's title, body and tags as a new version. Team and sharing are not changed. If the note already has that content, nothing is written and the note is returned at its current version.",
    params(("id" = Uuid, Path, description = "Note id"), ("version" = i64, Path, description = "Revision (note version) number"), ("If-Match" = String, Header, description = "The ETag you last read, e.g. \"3\"")),
    responses(
        (status = OK, description = "Note after the revert", body = NoteResponse, headers(("ETag" = String, description = "The note's version as a strong ETag, e.g. \"3\""))),
        (status = BAD_REQUEST, description = "Malformed If-Match", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = FORBIDDEN, description = "The caller can see the note but may not do this", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_FAILED, description = "Stale If-Match: the ETag header and current_version give the current version", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_REQUIRED, description = "If-Match header is required", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn revert(
    State(state): State<AppState>,
    p: Principal,
    ApiPath((id, version)): ApiPath<(Uuid, i64)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let expected = parse_if_match(&headers)?;
    let current = load_editable(&state, &p, id).await?;
    let rev = repo::find_revision(&state.pool, id, version)
        .await?
        .ok_or(AppError::NotFound)?;
    check_version(&current, expected)?;

    let change = ContentChange {
        title: rev.title,
        body: rev.body,
        tags: rev.tags,
        team: current.team.clone(),
    };
    let changed = content_changes(&current, &change);
    if changed.is_empty() {
        return Ok(note_response(current, &p));
    }
    let audit = Audit {
        editor: p.username(),
        action: RevisionAction::Reverted,
        changed,
    };
    match repo::update_content(&state.pool, id, expected, change, audit).await? {
        Some(row) => Ok(note_response(row, &p)),
        None => Err(lost_race(&state, id).await),
    }
}

/// A live note the caller can edit. Invisible notes are 404; read-only ones 403.
async fn load_editable(state: &AppState, p: &Principal, id: Uuid) -> AppResult<NoteRow> {
    let note = load_visible(state, p, id).await?;
    if note.access_for(p) < Access::Write {
        return Err(AppError::Forbidden(
            "revision history is only available to people who can edit this note".into(),
        ));
    }
    Ok(note)
}
