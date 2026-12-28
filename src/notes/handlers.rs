use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use uuid::Uuid;

use super::{
    etag,
    model::{
        CreateNote, ListParams, NoteResponse, NoteRow, NoteSummary, Page, SharingUpdate,
        UpdateNote, normalize_tags, normalize_teams, validate_body, validate_owning_team,
        validate_title,
    },
    pagination::{Cursor, clamp_limit},
    policy::{Access, is_narrowing},
    repo::{self, Audit, ContentChange, NewNote},
    revisions::RevisionAction,
};
use crate::{
    AppState,
    auth::{PERM_SHARE, Principal},
    error::{AppError, AppResult},
};

// Extractor wrappers so malformed input yields our problem+json errors.
#[derive(FromRequest)]
#[from_request(via(axum::Json), rejection(AppError))]
pub struct ApiJson<T>(pub T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(AppError))]
pub struct ApiQuery<T>(pub T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(AppError))]
pub struct ApiPath<T>(pub T);

pub async fn create(
    State(state): State<AppState>,
    p: Principal,
    ApiJson(req): ApiJson<CreateNote>,
) -> AppResult<Response> {
    let note = NewNote {
        owner: p.username.clone(),
        team: validate_owning_team(&p, req.team)?,
        title: validate_title(&req.title)?,
        body: validate_body(req.body)?,
        tags: normalize_tags(req.tags)?,
    };
    let row = repo::insert(&state.pool, note).await?;
    let location = format!("/v1/notes/{}", row.id);
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        note_response(row, &p),
    )
        .into_response())
}

pub async fn list(
    State(state): State<AppState>,
    p: Principal,
    ApiQuery(params): ApiQuery<ListParams>,
) -> AppResult<Json<Page<NoteSummary>>> {
    let limit = clamp_limit(params.limit)?;
    let after = params.cursor.as_deref().map(Cursor::decode).transpose()?;
    let mut rows = repo::list(&state.pool, &p, &params, after, limit).await?;

    let next_cursor = if rows.len() > limit as usize {
        rows.truncate(limit as usize);
        rows.last().map(|r| {
            Cursor {
                updated_at: r.updated_at,
                id: r.id,
            }
            .encode()
        })
    } else {
        None
    };

    Ok(Json(Page {
        items: rows.into_iter().map(|r| NoteSummary::new(r, &p)).collect(),
        next_cursor,
    }))
}

pub async fn get(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let row = load_visible(&state, &p, id).await?;
    if let Some(value) = headers.get(header::IF_NONE_MATCH)
        && if_none_match_hits(value, row.version)
    {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, etag(row.version))],
        )
            .into_response());
    }
    Ok(note_response(row, &p))
}

pub async fn update(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UpdateNote>,
) -> AppResult<Response> {
    let expected = parse_if_match(&headers)?;
    if req.is_empty() {
        return Err(AppError::BadRequest("request contains no changes".into()));
    }
    let current = load_visible(&state, &p, id).await?;
    let access = current.access_for(&p);
    if access < Access::Write {
        return Err(AppError::Forbidden(
            "you have read-only access to this note".into(),
        ));
    }
    check_version(&current, expected)?;

    let team = match req.team {
        None => current.team.clone(),
        Some(new_team) => {
            if access != Access::Owner {
                return Err(AppError::Forbidden(
                    "only the owner can move a note between teams".into(),
                ));
            }
            validate_owning_team(&p, new_team)?
        }
    };
    let change = ContentChange {
        title: match req.title {
            Some(t) => validate_title(&t)?,
            None => current.title.clone(),
        },
        body: match req.body {
            Some(b) => validate_body(b)?,
            None => current.body.clone(),
        },
        tags: match req.tags {
            Some(t) => normalize_tags(t)?,
            None => current.tags.clone(),
        },
        team,
    };

    // Writing identical values would mint a version (and a revision) that
    // changes nothing; treat it as an idempotent no-op instead.
    let changed = content_changes(&current, &change);
    if changed.is_empty() {
        return Ok(note_response(current, &p));
    }
    let audit = Audit {
        editor: &p.username,
        action: RevisionAction::Edited,
        changed,
    };
    match repo::update_content(&state.pool, id, expected, change, audit).await? {
        Some(row) => Ok(note_response(row, &p)),
        None => Err(lost_race(&state, id).await),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
    headers: HeaderMap,
) -> AppResult<StatusCode> {
    let expected = parse_if_match(&headers)?;
    let current = load_visible(&state, &p, id).await?;
    if current.access_for(&p) != Access::Owner {
        return Err(AppError::Forbidden(
            "only the owner can delete a note".into(),
        ));
    }
    check_version(&current, expected)?;
    match repo::soft_delete(&state.pool, id, expected, &p.username).await? {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(lost_race(&state, id).await),
    }
}

/// Undo a soft delete. Owner only. Deleted notes are invisible to everyone
/// else, so to them this is a 404 like any other unknown note.
pub async fn restore(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
) -> AppResult<Response> {
    let row = repo::find(&state.pool, id)
        .await?
        .filter(|r| r.owner == p.username)
        .ok_or(AppError::NotFound)?;
    if row.deleted_at.is_none() {
        return Err(AppError::Conflict("note is not deleted".into()));
    }
    match repo::restore(&state.pool, id, &p.username).await? {
        Some(row) => Ok(note_response(row, &p)),
        None => Err(AppError::Conflict("note is not deleted".into())),
    }
}

/// Replace who outside the owning team can read the note.
///
/// Requires edit access. Widening visibility additionally requires the
/// `notes:share` permission; narrowing it never does, so anyone who can edit
/// a note can always pull back an over-broad share.
pub async fn update_sharing(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<SharingUpdate>,
) -> AppResult<Response> {
    let expected = parse_if_match(&headers)?;
    let current = load_visible(&state, &p, id).await?;
    if current.access_for(&p) < Access::Write {
        return Err(AppError::Forbidden(
            "you have read-only access to this note".into(),
        ));
    }
    let teams = normalize_teams(req.teams)?;
    let narrowing = is_narrowing(
        current.org_visible,
        &current.shared_teams,
        req.org_wide,
        &teams,
    );
    if !narrowing && !p.can_share() {
        return Err(AppError::Forbidden(format!(
            "widening a note's visibility requires the {PERM_SHARE} permission"
        )));
    }
    check_version(&current, expected)?;

    if current.org_visible == req.org_wide && current.shared_teams == teams {
        return Ok(note_response(current, &p));
    }
    let audit = Audit {
        editor: &p.username,
        action: RevisionAction::Shared,
        changed: vec!["sharing"],
    };
    match repo::update_sharing(&state.pool, id, expected, req.org_wide, teams, audit).await? {
        Some(row) => Ok(note_response(row, &p)),
        None => Err(lost_race(&state, id).await),
    }
}

// ---------- helpers ----------

pub(super) fn note_response(row: NoteRow, p: &Principal) -> Response {
    let tag = etag(row.version);
    ([(header::ETAG, tag)], Json(NoteResponse::new(row, p))).into_response()
}

/// A live note the caller can at least read; anything else is a 404.
pub(super) async fn load_visible(state: &AppState, p: &Principal, id: Uuid) -> AppResult<NoteRow> {
    repo::find(&state.pool, id)
        .await?
        .filter(|row| row.deleted_at.is_none() && row.access_for(p) >= Access::Read)
        .ok_or(AppError::NotFound)
}

pub(super) fn check_version(current: &NoteRow, expected: i64) -> AppResult<()> {
    if current.version == expected {
        Ok(())
    } else {
        Err(AppError::PreconditionFailed {
            current: current.version,
        })
    }
}

/// Names of the content fields `change` would alter, for the revision record.
pub(super) fn content_changes(current: &NoteRow, change: &ContentChange) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if current.title != change.title {
        changed.push("title");
    }
    if current.body != change.body {
        changed.push("body");
    }
    if current.tags != change.tags {
        changed.push("tags");
    }
    if current.team != change.team {
        changed.push("team");
    }
    changed
}

/// The compare-and-swap matched no row: either someone wrote in between our
/// read and our write, or the note was deleted.
pub(super) async fn lost_race(state: &AppState, id: Uuid) -> AppError {
    match repo::find(&state.pool, id).await {
        Ok(Some(row)) if row.deleted_at.is_none() => AppError::PreconditionFailed {
            current: row.version,
        },
        Ok(_) => AppError::NotFound,
        Err(e) => e.into(),
    }
}

/// `If-Match` uses strong comparison and we only accept a single ETag.
pub(super) fn parse_if_match(headers: &HeaderMap) -> AppResult<i64> {
    let value = headers
        .get(header::IF_MATCH)
        .ok_or(AppError::PreconditionRequired)?;
    value
        .to_str()
        .ok()
        .map(str::trim)
        .and_then(|v| v.strip_prefix('"'))
        .and_then(|v| v.strip_suffix('"'))
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            AppError::BadRequest(r#"If-Match must be a single strong ETag such as "3""#.into())
        })
}

/// `If-None-Match` uses weak comparison and may list several ETags or `*`.
fn if_none_match_hits(value: &HeaderValue, version: i64) -> bool {
    let current = etag(version);
    value.to_str().is_ok_and(|v| {
        v.split(',')
            .map(str::trim)
            .any(|t| t == "*" || t.trim_start_matches("W/") == current)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(if_match: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::IF_MATCH, HeaderValue::from_str(if_match).unwrap());
        h
    }

    #[test]
    fn if_match_parsing() {
        assert_eq!(parse_if_match(&headers("\"7\"")).unwrap(), 7);
        assert!(matches!(
            parse_if_match(&HeaderMap::new()),
            Err(AppError::PreconditionRequired)
        ));
        assert!(parse_if_match(&headers("7")).is_err());
        assert!(parse_if_match(&headers("W/\"7\"")).is_err());
    }

    #[test]
    fn if_none_match_matching() {
        let v = |s: &str| HeaderValue::from_str(s).unwrap();
        assert!(if_none_match_hits(&v("\"3\""), 3));
        assert!(if_none_match_hits(&v("W/\"3\""), 3));
        assert!(if_none_match_hits(&v("\"1\", \"3\""), 3));
        assert!(if_none_match_hits(&v("*"), 3));
        assert!(!if_none_match_hits(&v("\"2\""), 3));
    }
}
