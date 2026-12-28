use std::{fmt, marker::PhantomData};

use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, MapAccess, Visitor, value::MapAccessDeserializer},
};
use uuid::Uuid;

use super::{
    etag,
    model::{
        CreateNote, ListParams, NoteResponse, NoteRow, NoteSummary, Page, Patch, SharingUpdate,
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
    error::Problem,
    error::{AppError, AppResult},
};

// Extractor wrappers so malformed input yields our problem+json errors.

/// A JSON request body, which must be an object.
///
/// serde's derived structs also accept a JSON array, filling fields in
/// declaration order (`["hello"]` would be a valid create). That second,
/// undocumented encoding is refused here, so a request body has exactly one
/// shape.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_json_content_type(req.headers()) {
            return Err(AppError::UnsupportedMediaType);
        }
        let Json(JsonObject(value)) = Json::<JsonObject<T>>::from_request(req, state).await?;
        Ok(Self(value))
    }
}

/// Exactly `application/json`, optionally with `charset=utf-8` (JSON is
/// UTF-8 by definition, but many clients add it). axum alone also accepts
/// any `application/*+json`, a second family of spellings we do not document.
/// Media type names are case-insensitive by RFC 9110, so that is not a
/// difference.
fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim);
    let essence_ok = parts
        .next()
        .is_some_and(|t| t.eq_ignore_ascii_case("application/json"));
    let params_ok = parts.all(|param| {
        param.split_once('=').is_some_and(|(name, val)| {
            name.trim().eq_ignore_ascii_case("charset")
                && val.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        })
    });
    essence_ok && params_ok
}

/// Deserializes `T` only from a JSON object. Parsing straight from the input,
/// rather than via `serde_json::Value`, keeps serde's duplicate-field errors
/// and the line and column in messages.
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectOnly<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectOnly<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer
            .deserialize_map(ObjectOnly(PhantomData))
            .map(JsonObject)
    }
}

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(AppError))]
pub struct ApiQuery<T>(pub T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(AppError))]
pub struct ApiPath<T>(pub T);

#[utoipa::path(
    post,
    path = "/notes",
    tag = "notes",
    summary = "Create a note",
    description = "Creates a private note, or a team note if `team` is given (caller must be a member).",
    request_body = CreateNote,
    responses(
        (status = CREATED, description = "Created", body = NoteResponse, headers(("ETag" = String, description = "The note's version as a strong ETag, e.g. \"3\""))),
        (status = BAD_REQUEST, description = "Invalid input", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = FORBIDDEN, description = "Not a member of the requested team", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn create(
    State(state): State<AppState>,
    p: Principal,
    ApiJson(req): ApiJson<CreateNote>,
) -> AppResult<Response> {
    let note = NewNote {
        owner: p.username().to_owned(),
        team: validate_owning_team(&p, req.team)?,
        title: validate_title(&req.title)?,
        body: validate_body(req.body)?,
        tags: normalize_tags(&req.tags)?,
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

#[utoipa::path(
    get,
    path = "/notes",
    tag = "notes",
    summary = "List visible notes",
    description = "Notes the caller can read, most recently updated first, with keyset pagination. Filters narrow the result; they never widen visibility.",
    params(ListParams),
    responses(
        (status = OK, description = "One page of notes", body = Page<NoteSummary>),
        (status = BAD_REQUEST, description = "Invalid input", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn list(
    State(state): State<AppState>,
    p: Principal,
    ApiQuery(params): ApiQuery<ListParams>,
) -> AppResult<Json<Page<NoteSummary>>> {
    let params = params.normalize()?;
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

#[utoipa::path(
    get,
    path = "/notes/{id}",
    tag = "notes",
    summary = "Fetch a note",
    description = "Supports `If-None-Match` for conditional requests.",
    params(("id" = Uuid, Path, description = "Note id"), ("If-None-Match" = Option<String>, Header, description = "Return 304 if the note still has this ETag")),
    responses(
        (status = OK, description = "The note", body = NoteResponse, headers(("ETag" = String, description = "The note's version as a strong ETag, e.g. \"3\""))),
        (status = NOT_MODIFIED, description = "Unchanged since the given ETag"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
    )
)]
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

#[utoipa::path(
    patch,
    path = "/notes/{id}",
    tag = "notes",
    summary = "Update a note",
    description = "Partial update; absent fields are unchanged. `team: null` makes the note private and moving teams is owner-only. A write that changes nothing returns the note without a new version.",
    params(("id" = Uuid, Path, description = "Note id"), ("If-Match" = String, Header, description = "The ETag you last read, e.g. \"3\"")),
    request_body = UpdateNote,
    responses(
        (status = OK, description = "Updated note", body = NoteResponse, headers(("ETag" = String, description = "The note's version as a strong ETag, e.g. \"3\""))),
        (status = BAD_REQUEST, description = "Invalid input", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = FORBIDDEN, description = "The caller can see the note but may not do this", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_FAILED, description = "Stale If-Match: the ETag header and current_version give the current version", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_REQUIRED, description = "If-Match header is required", body = Problem, content_type = "application/problem+json"),
    )
)]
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
        Patch::Absent => current.team.clone(),
        change => {
            if access != Access::Owner {
                return Err(AppError::Forbidden(
                    "only the owner can move a note between teams".into(),
                ));
            }
            validate_owning_team(&p, change.into_option())?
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
            Some(t) => normalize_tags(&t)?,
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
        editor: p.username(),
        action: RevisionAction::Edited,
        changed,
    };
    match repo::update_content(&state.pool, id, expected, change, audit).await? {
        Some(row) => Ok(note_response(row, &p)),
        None => Err(lost_race(&state, id).await),
    }
}

#[utoipa::path(
    delete,
    path = "/notes/{id}",
    tag = "notes",
    summary = "Delete a note",
    description = "Soft delete, owner only. The note disappears for everyone; the owner can restore it, using the returned `ETag` as `If-Match`.",
    params(("id" = Uuid, Path, description = "Note id"), ("If-Match" = String, Header, description = "The ETag you last read, e.g. \"3\"")),
    responses(
        (status = NO_CONTENT, description = "Deleted", headers(("ETag" = String, description = "The deleted note's version, for `If-Match` on restore"))),
        (status = BAD_REQUEST, description = "Malformed If-Match", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = FORBIDDEN, description = "The caller can see the note but may not do this", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_FAILED, description = "Stale If-Match: the ETag header and current_version give the current version", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_REQUIRED, description = "If-Match header is required", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn delete(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let expected = parse_if_match(&headers)?;
    let current = load_visible(&state, &p, id).await?;
    if current.access_for(&p) != Access::Owner {
        return Err(AppError::Forbidden(
            "only the owner can delete a note".into(),
        ));
    }
    check_version(&current, expected)?;
    match repo::soft_delete(&state.pool, id, expected, p.username()).await? {
        Some(row) => {
            Ok((StatusCode::NO_CONTENT, [(header::ETAG, etag(row.version))]).into_response())
        }
        None => Err(lost_race(&state, id).await),
    }
}

/// Undo a soft delete. Owner only. Deleted notes are invisible to everyone
/// else, so to them this is a 404 like any other unknown note.
///
/// Like every other write to an existing note it needs `If-Match`: the
/// `ETag` from the delete, or from a 412 if that was lost.
#[utoipa::path(
    post,
    path = "/notes/{id}/restore",
    tag = "notes",
    summary = "Restore a deleted note",
    description = "Owner only. To anyone else a deleted note does not exist. `If-Match` is the `ETag` returned by the delete; if that was lost, any `If-Match` gets a 412 carrying the current one.",
    params(("id" = Uuid, Path, description = "Note id"), ("If-Match" = String, Header, description = "The ETag returned by the delete, e.g. \"4\"")),
    responses(
        (status = OK, description = "Restored note", body = NoteResponse, headers(("ETag" = String, description = "The note's version as a strong ETag, e.g. \"3\""))),
        (status = BAD_REQUEST, description = "Malformed If-Match", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
        (status = CONFLICT, description = "The note is not deleted", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_FAILED, description = "Stale If-Match: the ETag header and current_version give the current version", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_REQUIRED, description = "If-Match header is required", body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn restore(
    State(state): State<AppState>,
    p: Principal,
    ApiPath(id): ApiPath<Uuid>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let expected = parse_if_match(&headers)?;
    let deleted = repo::find(&state.pool, id)
        .await?
        .filter(|r| r.owner == p.username())
        .ok_or(AppError::NotFound)?;
    if deleted.deleted_at.is_none() {
        return Err(AppError::Conflict("note is not deleted".into()));
    }
    check_version(&deleted, expected)?;
    match repo::restore(&state.pool, id, expected, p.username()).await? {
        Some(row) => Ok(note_response(row, &p)),
        // Someone got there first: restored it already, or deleted it again.
        None => match repo::find(&state.pool, id).await? {
            Some(row) if row.deleted_at.is_some() => Err(AppError::PreconditionFailed {
                current: row.version,
            }),
            Some(_) => Err(AppError::Conflict("note is not deleted".into())),
            None => Err(AppError::NotFound),
        },
    }
}

/// Replace who outside the owning team can read the note.
///
/// Requires edit access. Widening visibility additionally requires the
/// `notes:share` permission; narrowing it never does, so anyone who can edit
/// a note can always pull back an over-broad share.
#[utoipa::path(
    put,
    path = "/notes/{id}/sharing",
    tag = "notes",
    summary = "Replace read-only sharing",
    description = "Requires edit access. Widening visibility (adding teams or org-wide) also needs the `notes:share` permission; narrowing never does.",
    params(("id" = Uuid, Path, description = "Note id"), ("If-Match" = String, Header, description = "The ETag you last read, e.g. \"3\"")),
    request_body = SharingUpdate,
    responses(
        (status = OK, description = "Note with updated sharing", body = NoteResponse, headers(("ETag" = String, description = "The note's version as a strong ETag, e.g. \"3\""))),
        (status = BAD_REQUEST, description = "Invalid input", body = Problem, content_type = "application/problem+json"),
        (status = UNAUTHORIZED, description = "Missing, invalid or expired bearer token", body = Problem, content_type = "application/problem+json"),
        (status = FORBIDDEN, description = "The caller can see the note but may not do this", body = Problem, content_type = "application/problem+json"),
        (status = NOT_FOUND, description = "No such note, or not visible to the caller", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_FAILED, description = "Stale If-Match: the ETag header and current_version give the current version", body = Problem, content_type = "application/problem+json"),
        (status = PRECONDITION_REQUIRED, description = "If-Match header is required", body = Problem, content_type = "application/problem+json"),
    )
)]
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
    let teams = normalize_teams(&req.teams)?;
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
        editor: p.username(),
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

/// The one accepted `If-Match` form, as declared in the spec.
pub const IF_MATCH_PATTERN: &str = r#"^"[1-9][0-9]*"$"#;

/// `If-Match` must be exactly one of our `ETag`s, spelled as we spell it.
/// `*`, weak tags, lists, and other spellings of a number (`"+3"`, `"03"`)
/// are refused, so a version has exactly one written form.
pub(super) fn parse_if_match(headers: &HeaderMap) -> AppResult<i64> {
    let value = headers
        .get(header::IF_MATCH)
        .ok_or(AppError::PreconditionRequired)?;
    let raw = value.to_str().ok().map(str::trim);
    raw.and_then(|v| v.strip_prefix('"'))
        .and_then(|v| v.strip_suffix('"'))
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 1 && raw == Some(etag(*v).as_str()))
        .ok_or_else(|| {
            AppError::BadRequest(r#"If-Match must be a single strong ETag such as "3""#.into())
        })
}

/// `If-None-Match` uses weak comparison and may list several `ETag`s or `*`.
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

#[cfg(test)]
mod content_type {
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::is_json_content_type;

    fn accepts(value: &str) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(value).unwrap());
        is_json_content_type(&headers)
    }

    #[test]
    fn only_application_json_with_optional_utf8_charset() {
        for ok in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "application/json;charset=\"UTF-8\"",
        ] {
            assert!(accepts(ok), "refused {ok}");
        }
        for bad in [
            "application/vnd.x+json",
            "application/problem+json",
            "text/json",
            "text/plain",
            "application/json; charset=latin1",
            "application/json; version=2",
            "application/jsonx",
            "",
        ] {
            assert!(!accepts(bad), "accepted {bad}");
        }
        assert!(!is_json_content_type(&HeaderMap::new()));
    }
}

#[cfg(test)]
mod body_shape {
    use super::{CreateNote, JsonObject, SharingUpdate, UpdateNote};

    fn create(json: &str) -> Result<CreateNote, serde_json::Error> {
        serde_json::from_str::<JsonObject<CreateNote>>(json).map(|JsonObject(v)| v)
    }

    #[test]
    fn objects_are_accepted() {
        let note = create(r#"{"title":"hello","tags":["x"]}"#).unwrap();
        assert_eq!(note.title, "hello");
        assert_eq!(note.tags, ["x"]);
    }

    #[test]
    fn arrays_and_scalars_are_refused() {
        for json in [r#"["hello"]"#, "[]", r#""hello""#, "42", "true", "null"] {
            let err = create(json).unwrap_err().to_string();
            assert!(err.contains("expected a JSON object"), "{json}: {err}");
        }
        assert!(serde_json::from_str::<JsonObject<UpdateNote>>("[null,null,null,null]").is_err());
        assert!(serde_json::from_str::<JsonObject<SharingUpdate>>(r#"[true,["ops"]]"#).is_err());
    }

    /// The reason not to go through `serde_json::Value`, which keeps the last duplicate.
    #[test]
    fn duplicate_fields_are_still_refused() {
        let err = create(r#"{"title":"a","title":"b"}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate field"), "{err}");
    }

    #[test]
    fn struct_rules_still_apply_inside_the_object() {
        assert!(create(r#"{"title":"a","extra":1}"#).is_err());
        assert!(create(r#"{"body":"no title"}"#).is_err());
    }
}

#[cfg(test)]
mod properties {
    use axum::http::{HeaderMap, HeaderValue, header};
    use proptest::{prelude::*, sample::Index};

    use super::{if_none_match_hits, parse_if_match};
    use crate::notes::etag;

    fn if_match(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::IF_MATCH, HeaderValue::from_str(value).unwrap());
        headers
    }

    proptest! {
        #[test]
        fn if_match_accepts_every_strong_etag(version in 1..=i64::MAX) {
            prop_assert_eq!(parse_if_match(&if_match(&etag(version))).unwrap(), version);
        }

        /// Exactly one spelling per version: `"` + digits without a leading
        /// zero + `"`, within i64. Restated here without the parser.
        #[test]
        fn if_match_accepts_only_the_canonical_spelling(
            value in prop_oneof![
                r#""[+-]?0{0,2}[0-9]{1,20}""#,
                r#"(W/)?"[0-9]{1,3}"(, "[0-9]")?"#,
                "[ -~]{0,12}",
            ],
        ) {
            let inner = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
            let canonical = inner.is_some_and(|d| {
                !d.is_empty()
                    && d.bytes().all(|b| b.is_ascii_digit())
                    && !d.starts_with('0')
                    && d.parse::<i64>().is_ok()
            });
            prop_assert_eq!(parse_if_match(&if_match(&value)).is_ok(), canonical, "{}", value);
        }

        /// Any header a client can send (visible ASCII) parses or is rejected; never panics.
        #[test]
        fn if_match_never_panics(value in "[ -~]{0,40}") {
            let _ = parse_if_match(&if_match(&value));
        }

        #[test]
        fn if_none_match_finds_the_current_etag_anywhere_in_a_list(
            version in any::<i64>(),
            others in prop::collection::vec(any::<i64>(), 0..5),
            at in any::<Index>(),
            weak in any::<bool>(),
        ) {
            let mut tags: Vec<String> = others.iter().map(|v| etag(*v)).collect();
            let current = if weak { format!("W/{}", etag(version)) } else { etag(version) };
            tags.insert(at.index(tags.len() + 1), current);
            let value = HeaderValue::from_str(&tags.join(", ")).unwrap();
            prop_assert!(if_none_match_hits(&value, version));
        }

        #[test]
        fn if_none_match_misses_when_the_current_etag_is_absent(
            version in any::<i64>(),
            others in prop::collection::vec(any::<i64>(), 0..5),
        ) {
            let tags: Vec<String> =
                others.iter().filter(|v| **v != version).map(|v| etag(*v)).collect();
            let value = HeaderValue::from_str(&tags.join(", ")).unwrap();
            prop_assert!(!if_none_match_hits(&value, version));
        }
    }
}
