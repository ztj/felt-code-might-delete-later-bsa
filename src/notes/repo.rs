//! SQL for notes. Every write to an existing note is a compare-and-swap on
//! `version`: it only applies if the row still has the version the caller
//! last saw, which makes lost updates impossible without holding locks.
//! Every write also appends a revision in the same statement.

use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use super::{
    model::{EXCERPT_CHARS, ListParams, NoteRow},
    pagination::Cursor,
    revisions::{RevisionAction, RevisionMeta, RevisionRow},
};
use crate::auth::Principal;

/// Column list shared by every query that returns a full `NoteRow`. A macro
/// (not a `const`) so it can be spliced with `concat!` into `&'static str` SQL:
/// sqlx refuses runtime-built query strings as an injection guard.
macro_rules! columns {
    () => {
        "id, owner, team, title, body, tags, org_visible, shared_teams, \
         version, created_at, updated_at, deleted_at"
    };
}

/// Who made a change and what kind of change it was, recorded as a revision.
pub struct Audit<'a> {
    pub editor: &'a str,
    pub action: RevisionAction,
    /// Fields that differ from the previous version.
    pub changed: Vec<&'static str>,
}

/// Completes a data-modifying statement whose CTE is named `n` (the note row
/// after the change): snapshots `n` into `note_revisions` and returns `n`.
/// Doing both in ONE statement means a note version can never be written
/// without its revision, with no explicit transaction needed. `$a/$e/$c` are
/// the placeholders for action, editor and changed fields.
macro_rules! and_record_revision {
    ($a:literal, $e:literal, $c:literal) => {
        concat!(
            "), rev AS (INSERT INTO note_revisions \
                 (note_id, version, action, editor, changed, \
                  title, body, tags, team, org_visible, shared_teams) \
             SELECT id, version, ",
            $a,
            ", ",
            $e,
            ", ",
            $c,
            ", title, body, tags, team, org_visible, shared_teams FROM n) \
             SELECT ",
            columns!(),
            " FROM n"
        )
    };
}

pub struct NewNote {
    pub owner: String,
    pub team: Option<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
}

pub async fn insert(pool: &PgPool, note: NewNote) -> sqlx::Result<NoteRow> {
    sqlx::query_as(concat!(
        "WITH n AS (INSERT INTO notes (id, owner, team, title, body, tags) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
        columns!(),
        and_record_revision!("$7", "$2", "'{}'::text[]")
    ))
    .bind(Uuid::now_v7())
    .bind(note.owner)
    .bind(note.team)
    .bind(note.title)
    .bind(note.body)
    .bind(note.tags)
    .bind(RevisionAction::Created.as_str())
    .fetch_one(pool)
    .await
}

/// Fetch a note by id, including soft-deleted ones (callers decide).
pub async fn find(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!("SELECT ", columns!(), " FROM notes WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await
}

pub struct ContentChange {
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub team: Option<String>,
}

/// Returns `None` if the note is gone or its version no longer matches.
pub async fn update_content(
    pool: &PgPool,
    id: Uuid,
    expected_version: i64,
    change: ContentChange,
    audit: Audit<'_>,
) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!(
        "WITH n AS (UPDATE notes SET title = $3, body = $4, tags = $5, team = $6, \
                version = version + 1, updated_at = now() \
         WHERE id = $1 AND version = $2 AND deleted_at IS NULL \
         RETURNING ",
        columns!(),
        and_record_revision!("$7", "$8", "$9")
    ))
    .bind(id)
    .bind(expected_version)
    .bind(change.title)
    .bind(change.body)
    .bind(change.tags)
    .bind(change.team)
    .bind(audit.action.as_str())
    .bind(audit.editor)
    .bind(audit.changed)
    .fetch_optional(pool)
    .await
}

pub async fn update_sharing(
    pool: &PgPool,
    id: Uuid,
    expected_version: i64,
    org_visible: bool,
    shared_teams: Vec<String>,
    audit: Audit<'_>,
) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!(
        "WITH n AS (UPDATE notes SET org_visible = $3, shared_teams = $4, \
                version = version + 1, updated_at = now() \
         WHERE id = $1 AND version = $2 AND deleted_at IS NULL \
         RETURNING ",
        columns!(),
        and_record_revision!("$5", "$6", "$7")
    ))
    .bind(id)
    .bind(expected_version)
    .bind(org_visible)
    .bind(shared_teams)
    .bind(audit.action.as_str())
    .bind(audit.editor)
    .bind(audit.changed)
    .fetch_optional(pool)
    .await
}

/// Returns `None` if the note is gone or its version no longer matches.
pub async fn soft_delete(
    pool: &PgPool,
    id: Uuid,
    expected_version: i64,
    editor: &str,
) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!(
        "WITH n AS (UPDATE notes SET deleted_at = now(), version = version + 1 \
         WHERE id = $1 AND version = $2 AND deleted_at IS NULL \
         RETURNING ",
        columns!(),
        and_record_revision!("$4", "$3", "'{}'::text[]")
    ))
    .bind(id)
    .bind(expected_version)
    .bind(editor)
    .bind(RevisionAction::Deleted.as_str())
    .fetch_optional(pool)
    .await
}

pub async fn restore(
    pool: &PgPool,
    id: Uuid,
    expected_version: i64,
    editor: &str,
) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!(
        "WITH n AS (UPDATE notes SET deleted_at = NULL, version = version + 1, updated_at = now() \
         WHERE id = $1 AND version = $2 AND deleted_at IS NOT NULL \
         RETURNING ",
        columns!(),
        and_record_revision!("$4", "$3", "'{}'::text[]")
    ))
    .bind(id)
    .bind(expected_version)
    .bind(editor)
    .bind(RevisionAction::Restored.as_str())
    .fetch_optional(pool)
    .await
}

/// One page of a note's history, newest first. Fetches `limit + 1` rows.
pub async fn list_revisions(
    pool: &PgPool,
    note_id: Uuid,
    before_version: Option<i64>,
    limit: u32,
) -> sqlx::Result<Vec<RevisionMeta>> {
    sqlx::query_as(
        "SELECT version, action, editor, changed, created_at FROM note_revisions \
         WHERE note_id = $1 AND ($2::bigint IS NULL OR version < $2) \
         ORDER BY version DESC LIMIT $3",
    )
    .bind(note_id)
    .bind(before_version)
    .bind(i64::from(limit) + 1)
    .fetch_all(pool)
    .await
}

pub async fn find_revision(
    pool: &PgPool,
    note_id: Uuid,
    version: i64,
) -> sqlx::Result<Option<RevisionRow>> {
    sqlx::query_as(
        "SELECT version, action, editor, changed, created_at, \
                title, body, tags, team, org_visible, shared_teams \
         FROM note_revisions WHERE note_id = $1 AND version = $2",
    )
    .bind(note_id)
    .bind(version)
    .fetch_optional(pool)
    .await
}

/// Notes visible to `p`, newest-updated first, one page at a time.
///
/// Fetches `limit + 1` rows so the caller can tell whether another page exists.
/// The visibility predicate here must match `policy::access(..) >= Read`.
pub async fn list(
    pool: &PgPool,
    p: &Principal,
    params: &ListParams,
    after: Option<Cursor>,
    limit: u32,
) -> sqlx::Result<Vec<NoteRow>> {
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new("SELECT id, owner, team, title, left(body, ");
    qb.push_bind(EXCERPT_CHARS).push(
        ") AS body, tags, org_visible, shared_teams, version, created_at, updated_at, deleted_at \
         FROM notes WHERE deleted_at IS NULL",
    );

    qb.push(" AND (owner = ")
        .push_bind(p.username().to_owned())
        .push(" OR team = ANY(")
        .push_bind(p.teams().to_vec())
        .push(") OR org_visible OR shared_teams && ")
        .push_bind(p.teams().to_vec())
        .push(")");

    if let Some(q) = params.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        qb.push(" AND search @@ websearch_to_tsquery('english', ")
            .push_bind(q.to_owned())
            .push(")");
    }
    if let Some(tag) = &params.tag {
        qb.push(" AND tags @> ").push_bind(vec![tag.clone()]);
    }
    if let Some(team) = &params.team {
        qb.push(" AND team = ").push_bind(team.clone());
    }
    if let Some(owner) = &params.owner {
        qb.push(" AND owner = ").push_bind(owner.clone());
    }
    if let Some(c) = after {
        qb.push(" AND (updated_at, id) < (")
            .push_bind(c.updated_at)
            .push(", ")
            .push_bind(c.id)
            .push(")");
    }

    qb.push(" ORDER BY updated_at DESC, id DESC LIMIT ")
        .push_bind(i64::from(limit) + 1);

    qb.build_query_as().fetch_all(pool).await
}
