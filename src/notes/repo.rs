//! SQL for notes. Every write to an existing note is a compare-and-swap on
//! `version`: it only applies if the row still has the version the caller
//! last saw, which makes lost updates impossible without holding locks.

use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use super::{
    model::{EXCERPT_CHARS, ListParams, NoteRow},
    pagination::Cursor,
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

pub struct NewNote {
    pub owner: String,
    pub team: Option<String>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
}

pub async fn insert(pool: &PgPool, note: NewNote) -> sqlx::Result<NoteRow> {
    sqlx::query_as(concat!(
        "INSERT INTO notes (id, owner, team, title, body, tags) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
        columns!()
    ))
    .bind(Uuid::now_v7())
    .bind(note.owner)
    .bind(note.team)
    .bind(note.title)
    .bind(note.body)
    .bind(note.tags)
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
) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!(
        "UPDATE notes SET title = $3, body = $4, tags = $5, team = $6, \
                version = version + 1, updated_at = now() \
         WHERE id = $1 AND version = $2 AND deleted_at IS NULL \
         RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(expected_version)
    .bind(change.title)
    .bind(change.body)
    .bind(change.tags)
    .bind(change.team)
    .fetch_optional(pool)
    .await
}

pub async fn update_sharing(
    pool: &PgPool,
    id: Uuid,
    expected_version: i64,
    org_visible: bool,
    shared_teams: Vec<String>,
) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!(
        "UPDATE notes SET org_visible = $3, shared_teams = $4, \
                version = version + 1, updated_at = now() \
         WHERE id = $1 AND version = $2 AND deleted_at IS NULL \
         RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(expected_version)
    .bind(org_visible)
    .bind(shared_teams)
    .fetch_optional(pool)
    .await
}

pub async fn soft_delete(pool: &PgPool, id: Uuid, expected_version: i64) -> sqlx::Result<bool> {
    let result = sqlx::query(
        "UPDATE notes SET deleted_at = now(), version = version + 1 \
         WHERE id = $1 AND version = $2 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(expected_version)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn restore(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<NoteRow>> {
    sqlx::query_as(concat!(
        "UPDATE notes SET deleted_at = NULL, version = version + 1, updated_at = now() \
         WHERE id = $1 AND deleted_at IS NOT NULL \
         RETURNING ",
        columns!()
    ))
    .bind(id)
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
    qb.push_bind(EXCERPT_CHARS as i32).push(
        ") AS body, tags, org_visible, shared_teams, version, created_at, updated_at, deleted_at \
         FROM notes WHERE deleted_at IS NULL",
    );

    qb.push(" AND (owner = ")
        .push_bind(p.username.clone())
        .push(" OR team = ANY(")
        .push_bind(p.teams.clone())
        .push(") OR org_visible OR shared_teams && ")
        .push_bind(p.teams.clone())
        .push(")");

    if let Some(q) = params.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        qb.push(" AND search @@ websearch_to_tsquery('english', ")
            .push_bind(q.to_owned())
            .push(")");
    }
    if let Some(tag) = &params.tag {
        qb.push(" AND tags @> ")
            .push_bind(vec![tag.trim().to_lowercase()]);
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
