//! Model-based property test: random sequences of API operations, by random
//! users, checked step by step against a small in-memory reference model.
//!
//! proptest generates a sequence of operations (create, edit, share, delete,
//! restore, revert) performed by a cast of users across overlapping teams,
//! with current, stale or missing `ETag`s. Each operation runs against the
//! real router and a real Postgres and also against [`ModelNote`], a deliberately
//! naive re-statement of the spec. After every step the HTTP status and the
//! returned note must match the model; after every sequence, every user's
//! view (list, single fetch, access level, history) must match it too.
//!
//! On failure proptest shrinks the sequence to a minimal reproduction and
//! records its seed under `proptest-regressions/` so it is replayed first on
//! every later run.
//!
//! Cases default to a CI-friendly 32; `just fuzz` raises `PROPTEST_CASES`.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use notes_service::{
    AppState,
    auth::{IdentityClaims, JwtVerifier, dev_issuer},
    build_app,
    config::{DEFAULT_AUDIENCE, DEFAULT_ISSUER},
};
use proptest::{
    prelude::*,
    sample::Index,
    test_runner::{FileFailurePersistence, TestRunner},
};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

mod support;

const DEV_PRIVATE_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-private.pem");
const DEV_PUBLIC_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-public.pem");

const DEFAULT_CASES: u32 = 32;
const MAX_OPS: usize = 40;

// ---------- the cast ----------

struct User {
    name: &'static str,
    teams: &'static [&'static str],
    can_share: bool,
}

const USERS: [User; 5] = [
    User {
        name: "alice",
        teams: &["platform"],
        can_share: true,
    },
    User {
        name: "bob",
        teams: &["platform", "ops"],
        can_share: false,
    },
    User {
        name: "carol",
        teams: &["ops"],
        can_share: false,
    },
    User {
        name: "dave",
        teams: &["research"],
        can_share: false,
    },
    User {
        name: "olga",
        teams: &["ops", "research"],
        can_share: true,
    },
];

/// Includes a team nobody belongs to, so creating/moving into it must fail
/// and sharing with it must grant nothing.
const TEAMS: [&str; 4] = ["platform", "ops", "research", "sales"];

// Small value pools so that edits often repeat existing values (no-op writes)
// and reverts often land on identical content.
const TITLES: [&str; 3] = ["alpha", "beta", "gamma"];
const BODIES: [&str; 3] = ["", "one", "two"];
const TAGS: [&str; 3] = ["x", "y", "z"];

// ---------- operations ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ETag {
    Current,
    Stale,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TeamPatch {
    Absent,
    Private,
    Move(usize),
}

#[derive(Debug, Clone)]
struct Create {
    user: usize,
    team: Option<usize>,
    title: usize,
    tags: Vec<usize>,
}

#[derive(Debug, Clone)]
struct Edit {
    user: usize,
    /// Act as the note's owner instead of `user`, so many operations succeed.
    as_owner: bool,
    note: Index,
    etag: ETag,
    title: Option<usize>,
    body: Option<usize>,
    tags: Option<Vec<usize>>,
    team: TeamPatch,
}

#[derive(Debug, Clone)]
struct Share {
    user: usize,
    /// Act as the note's owner instead of `user`, so many operations succeed.
    as_owner: bool,
    note: Index,
    etag: ETag,
    org_wide: bool,
    teams: Vec<usize>,
}

#[derive(Debug, Clone)]
struct Delete {
    user: usize,
    /// Act as the note's owner instead of `user`, so many operations succeed.
    as_owner: bool,
    note: Index,
    etag: ETag,
}

#[derive(Debug, Clone)]
struct Restore {
    user: usize,
    /// Act as the note's owner instead of `user`, so many operations succeed.
    as_owner: bool,
    note: Index,
    etag: ETag,
}

#[derive(Debug, Clone)]
struct Revert {
    user: usize,
    /// Act as the note's owner instead of `user`, so many operations succeed.
    as_owner: bool,
    note: Index,
    version: i64,
    etag: ETag,
}

#[derive(Debug, Clone)]
enum Op {
    Create(Create),
    Edit(Edit),
    Share(Share),
    Delete(Delete),
    Restore(Restore),
    Revert(Revert),
}

fn user() -> impl Strategy<Value = usize> {
    0..USERS.len()
}

fn etag() -> impl Strategy<Value = ETag> {
    prop_oneof![
        8 => Just(ETag::Current),
        3 => Just(ETag::Stale),
        1 => Just(ETag::Missing),
    ]
}

fn tags() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(0..TAGS.len(), 0..4)
}

fn team_patch() -> impl Strategy<Value = TeamPatch> {
    prop_oneof![
        6 => Just(TeamPatch::Absent),
        1 => Just(TeamPatch::Private),
        2 => (0..TEAMS.len()).prop_map(TeamPatch::Move),
    ]
}

/// A note operation's actor: a random user, or (half the time) the note's
/// owner, so that successful writes are common rather than rare.
fn actor() -> impl Strategy<Value = (usize, bool)> {
    (user(), any::<bool>())
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (user(), prop::option::of(0..TEAMS.len()), 0..TITLES.len(), tags())
            .prop_map(|(user, team, title, tags)| Op::Create(Create { user, team, title, tags })),
        5 => (
            actor(),
            any::<Index>(),
            etag(),
            prop::option::of(0..TITLES.len()),
            prop::option::of(0..BODIES.len()),
            prop::option::of(tags()),
            team_patch(),
        )
            .prop_map(|((user, as_owner), note, etag, title, body, tags, team)| Op::Edit(Edit {
                user, as_owner, note, etag, title, body, tags, team,
            })),
        3 => (actor(), any::<Index>(), etag(), any::<bool>(), prop::collection::vec(0..TEAMS.len(), 0..3))
            .prop_map(|((user, as_owner), note, etag, org_wide, teams)| {
                Op::Share(Share { user, as_owner, note, etag, org_wide, teams })
            }),
        1 => (actor(), any::<Index>(), etag())
            .prop_map(|((user, as_owner), note, etag)| Op::Delete(Delete { user, as_owner, note, etag })),
        1 => (actor(), any::<Index>(), etag())
            .prop_map(|((user, as_owner), note, etag)| Op::Restore(Restore { user, as_owner, note, etag })),
        2 => (actor(), any::<Index>(), 0i64..6, etag())
            .prop_map(|((user, as_owner), note, version, etag)| {
                Op::Revert(Revert { user, as_owner, note, version, etag })
            }),
    ]
}

// ---------- the reference model ----------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Content {
    title: String,
    body: String,
    tags: Vec<String>,
}

#[derive(Debug)]
struct ModelNote {
    id: String,
    owner: usize,
    team: Option<&'static str>,
    content: Content,
    org_wide: bool,
    shared: Vec<String>,
    version: i64,
    deleted: bool,
    /// `history[v - 1]` is the content at version `v`.
    history: Vec<Content>,
}

impl ModelNote {
    fn bump(&mut self) {
        self.version += 1;
        self.history.push(self.content.clone());
    }

    fn etag_header(&self, etag: ETag) -> Option<String> {
        match etag {
            ETag::Current => Some(format!("\"{}\"", self.version)),
            ETag::Stale => Some(format!("\"{}\"", self.version + 1)),
            ETag::Missing => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    None,
    Read,
    Write,
    Owner,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Read => "read",
            Level::Write => "write",
            Level::Owner => "owner",
        }
    }
}

/// The access rules as the README states them. Deleted notes are invisible.
fn level(note: &ModelNote, u: usize) -> Level {
    let member = |team: &str| USERS[u].teams.contains(&team);
    if note.deleted {
        Level::None
    } else if note.owner == u {
        Level::Owner
    } else if note.team.is_some_and(member) {
        Level::Write
    } else if note.org_wide || note.shared.iter().any(|t| member(t)) {
        Level::Read
    } else {
        Level::None
    }
}

fn normalized(indices: &[usize], pool: &[&str]) -> Vec<String> {
    let set: BTreeSet<String> = indices.iter().map(|&i| pool[i].to_owned()).collect();
    set.into_iter().collect()
}

/// Values as sent: unsorted and possibly duplicated, to exercise normalization.
fn raw(indices: &[usize], pool: &[&'static str]) -> Vec<&'static str> {
    indices.iter().map(|&i| pool[i]).collect()
}

// ---------- HTTP plumbing ----------

struct Ctx<'a> {
    router: &'a Router,
    tokens: &'a [String],
}

impl Ctx<'_> {
    async fn send(
        &self,
        method: Method,
        uri: &str,
        user: usize,
        if_match: Option<String>,
        json_body: Option<Value>,
    ) -> (StatusCode, Value) {
        let (status, _, value) = self.send_full(method, uri, user, if_match, json_body).await;
        (status, value)
    }

    async fn send_full(
        &self,
        method: Method,
        uri: &str,
        user: usize,
        if_match: Option<String>,
        json_body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut req = Request::builder().method(method.clone()).uri(uri).header(
            header::AUTHORIZATION,
            format!("Bearer {}", self.tokens[user]),
        );
        if let Some(tag) = if_match {
            req = req.header(header::IF_MATCH, tag);
        }
        let req = match json_body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        support::check_response(true, &method, uri, status, &headers, &bytes);
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert!(
            !status.is_server_error(),
            "server error {status} for {uri}: {value}"
        );
        // A returned note's ETag is its version.
        if status.is_success() && value.get("owner").is_some() {
            assert_eq!(
                headers[header::ETAG],
                format!("\"{}\"", value["version"]).as_str(),
                "{uri}"
            );
        }
        (status, headers, value)
    }
}

/// The API's representation of a note must equal the model's.
fn assert_matches(resp: &Value, note: &ModelNote, context: &str) {
    let actual = json!({
        "id": resp["id"], "version": resp["version"], "title": resp["title"],
        "body": resp["body"], "tags": resp["tags"], "team": resp["team"],
        "sharing": resp["sharing"],
    });
    let expected = json!({
        "id": note.id, "version": note.version, "title": note.content.title,
        "body": note.content.body, "tags": note.content.tags, "team": note.team,
        "sharing": { "org_wide": note.org_wide, "teams": note.shared },
    });
    assert_eq!(actual, expected, "{context}");
}

// ---------- running a sequence ----------

async fn run_case(ctx: &Ctx<'_>, pool: &PgPool, ops: &[Op]) {
    sqlx::query("TRUNCATE notes CASCADE")
        .execute(pool)
        .await
        .unwrap();
    let mut notes: Vec<ModelNote> = Vec::new();
    for (step, op) in ops.iter().enumerate() {
        let context = format!("step {step}: {op:?}");
        apply(ctx, &mut notes, op, &context).await;
        if let Some(n) = touched(op, notes.len()) {
            check_note_views(ctx, &notes[n], &context).await;
        }
    }
    check_views(ctx, &notes).await;
}

async fn apply(ctx: &Ctx<'_>, notes: &mut Vec<ModelNote>, op: &Op, context: &str) {
    match op {
        Op::Create(op) => apply_create(ctx, notes, op, context).await,
        Op::Edit(op) => apply_edit(ctx, notes, op, context).await,
        Op::Share(op) => apply_share(ctx, notes, op, context).await,
        Op::Delete(op) => apply_delete(ctx, notes, op, context).await,
        Op::Restore(op) => apply_restore(ctx, notes, op, context).await,
        Op::Revert(op) => apply_revert(ctx, notes, op, context).await,
    }
}

async fn apply_create(ctx: &Ctx<'_>, notes: &mut Vec<ModelNote>, op: &Create, context: &str) {
    let Create {
        user,
        team,
        title,
        tags,
    } = op;
    let team_name = team.map(|t| TEAMS[t]);
    let mut request = json!({ "title": TITLES[*title], "tags": raw(tags, &TAGS) });
    // A private note is one with no `team`; `null` is not a second spelling.
    if let Some(name) = team_name {
        request["team"] = json!(name);
    }
    // The model only sends valid creates: the spec must accept every one.
    support::request_conforms("CreateNote", &request).unwrap();
    let (status, resp) = ctx
        .send(Method::POST, "/v1/notes", *user, None, Some(request))
        .await;
    let expected = if team_name.is_some_and(|t| !USERS[*user].teams.contains(&t)) {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::CREATED
    };
    assert_eq!(status, expected, "{context}: {resp}");
    if status == StatusCode::CREATED {
        let initial = Content {
            title: TITLES[*title].to_owned(),
            body: String::new(),
            tags: normalized(tags, &TAGS),
        };
        notes.push(ModelNote {
            id: resp["id"].as_str().unwrap().to_owned(),
            owner: *user,
            team: team_name,
            content: initial.clone(),
            org_wide: false,
            shared: Vec::new(),
            version: 1,
            deleted: false,
            history: vec![initial],
        });
        assert_matches(&resp, notes.last().unwrap(), context);
    }
}

async fn apply_edit(ctx: &Ctx<'_>, notes: &mut [ModelNote], op: &Edit, context: &str) {
    let Edit {
        user: chosen,
        as_owner,
        note: pick,
        etag,
        title,
        body,
        tags,
        team,
    } = op;
    if notes.is_empty() {
        return;
    }
    let n = pick.index(notes.len());
    let user = &if *as_owner { notes[n].owner } else { *chosen };
    let current = &notes[n];
    let lvl = level(current, *user);
    let is_empty =
        title.is_none() && body.is_none() && tags.is_none() && *team == TeamPatch::Absent;

    let expected = if *etag == ETag::Missing {
        StatusCode::PRECONDITION_REQUIRED
    } else if is_empty {
        StatusCode::BAD_REQUEST
    } else if lvl == Level::None {
        StatusCode::NOT_FOUND
    } else if lvl < Level::Write {
        StatusCode::FORBIDDEN
    } else if *etag == ETag::Stale {
        StatusCode::PRECONDITION_FAILED
    } else if (*team != TeamPatch::Absent && lvl != Level::Owner)
        || matches!(team, TeamPatch::Move(t) if !USERS[*user].teams.contains(&TEAMS[*t]))
    {
        // Moving teams is owner-only, and only into a team the owner belongs to.
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    };

    let mut request = Map::new();
    if let Some(t) = title {
        request.insert("title".into(), json!(TITLES[*t]));
    }
    if let Some(b) = body {
        request.insert("body".into(), json!(BODIES[*b]));
    }
    if let Some(t) = tags {
        request.insert("tags".into(), json!(raw(t, &TAGS)));
    }
    match team {
        TeamPatch::Absent => {}
        TeamPatch::Private => {
            request.insert("team".into(), Value::Null);
        }
        TeamPatch::Move(t) => {
            request.insert("team".into(), json!(TEAMS[*t]));
        }
    }
    // The spec accepts an edit exactly when the code does not call it bad.
    let request = Value::Object(request);
    assert_eq!(
        support::request_conforms("UpdateNote", &request).is_ok(),
        !is_empty,
        "{context}: {request}"
    );
    let uri = format!("/v1/notes/{}", current.id);
    let (status, resp) = ctx
        .send(
            Method::PATCH,
            &uri,
            *user,
            current.etag_header(*etag),
            Some(request),
        )
        .await;
    assert_eq!(status, expected, "{context}: {resp}");

    if status == StatusCode::OK {
        let note = &mut notes[n];
        let new_team = match team {
            TeamPatch::Absent => note.team,
            TeamPatch::Private => None,
            TeamPatch::Move(t) => Some(TEAMS[*t]),
        };
        let new_content = Content {
            title: title.map_or_else(|| note.content.title.clone(), |t| TITLES[t].into()),
            body: body.map_or_else(|| note.content.body.clone(), |b| BODIES[b].into()),
            tags: tags
                .as_ref()
                .map_or_else(|| note.content.tags.clone(), |t| normalized(t, &TAGS)),
        };
        // A write that changes nothing must not mint a version.
        if new_content != note.content || new_team != note.team {
            note.content = new_content;
            note.team = new_team;
            note.bump();
        }
        assert_matches(&resp, note, context);
    }
}

async fn apply_share(ctx: &Ctx<'_>, notes: &mut [ModelNote], op: &Share, context: &str) {
    let Share {
        user: chosen,
        as_owner,
        note: pick,
        etag,
        org_wide,
        teams,
    } = op;
    if notes.is_empty() {
        return;
    }
    let n = pick.index(notes.len());
    let user = &if *as_owner { notes[n].owner } else { *chosen };
    let current = &notes[n];
    let lvl = level(current, *user);
    let new_teams = normalized(teams, &TEAMS);
    let narrowing =
        (!*org_wide || current.org_wide) && new_teams.iter().all(|t| current.shared.contains(t));

    let expected = if *etag == ETag::Missing {
        StatusCode::PRECONDITION_REQUIRED
    } else if lvl == Level::None {
        StatusCode::NOT_FOUND
    } else if lvl < Level::Write || (!narrowing && !USERS[*user].can_share) {
        StatusCode::FORBIDDEN
    } else if *etag == ETag::Stale {
        StatusCode::PRECONDITION_FAILED
    } else {
        StatusCode::OK
    };

    let uri = format!("/v1/notes/{}/sharing", current.id);
    let request = json!({ "org_wide": org_wide, "teams": raw(teams, &TEAMS) });
    support::request_conforms("SharingUpdate", &request).unwrap();
    let (status, resp) = ctx
        .send(
            Method::PUT,
            &uri,
            *user,
            current.etag_header(*etag),
            Some(request),
        )
        .await;
    assert_eq!(status, expected, "{context}: {resp}");

    if status == StatusCode::OK {
        let note = &mut notes[n];
        if note.org_wide != *org_wide || note.shared != new_teams {
            note.org_wide = *org_wide;
            note.shared = new_teams;
            note.bump();
        }
        assert_matches(&resp, note, context);
    }
}

async fn apply_delete(ctx: &Ctx<'_>, notes: &mut [ModelNote], op: &Delete, context: &str) {
    let Delete {
        user: chosen,
        as_owner,
        note: pick,
        etag,
    } = op;
    if notes.is_empty() {
        return;
    }
    let n = pick.index(notes.len());
    let user = &if *as_owner { notes[n].owner } else { *chosen };
    let current = &notes[n];
    let lvl = level(current, *user);
    let expected = if *etag == ETag::Missing {
        StatusCode::PRECONDITION_REQUIRED
    } else if lvl == Level::None {
        StatusCode::NOT_FOUND
    } else if lvl != Level::Owner {
        StatusCode::FORBIDDEN
    } else if *etag == ETag::Stale {
        StatusCode::PRECONDITION_FAILED
    } else {
        StatusCode::NO_CONTENT
    };
    let uri = format!("/v1/notes/{}", current.id);
    let (status, headers, resp) = ctx
        .send_full(
            Method::DELETE,
            &uri,
            *user,
            current.etag_header(*etag),
            None,
        )
        .await;
    assert_eq!(status, expected, "{context}: {resp}");
    if status == StatusCode::NO_CONTENT {
        let note = &mut notes[n];
        note.deleted = true;
        note.bump();
        // The ETag to restore with.
        assert_eq!(
            headers[header::ETAG],
            note.etag_header(ETag::Current).unwrap().as_str(),
            "{context}"
        );
    }
}

async fn apply_restore(ctx: &Ctx<'_>, notes: &mut [ModelNote], op: &Restore, context: &str) {
    let Restore {
        user: chosen,
        as_owner,
        note: pick,
        etag,
    } = op;
    if notes.is_empty() {
        return;
    }
    let n = pick.index(notes.len());
    let user = &if *as_owner { notes[n].owner } else { *chosen };
    let current = &notes[n];
    let expected = if *etag == ETag::Missing {
        StatusCode::PRECONDITION_REQUIRED
    } else if current.owner != *user {
        StatusCode::NOT_FOUND
    } else if !current.deleted {
        StatusCode::CONFLICT
    } else if *etag == ETag::Stale {
        StatusCode::PRECONDITION_FAILED
    } else {
        StatusCode::OK
    };
    let uri = format!("/v1/notes/{}/restore", current.id);
    let (status, resp) = ctx
        .send(Method::POST, &uri, *user, current.etag_header(*etag), None)
        .await;
    assert_eq!(status, expected, "{context}: {resp}");
    if status == StatusCode::OK {
        let note = &mut notes[n];
        note.deleted = false;
        note.bump();
        assert_matches(&resp, note, context);
    }
}

async fn apply_revert(ctx: &Ctx<'_>, notes: &mut [ModelNote], op: &Revert, context: &str) {
    let Revert {
        user: chosen,
        as_owner,
        note: pick,
        version,
        etag,
    } = op;
    if notes.is_empty() {
        return;
    }
    let n = pick.index(notes.len());
    let user = &if *as_owner { notes[n].owner } else { *chosen };
    let current = &notes[n];
    let lvl = level(current, *user);
    let expected = if *etag == ETag::Missing {
        StatusCode::PRECONDITION_REQUIRED
    } else if lvl == Level::None {
        StatusCode::NOT_FOUND
    } else if lvl < Level::Write {
        StatusCode::FORBIDDEN
    } else if *version < 1 || *version > current.version {
        StatusCode::NOT_FOUND
    } else if *etag == ETag::Stale {
        StatusCode::PRECONDITION_FAILED
    } else {
        StatusCode::OK
    };
    let uri = format!("/v1/notes/{}/revisions/{version}/revert", current.id);
    let (status, resp) = ctx
        .send(Method::POST, &uri, *user, current.etag_header(*etag), None)
        .await;
    assert_eq!(status, expected, "{context}: {resp}");
    if status == StatusCode::OK {
        let note = &mut notes[n];
        let index = usize::try_from(*version - 1).unwrap();
        let target = note.history[index].clone();
        if target != note.content {
            note.content = target;
            note.bump();
        }
        assert_matches(&resp, note, context);
    }
}

/// The note an operation acted on, if any (a create's is the newest).
fn touched(op: &Op, len: usize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    match op {
        Op::Create(_) => Some(len - 1),
        Op::Edit(Edit { note, .. })
        | Op::Share(Share { note, .. })
        | Op::Delete(Delete { note, .. })
        | Op::Restore(Restore { note, .. })
        | Op::Revert(Revert { note, .. }) => Some(note.index(len)),
    }
}

/// After every step: how each user sees the touched note (existence, content
/// and access level) matches the model.
async fn check_note_views(ctx: &Ctx<'_>, note: &ModelNote, step: &str) {
    for (u, user) in USERS.iter().enumerate() {
        let lvl = level(note, u);
        let context = format!("{step}, then {} fetches {}", user.name, note.id);
        let (status, fetched) = ctx
            .send(
                Method::GET,
                &format!("/v1/notes/{}", note.id),
                u,
                None,
                None,
            )
            .await;
        if lvl >= Level::Read {
            assert_eq!(status, StatusCode::OK, "{context}");
            assert_matches(&fetched, note, &context);
            assert_eq!(fetched["access"]["level"], lvl.as_str(), "{context}");
        } else {
            assert_eq!(status, StatusCode::NOT_FOUND, "{context}");
        }
    }
}

/// After a sequence: every user's whole view of the system matches the model.
async fn check_views(ctx: &Ctx<'_>, notes: &[ModelNote]) {
    for (u, user) in USERS.iter().enumerate() {
        let context = format!("final view of {}", user.name);

        // Listing (paged small to exercise cursors) shows exactly the readable notes.
        let mut listed = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let uri = match &cursor {
                Some(c) => format!("/v1/notes?limit=3&cursor={c}"),
                None => "/v1/notes?limit=3".to_owned(),
            };
            let (list_status, page) = ctx.send(Method::GET, &uri, u, None, None).await;
            assert_eq!(list_status, StatusCode::OK, "{context}");
            for item in page["items"].as_array().unwrap() {
                listed.push(item["id"].as_str().unwrap().to_owned());
            }
            match page["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => break,
            }
        }
        let listed_set: BTreeSet<String> = listed.iter().cloned().collect();
        assert_eq!(listed.len(), listed_set.len(), "{context}: duplicates");
        let expected: BTreeSet<String> = notes
            .iter()
            .filter(|n| level(n, u) >= Level::Read)
            .map(|n| n.id.clone())
            .collect();
        assert_eq!(listed_set, expected, "{context}: listed notes");

        for note in notes {
            let lvl = level(note, u);
            let note_context = format!("{context}, note {}", note.id);

            let (status, resp) = ctx
                .send(
                    Method::GET,
                    &format!("/v1/notes/{}", note.id),
                    u,
                    None,
                    None,
                )
                .await;
            if lvl >= Level::Read {
                assert_eq!(status, StatusCode::OK, "{note_context}");
                assert_matches(&resp, note, &note_context);
                assert_eq!(resp["access"]["level"], lvl.as_str(), "{note_context}");
            } else {
                assert_eq!(status, StatusCode::NOT_FOUND, "{note_context}");
            }

            // History: one revision per version, no gaps, editors only.
            let (history_status, history) = ctx
                .send(
                    Method::GET,
                    &format!("/v1/notes/{}/revisions?limit=100", note.id),
                    u,
                    None,
                    None,
                )
                .await;
            match lvl {
                Level::Write | Level::Owner => {
                    assert_eq!(history_status, StatusCode::OK, "{note_context}");
                    let versions: Vec<i64> = history["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|r| r["version"].as_i64().unwrap())
                        .collect();
                    let all_versions: Vec<i64> = (1..=note.version).rev().collect();
                    assert_eq!(versions, all_versions, "{note_context}: revisions");
                }
                Level::Read => assert_eq!(history_status, StatusCode::FORBIDDEN, "{note_context}"),
                Level::None => assert_eq!(history_status, StatusCode::NOT_FOUND, "{note_context}"),
            }
        }
    }
}

// ---------- the property ----------

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|c| c.parse().ok())
            .unwrap_or(DEFAULT_CASES),
        source_file: Some(file!()),
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..ProptestConfig::default()
    }
}

fn token(user: &User) -> String {
    let identity = IdentityClaims {
        sub: user.name.to_owned(),
        teams: user.teams.iter().map(ToString::to_string).collect(),
        perms: if user.can_share {
            vec!["notes:share".to_owned()]
        } else {
            Vec::new()
        },
    };
    dev_issuer::mint(
        DEV_PRIVATE_KEY,
        &identity,
        DEFAULT_ISSUER,
        DEFAULT_AUDIENCE,
        3600,
    )
    .unwrap()
}

#[sqlx::test]
async fn api_behaves_like_the_reference_model(pool: PgPool) {
    let verifier =
        JwtVerifier::from_public_pem(DEV_PUBLIC_KEY, DEFAULT_ISSUER, DEFAULT_AUDIENCE).unwrap();
    let router = build_app(AppState {
        pool: pool.clone(),
        verifier: Arc::new(verifier),
    });
    let tokens: Vec<String> = USERS.iter().map(token).collect();

    // proptest's runner is synchronous. Run it on a blocking thread and drive
    // each case's async body through this test's runtime handle; the test's
    // own thread keeps that runtime's IO driver going while it awaits.
    let handle = tokio::runtime::Handle::current();
    let outcome = tokio::task::spawn_blocking(move || {
        let ctx = Ctx {
            router: &router,
            tokens: &tokens,
        };
        TestRunner::new(config())
            .run(&prop::collection::vec(op(), 1..=MAX_OPS), |ops| {
                handle.block_on(run_case(&ctx, &pool, &ops));
                Ok(())
            })
            .map_err(|e| e.to_string())
    })
    .await
    .unwrap();

    if let Err(failure) = outcome {
        panic!("{failure}");
    }
}
