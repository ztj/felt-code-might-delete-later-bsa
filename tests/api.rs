//! End-to-end tests through the real router against a real Postgres.
//!
//! `#[sqlx::test]` creates a fresh, migrated database per test from
//! `DATABASE_URL`, so tests are isolated and can run in parallel.
//! Run with `just test` (in Docker) or `just test-local`.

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
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const DEV_PRIVATE_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-private.pem");
const DEV_PUBLIC_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-public.pem");
/// A key the service does not trust.
const ROGUE_PRIVATE_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEICuGNoap519DiHkuf5Xkyz7vn9ZWzxtkG6idGyWOK9Ta
-----END PRIVATE KEY-----
";

// ---------- harness ----------

struct TestApp {
    router: Router,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Resp {
    fn etag(&self) -> String {
        self.headers[header::ETAG].to_str().unwrap().to_owned()
    }
    fn id(&self) -> String {
        self.body["id"].as_str().unwrap().to_owned()
    }
}

impl TestApp {
    fn new(pool: PgPool) -> Self {
        let verifier =
            JwtVerifier::from_public_pem(DEV_PUBLIC_KEY, DEFAULT_ISSUER, DEFAULT_AUDIENCE).unwrap();
        Self {
            router: build_app(AppState {
                pool,
                verifier: Arc::new(verifier),
            }),
        }
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        headers: &[(header::HeaderName, &str)],
        body: Option<Value>,
    ) -> Resp {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        for (k, v) in headers {
            req = req.header(k, *v);
        }
        let req = match body {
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
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Resp {
            status,
            headers,
            body,
        }
    }

    async fn get(&self, token: &str, uri: &str) -> Resp {
        self.call(Method::GET, uri, Some(token), &[], None).await
    }

    async fn create(&self, token: &str, body: Value) -> Resp {
        let r = self
            .call(Method::POST, "/v1/notes", Some(token), &[], Some(body))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "create failed: {}", r.body);
        r
    }

    async fn patch(&self, token: &str, id: &str, etag: &str, body: Value) -> Resp {
        self.call(
            Method::PATCH,
            &format!("/v1/notes/{id}"),
            Some(token),
            &[(header::IF_MATCH, etag)],
            Some(body),
        )
        .await
    }

    async fn share(&self, token: &str, id: &str, etag: &str, body: Value) -> Resp {
        self.call(
            Method::PUT,
            &format!("/v1/notes/{id}/sharing"),
            Some(token),
            &[(header::IF_MATCH, etag)],
            Some(body),
        )
        .await
    }

    async fn delete(&self, token: &str, id: &str, etag: &str) -> Resp {
        self.call(
            Method::DELETE,
            &format!("/v1/notes/{id}"),
            Some(token),
            &[(header::IF_MATCH, etag)],
            None,
        )
        .await
    }

    /// Ids of every note `token` can see via the list endpoint, following cursors.
    async fn list_all_ids(&self, token: &str, query: &str) -> Vec<String> {
        let mut ids = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut uri = format!("/v1/notes?limit=2{query}");
            if let Some(c) = &cursor {
                uri.push_str(&format!("&cursor={c}"));
            }
            let r = self.get(token, &uri).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.body);
            for item in r.body["items"].as_array().unwrap() {
                ids.push(item["id"].as_str().unwrap().to_owned());
            }
            match r.body["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => return ids,
            }
        }
    }
}

fn mint(sub: &str, teams: &[&str], perms: &[&str], ttl: i64) -> String {
    let identity = IdentityClaims {
        sub: sub.into(),
        teams: teams.iter().map(|s| s.to_string()).collect(),
        perms: perms.iter().map(|s| s.to_string()).collect(),
    };
    dev_issuer::mint(
        DEV_PRIVATE_KEY,
        &identity,
        DEFAULT_ISSUER,
        DEFAULT_AUDIENCE,
        ttl,
    )
    .unwrap()
}

// Same cast as dev/tokens.
fn alice() -> String {
    mint("alice", &["platform"], &["notes:share"], 300)
}
fn bob() -> String {
    mint("bob", &["platform", "ops"], &[], 300)
}
fn carol() -> String {
    mint("carol", &["ops"], &[], 300)
}
fn dave() -> String {
    mint("dave", &["research"], &[], 300)
}

// ---------- authentication ----------

#[sqlx::test]
async fn rejects_missing_and_bad_tokens(pool: PgPool) {
    let app = TestApp::new(pool);

    let r = app.call(Method::GET, "/v1/notes", None, &[], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(r.headers[header::CONTENT_TYPE], "application/problem+json");

    let identity = IdentityClaims {
        sub: "mallory".into(),
        teams: vec!["platform".into()],
        perms: vec!["notes:share".into()],
    };
    let bad_tokens = [
        "not-a-jwt".to_owned(),
        // Signed by a key we do not trust.
        dev_issuer::mint(
            ROGUE_PRIVATE_KEY,
            &identity,
            DEFAULT_ISSUER,
            DEFAULT_AUDIENCE,
            300,
        )
        .unwrap(),
        // Expired (beyond leeway).
        mint("alice", &["platform"], &[], -120),
        // Wrong audience / issuer.
        dev_issuer::mint(
            DEV_PRIVATE_KEY,
            &identity,
            DEFAULT_ISSUER,
            "other-service",
            300,
        )
        .unwrap(),
        dev_issuer::mint(
            DEV_PRIVATE_KEY,
            &identity,
            "someone-else",
            DEFAULT_AUDIENCE,
            300,
        )
        .unwrap(),
    ];
    for token in bad_tokens {
        let r = app.get(&token, "/v1/notes").await;
        assert_eq!(
            r.status,
            StatusCode::UNAUTHORIZED,
            "token accepted: {token}"
        );
    }
}

#[sqlx::test]
async fn me_reflects_token_claims(pool: PgPool) {
    let app = TestApp::new(pool);
    let r = app.get(&alice(), "/v1/me").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.body,
        json!({"username": "alice", "teams": ["platform"], "permissions": ["notes:share"]})
    );
}

// ---------- create / read ----------

#[sqlx::test]
async fn create_returns_note_with_location_and_etag(pool: PgPool) {
    let app = TestApp::new(pool);
    let r = app
        .create(
            &alice(),
            json!({"title": "  Runbook  ", "body": "steps", "tags": ["Ops", "ops", "db"], "team": "platform"}),
        )
        .await;
    assert_eq!(r.etag(), "\"1\"");
    assert_eq!(r.headers[header::LOCATION], format!("/v1/notes/{}", r.id()));
    assert_eq!(r.body["title"], "Runbook");
    assert_eq!(r.body["owner"], "alice");
    assert_eq!(r.body["team"], "platform");
    assert_eq!(r.body["tags"], json!(["db", "ops"]));
    assert_eq!(r.body["access"]["level"], "owner");

    let got = app.get(&alice(), &format!("/v1/notes/{}", r.id())).await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body["body"], "steps");
}

#[sqlx::test]
async fn create_validates_input(pool: PgPool) {
    let app = TestApp::new(pool);
    let cases = [
        json!({"title": ""}),
        json!({"title": "x".repeat(201)}),
        json!({"title": "ok", "tags": ["has space"]}),
        json!({"title": "ok", "unexpected": true}),
        json!({"body": "no title"}),
    ];
    for body in cases {
        let r = app
            .call(
                Method::POST,
                "/v1/notes",
                Some(&alice()),
                &[],
                Some(body.clone()),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "accepted {body}");
    }

    // Cannot create a note in a team you are not in.
    let r = app
        .call(
            Method::POST,
            "/v1/notes",
            Some(&carol()),
            &[],
            Some(json!({"title": "sneaky", "team": "platform"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[sqlx::test]
async fn conditional_get_returns_304(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app.create(&alice(), json!({"title": "cache me"})).await;
    let uri = format!("/v1/notes/{}", note.id());
    let r = app
        .call(
            Method::GET,
            &uri,
            Some(&alice()),
            &[(header::IF_NONE_MATCH, "\"1\"")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    let r = app
        .call(
            Method::GET,
            &uri,
            Some(&alice()),
            &[(header::IF_NONE_MATCH, "\"0\"")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

// ---------- access control ----------

#[sqlx::test]
async fn private_notes_are_invisible_to_everyone_else(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app.create(&alice(), json!({"title": "diary"})).await;
    let uri = format!("/v1/notes/{}", note.id());

    // Teammate bob gets 404, not 403: existence is not leaked.
    assert_eq!(app.get(&bob(), &uri).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        app.patch(&bob(), &note.id(), "\"1\"", json!({"title": "x"}))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // Unknown and malformed ids look the same.
    assert_eq!(
        app.get(&bob(), "/v1/notes/00000000-0000-0000-0000-000000000000")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.get(&bob(), "/v1/notes/nope").await.status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test]
async fn team_members_can_edit_but_not_delete_or_move(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(&alice(), json!({"title": "plan", "team": "platform"}))
        .await;
    let id = note.id();

    let r = app.get(&bob(), &format!("/v1/notes/{id}")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["access"]["level"], "write");
    assert_eq!(r.body["access"]["can_delete"], false);

    let r = app
        .patch(&bob(), &id, "\"1\"", json!({"body": "bob was here"}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.etag(), "\"2\"");

    let r = app
        .patch(&bob(), &id, "\"2\"", json!({"team": "ops"}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        app.delete(&bob(), &id, "\"2\"").await.status,
        StatusCode::FORBIDDEN
    );

    // Carol (ops only) cannot see a platform note at all.
    assert_eq!(
        app.get(&carol(), &format!("/v1/notes/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test]
async fn owner_can_move_note_only_to_own_teams(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(&bob(), json!({"title": "handoff", "team": "platform"}))
        .await;
    let id = note.id();

    let r = app
        .patch(&bob(), &id, "\"1\"", json!({"team": "research"}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = app
        .patch(&bob(), &id, "\"1\"", json!({"team": "ops"}))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["team"], "ops");
    assert_eq!(
        app.get(&carol(), &format!("/v1/notes/{id}")).await.status,
        StatusCode::OK
    );

    let r = app.patch(&bob(), &id, "\"2\"", json!({"team": null})).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["team"], Value::Null);
    assert_eq!(
        app.get(&carol(), &format!("/v1/notes/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
}

// ---------- optimistic concurrency ----------

#[sqlx::test]
async fn writes_require_matching_if_match(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app.create(&alice(), json!({"title": "v1"})).await;
    let id = note.id();

    let r = app
        .call(
            Method::PATCH,
            &format!("/v1/notes/{id}"),
            Some(&alice()),
            &[],
            Some(json!({"title": "v2"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);

    let r = app
        .patch(&alice(), &id, "\"1\"", json!({"title": "v2"}))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["version"], 2);

    // A client still holding version 1 is told it is stale, and what is current.
    let r = app
        .patch(&alice(), &id, "\"1\"", json!({"title": "stale"}))
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(r.etag(), "\"2\"");
    assert_eq!(r.body["current_version"], 2);

    assert_eq!(
        app.delete(&alice(), &id, "\"1\"").await.status,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        app.get(&alice(), &format!("/v1/notes/{id}")).await.body["title"],
        "v2"
    );
}

#[sqlx::test]
async fn concurrent_edits_cannot_both_win(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(&alice(), json!({"title": "race", "team": "platform"}))
        .await;
    let id = note.id();

    // Both clients read version 1 and write at the same time.
    for round in 1..=5 {
        let etag = format!("\"{round}\"");
        let (alice, bob) = (alice(), bob());
        let (a, b) = tokio::join!(
            app.patch(
                &alice,
                &id,
                &etag,
                json!({"body": format!("alice {round}")})
            ),
            app.patch(&bob, &id, &etag, json!({"body": format!("bob {round}")})),
        );
        let mut statuses = [a.status, b.status];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::PRECONDITION_FAILED],
            "round {round}: exactly one writer must win"
        );
    }
    let r = app.get(&alice(), &format!("/v1/notes/{id}")).await;
    assert_eq!(r.body["version"], 6);

    // Exactly one revision per successful write: no gaps, no duplicates.
    let r = app
        .get(&alice(), &format!("/v1/notes/{id}/revisions"))
        .await;
    assert_eq!(versions(&r.body), vec![6, 5, 4, 3, 2, 1]);
}

// ---------- sharing ----------

#[sqlx::test]
async fn sharing_grants_read_only_access(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(
            &alice(),
            json!({"title": "architecture", "team": "platform"}),
        )
        .await;
    let id = note.id();
    let uri = format!("/v1/notes/{id}");
    assert_eq!(app.get(&dave(), &uri).await.status, StatusCode::NOT_FOUND);

    let r = app
        .share(
            &alice(),
            &id,
            "\"1\"",
            json!({"org_wide": false, "teams": ["research"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.body["sharing"],
        json!({"org_wide": false, "teams": ["research"]})
    );

    let r = app.get(&dave(), &uri).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["access"]["level"], "read");
    assert_eq!(
        app.patch(&dave(), &id, "\"2\"", json!({"title": "mine now"}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    // Carol's team was not included.
    assert_eq!(app.get(&carol(), &uri).await.status, StatusCode::NOT_FOUND);

    let r = app
        .share(
            &alice(),
            &id,
            "\"2\"",
            json!({"org_wide": true, "teams": []}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(app.get(&carol(), &uri).await.status, StatusCode::OK);
    let stranger = mint("erin", &[], &[], 300);
    assert_eq!(app.get(&stranger, &uri).await.status, StatusCode::OK);
}

#[sqlx::test]
async fn widening_visibility_requires_share_permission(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(&bob(), json!({"title": "ops notes", "team": "ops"}))
        .await;
    let id = note.id();

    // Bob can edit but lacks notes:share.
    let r = app
        .share(&bob(), &id, "\"1\"", json!({"org_wide": true}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // A privileged member of the owning team can widen it.
    let note = app
        .create(
            &bob(),
            json!({"title": "platform notes", "team": "platform"}),
        )
        .await;
    let r = app
        .share(&alice(), &note.id(), "\"1\"", json!({"org_wide": true}))
        .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "alice is in platform and may share"
    );

    let shared_id = note.id();
    // Bob can't widen further, but can narrow what alice opened up.
    let r = app
        .share(
            &bob(),
            &shared_id,
            "\"2\"",
            json!({"org_wide": true, "teams": ["research"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = app
        .share(&bob(), &shared_id, "\"2\"", json!({"org_wide": false}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["sharing"]["org_wide"], false);
}

#[sqlx::test]
async fn read_only_viewers_cannot_change_sharing(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(&carol(), json!({"title": "ops", "team": "ops"}))
        .await;
    // Make it org-wide via a privileged ops member.
    let ops_lead = mint("olga", &["ops"], &["notes:share"], 300);
    let r = app
        .share(&ops_lead, &note.id(), "\"1\"", json!({"org_wide": true}))
        .await;
    assert_eq!(r.status, StatusCode::OK);

    // Alice has notes:share but only read access here.
    let r = app
        .share(&alice(), &note.id(), "\"2\"", json!({"org_wide": false}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

// ---------- delete / restore ----------

#[sqlx::test]
async fn soft_delete_and_restore(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(&alice(), json!({"title": "temp", "team": "platform"}))
        .await;
    let id = note.id();
    let uri = format!("/v1/notes/{id}");

    assert_eq!(
        app.delete(&alice(), &id, "\"1\"").await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(app.get(&alice(), &uri).await.status, StatusCode::NOT_FOUND);
    assert_eq!(app.get(&bob(), &uri).await.status, StatusCode::NOT_FOUND);
    assert!(app.list_all_ids(&bob(), "").await.is_empty());

    let restore = format!("{uri}/restore");
    let r = app
        .call(Method::POST, &restore, Some(&bob()), &[], None)
        .await;
    assert_eq!(
        r.status,
        StatusCode::NOT_FOUND,
        "only the owner may restore"
    );
    let r = app
        .call(Method::POST, &restore, Some(&alice()), &[], None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["version"], 3);
    let r = app
        .call(Method::POST, &restore, Some(&alice()), &[], None)
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(app.get(&bob(), &uri).await.status, StatusCode::OK);
}

// ---------- listing ----------

/// The SQL visibility predicate (list) and the Rust policy (get) must agree.
#[sqlx::test]
async fn list_visibility_matches_single_note_access(pool: PgPool) {
    let app = TestApp::new(pool);
    let ops_lead = mint("olga", &["ops"], &["notes:share"], 300);

    let mut all = Vec::new();
    all.push(
        app.create(&alice(), json!({"title": "alice private"}))
            .await
            .id(),
    );
    all.push(
        app.create(&alice(), json!({"title": "platform", "team": "platform"}))
            .await
            .id(),
    );
    all.push(
        app.create(&carol(), json!({"title": "ops", "team": "ops"}))
            .await
            .id(),
    );
    all.push(
        app.create(&dave(), json!({"title": "research", "team": "research"}))
            .await
            .id(),
    );
    let shared = app
        .create(&ops_lead, json!({"title": "ops->research", "team": "ops"}))
        .await;
    app.share(
        &ops_lead,
        &shared.id(),
        "\"1\"",
        json!({"org_wide": false, "teams": ["research"]}),
    )
    .await;
    all.push(shared.id());
    let public = app.create(&alice(), json!({"title": "announcement"})).await;
    app.share(&alice(), &public.id(), "\"1\"", json!({"org_wide": true}))
        .await;
    all.push(public.id());

    let stranger = mint("erin", &["sales"], &[], 300);
    for token in [alice(), bob(), carol(), dave(), ops_lead.clone(), stranger] {
        let listed: BTreeSet<String> = app.list_all_ids(&token, "").await.into_iter().collect();
        let mut gettable = BTreeSet::new();
        for id in &all {
            if app.get(&token, &format!("/v1/notes/{id}")).await.status == StatusCode::OK {
                gettable.insert(id.clone());
            }
        }
        assert_eq!(listed, gettable);
    }

    // Spot-check a few expectations directly.
    assert_eq!(app.list_all_ids(&dave(), "").await.len(), 3); // research + shared + public
    assert_eq!(app.list_all_ids(&bob(), "").await.len(), 4); // platform + ops x2 + public
}

#[sqlx::test]
async fn keyset_pagination_is_stable_under_inserts(pool: PgPool) {
    let app = TestApp::new(pool);
    let mut created = Vec::new();
    for i in 0..7 {
        created.push(
            app.create(&alice(), json!({"title": format!("note {i}")}))
                .await
                .id(),
        );
    }

    let first = app.get(&alice(), "/v1/notes?limit=3").await;
    let page1: Vec<String> = first.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(page1.len(), 3);
    let cursor = first.body["next_cursor"].as_str().unwrap().to_owned();

    // A new note arrives mid-pagination; it sorts before the cursor, so it must
    // not shift the remaining pages (offset pagination would repeat a row here).
    app.create(&alice(), json!({"title": "late arrival"})).await;

    let mut rest = Vec::new();
    let mut cursor = Some(cursor);
    while let Some(c) = cursor {
        let r = app
            .get(&alice(), &format!("/v1/notes?limit=3&cursor={c}"))
            .await;
        for n in r.body["items"].as_array().unwrap() {
            rest.push(n["id"].as_str().unwrap().to_owned());
        }
        cursor = r.body["next_cursor"].as_str().map(str::to_owned);
    }

    let mut seen: Vec<String> = page1.into_iter().chain(rest).collect();
    // Newest first: the reverse of creation order.
    let expected: Vec<String> = created.iter().rev().cloned().collect();
    assert_eq!(seen, expected);
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 7);

    assert_eq!(
        app.get(&alice(), "/v1/notes?cursor=garbage").await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.get(&alice(), "/v1/notes?limit=1000").await.status,
        StatusCode::BAD_REQUEST
    );
}

#[sqlx::test]
async fn list_filters_by_tag_team_owner_and_search(pool: PgPool) {
    let app = TestApp::new(pool);
    let a = app
        .create(
            &alice(),
            json!({"title": "Postgres failover runbook", "body": "Promote the replica", "tags": ["db", "runbook"], "team": "platform"}),
        )
        .await
        .id();
    let b = app
        .create(
            &bob(),
            json!({"title": "Deploy checklist", "body": "Run migrations before failover drills", "tags": ["runbook"], "team": "ops"}),
        )
        .await
        .id();
    let c = app
        .create(
            &bob(),
            json!({"title": "Lunch ideas", "tags": ["food"], "team": "platform"}),
        )
        .await
        .id();

    let ids = |v: Vec<String>| v.into_iter().collect::<BTreeSet<_>>();
    let set = |xs: &[&String]| xs.iter().map(|s| (*s).clone()).collect::<BTreeSet<_>>();

    assert_eq!(
        ids(app.list_all_ids(&bob(), "&tag=RUNBOOK").await),
        set(&[&a, &b])
    );
    assert_eq!(
        ids(app.list_all_ids(&bob(), "&team=platform").await),
        set(&[&a, &c])
    );
    assert_eq!(
        ids(app.list_all_ids(&bob(), "&owner=bob").await),
        set(&[&b, &c])
    );
    // Stemmed full-text search over title and body.
    assert_eq!(
        ids(app.list_all_ids(&bob(), "&q=failover").await),
        set(&[&a, &b])
    );
    assert_eq!(
        ids(app.list_all_ids(&bob(), "&q=promoted%20replicas").await),
        set(&[&a])
    );
    assert_eq!(
        ids(app.list_all_ids(&bob(), "&q=failover&tag=db").await),
        set(&[&a])
    );
    // Filters never widen visibility: carol sees only the ops note.
    assert_eq!(
        ids(app.list_all_ids(&carol(), "&q=failover").await),
        set(&[&b])
    );

    let r = app.get(&bob(), "/v1/notes?bogus=1").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = app.get(&bob(), "/v1/notes").await;
    assert!(r.body["items"][0]["excerpt"].is_string());
    assert!(r.body["items"][0].get("body").is_none());
}

#[sqlx::test]
async fn health_check(pool: PgPool) {
    let app = TestApp::new(pool);
    let r = app.call(Method::GET, "/healthz", None, &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
}

// ---------- revision history ----------

fn versions(page: &Value) -> Vec<i64> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["version"].as_i64().unwrap())
        .collect()
}

#[sqlx::test]
async fn history_records_every_change_with_editor(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(
            &alice(),
            json!({"title": "Runbook", "body": "v1", "team": "platform"}),
        )
        .await;
    let id = note.id();

    app.patch(&bob(), &id, "\"1\"", json!({"body": "bob's fix"}))
        .await;
    app.share(
        &alice(),
        &id,
        "\"2\"",
        json!({"org_wide": false, "teams": ["research"]}),
    )
    .await;
    app.patch(
        &alice(),
        &id,
        "\"3\"",
        json!({"title": "Runbook v2", "tags": ["db"]}),
    )
    .await;
    assert_eq!(
        app.delete(&alice(), &id, "\"4\"").await.status,
        StatusCode::NO_CONTENT
    );
    let r = app
        .call(
            Method::POST,
            &format!("/v1/notes/{id}/restore"),
            Some(&alice()),
            &[],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);

    let r = app.get(&bob(), &format!("/v1/notes/{id}/revisions")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let summary: Vec<(i64, String, String, Value)> = r.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["version"].as_i64().unwrap(),
                i["action"].as_str().unwrap().to_owned(),
                i["editor"].as_str().unwrap().to_owned(),
                i["changed"].clone(),
            )
        })
        .collect();
    let s = |x: &str| x.to_owned();
    assert_eq!(
        summary,
        vec![
            (6, s("restored"), s("alice"), json!([])),
            (5, s("deleted"), s("alice"), json!([])),
            (4, s("edited"), s("alice"), json!(["title", "tags"])),
            (3, s("shared"), s("alice"), json!(["sharing"])),
            (2, s("edited"), s("bob"), json!(["body"])),
            (1, s("created"), s("alice"), json!([])),
        ]
    );

    // Full snapshot of an old version.
    let r = app
        .get(&alice(), &format!("/v1/notes/{id}/revisions/2"))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["body"], "bob's fix");
    assert_eq!(r.body["title"], "Runbook");
    assert_eq!(r.body["sharing"]["teams"], json!([]));
    assert_eq!(
        app.get(&alice(), &format!("/v1/notes/{id}/revisions/99"))
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Keyset pagination over versions.
    let page1 = app
        .get(&alice(), &format!("/v1/notes/{id}/revisions?limit=4"))
        .await;
    assert_eq!(versions(&page1.body), vec![6, 5, 4, 3]);
    let cursor = page1.body["next_cursor"].as_str().unwrap();
    let page2 = app
        .get(
            &alice(),
            &format!("/v1/notes/{id}/revisions?limit=4&cursor={cursor}"),
        )
        .await;
    assert_eq!(versions(&page2.body), vec![2, 1]);
    assert!(page2.body.get("next_cursor").is_none());
}

#[sqlx::test]
async fn history_requires_edit_access(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(
            &alice(),
            json!({"title": "public face", "body": "secret draft", "team": "platform"}),
        )
        .await;
    let id = note.id();
    app.patch(&alice(), &id, "\"1\"", json!({"body": "cleaned up"}))
        .await;
    app.share(
        &alice(),
        &id,
        "\"2\"",
        json!({"org_wide": false, "teams": ["research"]}),
    )
    .await;

    // Dave can read the current note but must not see the earlier draft.
    assert_eq!(
        app.get(&dave(), &format!("/v1/notes/{id}")).await.status,
        StatusCode::OK
    );
    for uri in [
        format!("/v1/notes/{id}/revisions"),
        format!("/v1/notes/{id}/revisions/1"),
    ] {
        assert_eq!(
            app.get(&dave(), &uri).await.status,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
        assert_eq!(
            app.get(&carol(), &uri).await.status,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    let r = app
        .call(
            Method::POST,
            &format!("/v1/notes/{id}/revisions/1/revert"),
            Some(&dave()),
            &[(header::IF_MATCH, "\"3\"")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[sqlx::test]
async fn revert_restores_old_content_as_a_new_version(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(
            &alice(),
            json!({"title": "Plan", "body": "the good version", "tags": ["a"], "team": "platform"}),
        )
        .await;
    let id = note.id();
    app.patch(&bob(), &id, "\"1\"", json!({"body": "oops", "tags": ["b"]}))
        .await;
    app.share(&alice(), &id, "\"2\"", json!({"org_wide": true}))
        .await;

    let revert = format!("/v1/notes/{id}/revisions/1/revert");
    let r = app
        .call(Method::POST, &revert, Some(&bob()), &[], None)
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    let r = app
        .call(
            Method::POST,
            &revert,
            Some(&bob()),
            &[(header::IF_MATCH, "\"2\"")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);

    let r = app
        .call(
            Method::POST,
            &revert,
            Some(&bob()),
            &[(header::IF_MATCH, "\"3\"")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["version"], 4);
    assert_eq!(r.body["body"], "the good version");
    assert_eq!(r.body["tags"], json!(["a"]));
    // Sharing is not rolled back by a content revert.
    assert_eq!(r.body["sharing"]["org_wide"], true);

    let r = app
        .get(&alice(), &format!("/v1/notes/{id}/revisions?limit=1"))
        .await;
    assert_eq!(r.body["items"][0]["action"], "reverted");
    assert_eq!(r.body["items"][0]["editor"], "bob");
    assert_eq!(r.body["items"][0]["changed"], json!(["body", "tags"]));

    let r = app
        .call(
            Method::POST,
            &format!("/v1/notes/{id}/revisions/42/revert"),
            Some(&bob()),
            &[(header::IF_MATCH, "\"4\"")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn no_op_writes_do_not_create_versions(pool: PgPool) {
    let app = TestApp::new(pool);
    let note = app
        .create(
            &alice(),
            json!({"title": "same", "tags": ["x"], "team": "platform"}),
        )
        .await;
    let id = note.id();

    let r = app
        .patch(
            &alice(),
            &id,
            "\"1\"",
            json!({"title": " same ", "tags": ["X"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.etag(), "\"1\"");
    let r = app
        .share(
            &alice(),
            &id,
            "\"1\"",
            json!({"org_wide": false, "teams": []}),
        )
        .await;
    assert_eq!(r.etag(), "\"1\"");

    let r = app
        .get(&alice(), &format!("/v1/notes/{id}/revisions"))
        .await;
    assert_eq!(versions(&r.body), vec![1]);
}

#[sqlx::test]
async fn serves_openapi_document_and_docs_page(pool: PgPool) {
    let app = TestApp::new(pool);
    let r = app
        .call(Method::GET, "/openapi.json", None, &[], None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(r.body["openapi"], "3.1.0");
    assert!(r.body["paths"]["/v1/notes/{id}/revisions"].is_object());

    let r = app.call(Method::GET, "/docs", None, &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.as_str().unwrap().contains("SwaggerUIBundle"));
}
