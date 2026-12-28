//! Junk-input property test: arbitrary bodies, content types, query strings
//! and path segments thrown at every route, through the real router and a
//! real Postgres.
//!
//! The property: a request never gets a 5xx, and every 4xx is an RFC 9457
//! `application/problem+json` body whose `status` matches the response.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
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
    test_runner::{FileFailurePersistence, TestRunner},
};
use serde_json::{Map, Value};
use sqlx::PgPool;
use tower::ServiceExt;

mod support;

const DEV_PRIVATE_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-private.pem");
const DEV_PUBLIC_KEY: &[u8] = include_bytes!("../dev/keys/jwt-dev-public.pem");
const DEFAULT_CASES: u32 = 256;

/// Real field names mixed with random ones, so many bodies are almost valid.
const FIELDS: [&str; 6] = ["title", "body", "tags", "team", "org_wide", "teams"];
const QUERY_KEYS: [&str; 6] = ["q", "tag", "team", "owner", "limit", "cursor"];

// ---------- generators ----------

fn json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<f64>()
            .prop_filter("JSON has no NaN/inf", |f| f.is_finite())
            .prop_map(Value::from),
        ".{0,250}".prop_map(Value::from),
    ];
    let key = prop_oneof![
        prop::sample::select(FIELDS.to_vec()).prop_map(String::from),
        "[a-z_]{1,8}"
    ];
    leaf.prop_recursive(3, 24, 6, move |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(key.clone(), inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

#[derive(Debug, Clone)]
enum Payload {
    Json(Value),
    Bytes(Vec<u8>),
    Empty,
}

fn payload() -> impl Strategy<Value = Payload> {
    prop_oneof![
        6 => json().prop_map(Payload::Json),
        2 => prop::collection::vec(any::<u8>(), 0..200).prop_map(Payload::Bytes),
        1 => Just(Payload::Empty),
    ]
}

fn content_type() -> impl Strategy<Value = Option<&'static str>> {
    prop_oneof![
        6 => Just(Some("application/json")),
        1 => Just(Some("text/plain")),
        1 => Just(None),
    ]
}

/// Stands in for the real note's id, which is only known once the test runs.
const NOTE: &str = "{note}";

/// A single path segment, so it always hits a real route: half the time the
/// real note, so the handlers behind the id lookup are reached too.
fn segment() -> impl Strategy<Value = String> {
    prop_oneof![Just(NOTE.to_owned()), "[A-Za-z0-9._~-]{1,40}"]
}

fn query() -> impl Strategy<Value = String> {
    let key = prop_oneof![
        3 => prop::sample::select(QUERY_KEYS.to_vec()).prop_map(String::from),
        1 => "[a-z]{1,6}",
    ];
    // Plausible values too, so valid queries are common enough to check
    // that the spec's idea of valid matches the code's.
    let value = prop_oneof![
        2 => ".{0,20}",
        1 => (-5i64..1000).prop_map(|n| n.to_string()),
        1 => "[a-z][a-z0-9-]{0,8}",
    ];
    prop::collection::vec((key, value), 0..4).prop_map(|pairs| {
        pairs
            .iter()
            .map(|(k, v)| format!("{k}={}", percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&")
    })
}

fn percent_encode(raw: &str) -> String {
    raw.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[derive(Debug, Clone)]
enum Probe {
    Create(Payload, Option<&'static str>),
    Patch(Payload, Option<&'static str>, Option<String>),
    Share(Payload, Option<&'static str>, Option<String>),
    List(String),
    Get(String),
    Revisions(String, String),
    Revert(String, String),
}

fn if_match() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        (0i64..4).prop_map(|v| Some(format!("\"{v}\""))),
        "[ -~]{0,12}".prop_map(Some),
    ]
}

fn probe() -> impl Strategy<Value = Probe> {
    prop_oneof![
        (payload(), content_type()).prop_map(|(p, c)| Probe::Create(p, c)),
        (payload(), content_type(), if_match()).prop_map(|(p, c, m)| Probe::Patch(p, c, m)),
        (payload(), content_type(), if_match()).prop_map(|(p, c, m)| Probe::Share(p, c, m)),
        query().prop_map(Probe::List),
        segment().prop_map(Probe::Get),
        (segment(), query()).prop_map(|(s, q)| Probe::Revisions(s, q)),
        (segment(), segment()).prop_map(|(s, v)| Probe::Revert(s, v)),
    ]
}

// ---------- running ----------

fn request(
    method: Method,
    uri: &str,
    token: &str,
    payload: Option<(&Payload, Option<&str>)>,
    if_match: Option<&str>,
) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(tag) = if_match {
        req = req.header(header::IF_MATCH, tag);
    }
    let body = match payload {
        Some((p, content_type)) => {
            if let Some(ct) = content_type {
                req = req.header(header::CONTENT_TYPE, ct);
            }
            match p {
                Payload::Json(v) => Body::from(v.to_string()),
                Payload::Bytes(b) => Body::from(b.clone()),
                Payload::Empty => Body::empty(),
            }
        }
        None => Body::empty(),
    };
    req.body(body).unwrap()
}

async fn check(router: &Router, token: &str, note: &str, probe: &Probe) {
    // Request bodies have exactly one shape: an object.
    let must_be_refused_as_non_object = matches!(
        probe,
        Probe::Create(Payload::Json(v), Some("application/json")) if !v.is_object()
    );
    let req = match probe {
        Probe::Create(p, c) => request(Method::POST, "/v1/notes", token, Some((p, *c)), None),
        Probe::Patch(p, c, m) => request(
            Method::PATCH,
            &format!("/v1/notes/{note}"),
            token,
            Some((p, *c)),
            m.as_deref(),
        ),
        Probe::Share(p, c, m) => request(
            Method::PUT,
            &format!("/v1/notes/{note}/sharing"),
            token,
            Some((p, *c)),
            m.as_deref(),
        ),
        Probe::List(q) => request(Method::GET, &format!("/v1/notes?{q}"), token, None, None),
        Probe::Get(s) => request(Method::GET, &format!("/v1/notes/{s}"), token, None, None),
        Probe::Revisions(s, q) => request(
            Method::GET,
            &format!("/v1/notes/{s}/revisions?{q}"),
            token,
            None,
            None,
        ),
        Probe::Revert(s, v) => request(
            Method::POST,
            &format!("/v1/notes/{s}/revisions/{v}/revert"),
            token,
            None,
            Some("\"1\""),
        ),
    };

    let (mut parts, body) = req.into_parts();
    parts.uri = parts.uri.to_string().replace(NOTE, note).parse().unwrap();
    let (method, uri) = (parts.method.clone(), parts.uri.to_string());
    let res = router
        .clone()
        .oneshot(Request::from_parts(parts, body))
        .await
        .unwrap();
    let status = res.status();
    let content_type = res
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| v.to_str().unwrap_or_default().to_owned());
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    support::check_response(false, &method, &uri, status, &headers, &bytes);

    assert!(!status.is_server_error(), "{status}: {text}");
    if status.is_client_error() {
        assert_eq!(
            content_type.as_deref(),
            Some("application/problem+json"),
            "{status}: {text}"
        );
        let problem: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["status"], status.as_u16(), "{text}");
    }
    spec_valid_is_not_refused(probe, &method, &uri, status, &text);
    if must_be_refused_as_non_object {
        assert_eq!(status.as_u16(), 400, "{text}");
        assert!(text.contains("expected a JSON object"), "{text}");
    }
}

/// What the spec calls valid must not be refused as bad input: the
/// converse of checking the responses against it.
fn spec_valid_is_not_refused(
    probe: &Probe,
    method: &Method,
    uri: &str,
    status: StatusCode,
    text: &str,
) {
    // A create with a spec-valid body.
    if let Probe::Create(Payload::Json(v), Some("application/json")) = probe
        && support::request_conforms("CreateNote", v).is_ok()
    {
        assert!(
            status != 400 && status != 415,
            "spec-valid create {v} refused: {text}"
        );
    }
    // Likewise a request without a body whose path and query the spec calls
    // valid. A cursor is opaque: only the ones the server issued are valid,
    // which no schema can say.
    let bodyless = matches!(
        probe,
        Probe::List(_) | Probe::Get(_) | Probe::Revisions(..) | Probe::Revert(..)
    );
    let names_cursor = match probe {
        Probe::List(q) | Probe::Revisions(_, q) => q
            .split('&')
            .any(|pair| pair.split('=').next() == Some("cursor")),
        _ => false,
    };
    if bodyless && !names_cursor && support::target_conforms(method, uri).is_ok() {
        assert_ne!(
            status.as_u16(),
            400,
            "spec-valid {method} {uri} refused: {text}"
        );
    }
}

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

#[sqlx::test]
async fn junk_input_never_causes_server_errors_or_bare_4xx(pool: PgPool) {
    let verifier =
        JwtVerifier::from_public_pem(DEV_PUBLIC_KEY, DEFAULT_ISSUER, DEFAULT_AUDIENCE).unwrap();
    let router = build_app(AppState {
        pool,
        verifier: Arc::new(verifier),
    });
    let identity = IdentityClaims {
        sub: "alice".into(),
        teams: vec!["platform".into()],
        perms: vec!["notes:share".into()],
    };
    let token = dev_issuer::mint(
        DEV_PRIVATE_KEY,
        &identity,
        DEFAULT_ISSUER,
        DEFAULT_AUDIENCE,
        3600,
    )
    .unwrap();

    // A real note to aim the PATCH and sharing probes at.
    let created = router
        .clone()
        .oneshot(request(
            Method::POST,
            "/v1/notes",
            &token,
            Some((
                &Payload::Json(serde_json::json!({"title": "target", "team": "platform"})),
                Some("application/json"),
            )),
            None,
        ))
        .await
        .unwrap();
    let bytes = created.into_body().collect().await.unwrap().to_bytes();
    let note: Value = serde_json::from_slice(&bytes).unwrap();
    let note_id = note["id"].as_str().unwrap().to_owned();

    let handle = tokio::runtime::Handle::current();
    let outcome = tokio::task::spawn_blocking(move || {
        TestRunner::new(config())
            .run(&probe(), |probe| {
                handle.block_on(check(&router, &token, &note_id, &probe));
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
