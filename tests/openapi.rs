//! Checks on the generated `OpenAPI` document. No database needed.
//!
//! `openapi.json` at the repo root is committed so reviewers and client
//! generators can read the contract without running anything. These tests keep
//! it honest: regenerate it with `just openapi` after changing the API.

use std::collections::BTreeSet;

use serde_json::Value;

const SPEC_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json");

fn generated() -> String {
    notes_service::openapi().to_pretty_json().unwrap() + "\n"
}

fn spec() -> Value {
    serde_json::from_str(&generated()).unwrap()
}

#[test]
fn committed_spec_is_up_to_date() {
    let generated = generated();
    if std::env::var_os("UPDATE_OPENAPI").is_some() {
        std::fs::write(SPEC_PATH, &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(SPEC_PATH).unwrap_or_default();
    assert!(
        committed == generated,
        "openapi.json is out of date with the code; run `just openapi`"
    );
}

#[test]
fn spec_lists_exactly_the_served_operations() {
    let spec = spec();
    let mut operations = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            operations.insert(format!("{} {path}", method.to_uppercase()));
        }
    }
    let expected: BTreeSet<String> = [
        "GET /healthz",
        "GET /v1/me",
        "GET /v1/notes",
        "POST /v1/notes",
        "GET /v1/notes/{id}",
        "PATCH /v1/notes/{id}",
        "DELETE /v1/notes/{id}",
        "PUT /v1/notes/{id}/sharing",
        "POST /v1/notes/{id}/restore",
        "GET /v1/notes/{id}/revisions",
        "GET /v1/notes/{id}/revisions/{version}",
        "POST /v1/notes/{id}/revisions/{version}/revert",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(operations, expected);
}

#[test]
fn authenticated_operations_document_401_and_writes_document_if_match() {
    let spec = spec();
    assert_eq!(
        spec["components"]["securitySchemes"]["bearer"]["scheme"],
        "bearer"
    );
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let name = format!("{method} {path}");
            if path == "/healthz" {
                assert_eq!(op["security"], serde_json::json!([{}]), "{name}");
                continue;
            }
            assert!(op["responses"].get("401").is_some(), "{name} lacks 401");

            let takes_if_match = op["parameters"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| p["name"] == "If-Match"));
            // Every write to an existing note, restore included: no exceptions.
            let is_existing_note_write = matches!(method.as_str(), "patch" | "put" | "delete")
                || (method == "post" && path.starts_with("/v1/notes/{id}"));
            assert_eq!(takes_if_match, is_existing_note_write, "{name}");
            if is_existing_note_write {
                // 400: a malformed If-Match.
                for code in ["400", "412", "428"] {
                    assert!(op["responses"].get(code).is_some(), "{name} lacks {code}");
                }
                assert!(
                    op["responses"]["412"]["headers"].get("ETag").is_some(),
                    "{name}: 412 must document the ETag to retry with"
                );
            }
            assert!(op["responses"].get("500").is_some(), "{name} lacks 500");
            assert_eq!(
                op["responses"]["401"]["headers"]["WWW-Authenticate"]["schema"]["type"], "string",
                "{name}"
            );
        }
    }
}
