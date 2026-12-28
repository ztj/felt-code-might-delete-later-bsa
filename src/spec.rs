//! Facts the `OpenAPI` document must state, taken from the code's own
//! constants rather than restated in annotations, so the two cannot drift.

use serde_json::{Value, json};
use utoipa::{
    Modify,
    openapi::{
        self, Array, Content, Header, HttpMethod, Object, ObjectBuilder, Ref, RefOr,
        ResponseBuilder, Schema, Type,
        path::{Operation, ParameterIn},
        schema::{ArrayItems, KnownFormat, SchemaFormat, SchemaType},
    },
};

use crate::{
    auth::MAX_IDENTIFIER_CHARS,
    notes::{
        handlers::IF_MATCH_PATTERN,
        model::{
            EXCERPT_CHARS, MAX_BODY_CHARS, MAX_SHARED_TEAMS, MAX_TAG_CHARS, MAX_TAGS,
            MAX_TITLE_CHARS, TAG_PATTERN,
        },
        pagination::{DEFAULT_LIMIT, MAX_LIMIT},
        policy::Access,
        revisions::{BASELINE_ACTION, CHANGEABLE_FIELDS, RevisionAction},
    },
};

pub struct Facts;

impl Modify for Facts {
    fn modify(&self, openapi: &mut openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            for (name, schema) in &mut components.schemas {
                walk(schema, REQUEST_SCHEMAS.contains(&name.as_str()));
                // A PATCH that names no field is a 400 ("no changes").
                if name == "UpdateNote"
                    && let RefOr::T(Schema::Object(object)) = schema
                {
                    object.min_properties = Some(1);
                }
            }
        }
        for item in openapi.paths.paths.values_mut() {
            for method in [
                HttpMethod::Get,
                HttpMethod::Post,
                HttpMethod::Put,
                HttpMethod::Patch,
                HttpMethod::Delete,
            ] {
                if let Some(op) = operation(item, &method) {
                    parameters(op);
                    responses(op);
                }
            }
        }
    }
}

fn operation<'a>(
    item: &'a mut openapi::PathItem,
    method: &HttpMethod,
) -> Option<&'a mut Operation> {
    match method {
        HttpMethod::Get => item.get.as_mut(),
        HttpMethod::Post => item.post.as_mut(),
        HttpMethod::Put => item.put.as_mut(),
        HttpMethod::Patch => item.patch.as_mut(),
        HttpMethod::Delete => item.delete.as_mut(),
        _ => None,
    }
}

fn parameters(op: &mut Operation) {
    for param in op.parameters.iter_mut().flatten() {
        let RefOr::T(param) = param else { continue };
        param.schema = match (&param.parameter_in, param.name.as_str()) {
            // The one spelling `parse_if_match` accepts.
            (ParameterIn::Header, "If-Match") => Some(
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .pattern(Some(IF_MATCH_PATTERN))
                    .examples([json!("\"3\"")])
                    .into(),
            ),
            // The bounds `clamp_limit` enforces.
            (ParameterIn::Query, "limit") => Some(
                ObjectBuilder::new()
                    .schema_type(Type::Integer)
                    .format(Some(SchemaFormat::KnownFormat(KnownFormat::Int32)))
                    .minimum(Some(1))
                    .maximum(Some(MAX_LIMIT))
                    .default(Some(json!(DEFAULT_LIMIT)))
                    .into(),
            ),
            // The list filters follow the rules of the fields they match
            // (`ListParams::normalize`).
            (ParameterIn::Query, "q") => {
                Some(string_param(|o| o.pattern = Some(NO_NUL.to_owned())))
            }
            (ParameterIn::Query, "team" | "owner") => Some(string_param(|o| identifier(o, true))),
            (ParameterIn::Query, "tag") => Some(string_param(|o| {
                length(o, 1, MAX_TAG_CHARS);
                o.pattern = Some(tag_request());
            })),
            // Versions start at 1.
            (ParameterIn::Path, "version") => Some(
                ObjectBuilder::new()
                    .schema_type(Type::Integer)
                    .format(Some(SchemaFormat::KnownFormat(KnownFormat::Int64)))
                    .minimum(Some(1))
                    .into(),
            ),
            _ => continue,
        };
    }
}

fn string_param(constrain: impl FnOnce(&mut Object)) -> RefOr<Schema> {
    let mut object = ObjectBuilder::new().schema_type(Type::String).build();
    constrain(&mut object);
    Schema::Object(object).into()
}

fn string_header(description: &str) -> RefOr<Header> {
    let mut header = Header::new(ObjectBuilder::new().schema_type(Type::String));
    header.description = Some(description.to_owned());
    RefOr::T(header)
}

fn responses(op: &mut Operation) {
    let authenticated = op.responses.responses.contains_key("401");
    for (status, response) in &mut op.responses.responses {
        let RefOr::T(response) = response else {
            continue;
        };
        let (name, description) = match status.as_str() {
            "401" => ("WWW-Authenticate", "Always `Bearer`"),
            "304" => ("ETag", "The note's current version, unchanged"),
            "412" => ("ETag", "The note's current version, to retry with"),
            _ => continue,
        };
        response
            .headers
            .entry(name.to_owned())
            .or_insert_with(|| string_header(description));
    }
    if op.request_body.is_some() {
        for (status, description) in [
            ("413", "Request body over the size limit"),
            (
                "415",
                "Request body not sent as `Content-Type: application/json`",
            ),
        ] {
            op.responses
                .responses
                .entry(status.to_owned())
                .or_insert_with(|| problem(description));
        }
    }
    if authenticated {
        // Any operation that reaches the database can fail there.
        op.responses
            .responses
            .entry("500".to_owned())
            .or_insert_with(|| problem("Unexpected server error"));
    }
}

fn problem(description: &str) -> RefOr<openapi::Response> {
    ResponseBuilder::new()
        .description(description)
        .content(
            "application/problem+json",
            Content::new(Some(Ref::from_schema_name("Problem"))),
        )
        .into()
}

// ---------- schema constraints ----------

/// Request bodies describe what is accepted before normalization (trimming,
/// lowercasing, deduplication); every other schema describes a response,
/// so it can promise the normalized form.
const REQUEST_SCHEMAS: [&str; 3] = ["CreateNote", "UpdateNote", "SharingUpdate"];

/// C0 and C1 control characters, as a character-class body.
const CONTROLS: &str = r"\u0000-\u001F\u007F-\u009F";

/// The characters whose NFC form is more than one character: letters with a
/// nukta and Hebrew presentation forms, mostly (Unicode's composition
/// exclusions). Request identifiers and tags are normalized before their
/// length and characters are checked, so one of these can turn a valid
/// request invalid. The spec leaves them out of what requests may contain.
/// `tests::expanding_characters_are_exactly_these` checks this list against
/// the normalization tables.
const NFC_EXPANDS: [(char, char); 36] = [
    ('\u{0344}', '\u{0344}'),
    ('\u{0958}', '\u{095F}'),
    ('\u{09DC}', '\u{09DD}'),
    ('\u{09DF}', '\u{09DF}'),
    ('\u{0A33}', '\u{0A33}'),
    ('\u{0A36}', '\u{0A36}'),
    ('\u{0A59}', '\u{0A5B}'),
    ('\u{0A5E}', '\u{0A5E}'),
    ('\u{0B5C}', '\u{0B5D}'),
    ('\u{0F43}', '\u{0F43}'),
    ('\u{0F4D}', '\u{0F4D}'),
    ('\u{0F52}', '\u{0F52}'),
    ('\u{0F57}', '\u{0F57}'),
    ('\u{0F5C}', '\u{0F5C}'),
    ('\u{0F69}', '\u{0F69}'),
    ('\u{0F73}', '\u{0F73}'),
    ('\u{0F75}', '\u{0F76}'),
    ('\u{0F78}', '\u{0F78}'),
    ('\u{0F81}', '\u{0F81}'),
    ('\u{0F93}', '\u{0F93}'),
    ('\u{0F9D}', '\u{0F9D}'),
    ('\u{0FA2}', '\u{0FA2}'),
    ('\u{0FA7}', '\u{0FA7}'),
    ('\u{0FAC}', '\u{0FAC}'),
    ('\u{0FB9}', '\u{0FB9}'),
    ('\u{2ADC}', '\u{2ADC}'),
    ('\u{FB1D}', '\u{FB1D}'),
    ('\u{FB1F}', '\u{FB1F}'),
    ('\u{FB2A}', '\u{FB36}'),
    ('\u{FB38}', '\u{FB3C}'),
    ('\u{FB3E}', '\u{FB3E}'),
    ('\u{FB40}', '\u{FB41}'),
    ('\u{FB43}', '\u{FB44}'),
    ('\u{FB46}', '\u{FB4E}'),
    ('\u{1D15E}', '\u{1D164}'),
    ('\u{1D1BB}', '\u{1D1C0}'),
];

/// `NFC_EXPANDS` as a character-class body.
fn nfc_expands() -> String {
    NFC_EXPANDS
        .iter()
        .map(|&(a, b)| {
            if a == b {
                format!("\\u{{{:04X}}}", u32::from(a))
            } else {
                format!("\\u{{{:04X}}}-\\u{{{:04X}}}", u32::from(a), u32::from(b))
            }
        })
        .collect()
}

/// A request identifier: no control characters, no characters NFC expands,
/// and something besides whitespace (requests are trimmed, so surrounding
/// whitespace is allowed).
fn identifier_request() -> String {
    let not = format!("{CONTROLS}{}", nfc_expands());
    format!(r"^[^{not}]*[^\s{not}][^{not}]*$")
}

/// A request tag, trimmed: [`TAG_PATTERN`]'s letters, digits and `-_./`,
/// minus the characters that
/// lowercasing and NFC turn into more than one (U+0130, `İ`, lowercases to
/// `i` and a combining dot).
fn tag_request() -> String {
    format!(
        r"^\s*(?:[^\P{{Alphabetic}}\u{{0130}}{}]|[\p{{N}}_./-])+\s*$",
        nfc_expands()
    )
}
/// Postgres text cannot hold NUL, so the code refuses it (`model::reject_nul`).
const NO_NUL: &str = r"^[^\u0000]*$";
/// No NUL, and not only whitespace: titles are trimmed, then must be non-empty.
const TITLE: &str = r"^[^\u0000]*[^\s\u0000][^\u0000]*$";
/// The pattern `model::normalize_tag` checks with.
const TAG_RESPONSE: &str = TAG_PATTERN;
/// No control characters, and no leading or trailing whitespace.
const CANONICAL_IDENTIFIER: &str = r"^[^\s\u0000-\u001F\u007F-\u009F](?:[^\u0000-\u001F\u007F-\u009F]*[^\s\u0000-\u001F\u007F-\u009F])?$";

/// Apply [`constrain`] to every property, at any depth: generic responses
/// such as `Page<NoteSummary>` carry inlined copies of their item schema.
fn walk(schema: &mut RefOr<Schema>, request: bool) {
    let RefOr::T(schema) = schema else { return };
    match schema {
        Schema::Object(object) => {
            for (name, property) in &mut object.properties {
                constrain(name, property, request);
                walk(property, request);
            }
            // Responses always carry `team`, as null for a private note.
            if !request
                && object.properties.contains_key("team")
                && !object.required.iter().any(|r| r == "team")
            {
                object.required.push("team".to_owned());
            }
        }
        Schema::Array(array) => {
            if let ArrayItems::RefOrSchema(items) = &mut array.items {
                walk(items, request);
            }
        }
        Schema::AllOf(all) => {
            for part in &mut all.items {
                walk(part, request);
            }
        }
        _ => {}
    }
}

fn constrain(name: &str, property: &mut RefOr<Schema>, request: bool) {
    let RefOr::T(schema) = property else { return };
    match (name, schema) {
        ("title", Schema::Object(o)) => {
            length(o, 1, MAX_TITLE_CHARS);
            o.pattern = Some(TITLE.to_owned());
        }
        ("body", Schema::Object(o)) => {
            o.max_length = Some(MAX_BODY_CHARS);
            o.pattern = Some(NO_NUL.to_owned());
        }
        ("excerpt", Schema::Object(o)) => {
            o.max_length = usize::try_from(EXCERPT_CHARS).ok();
        }
        ("team" | "owner" | "editor" | "username", Schema::Object(o)) => identifier(o, request),
        ("tags", Schema::Array(a)) => {
            a.max_items = Some(MAX_TAGS);
            a.unique_items = !request;
            each(a, |o| {
                length(o, 1, MAX_TAG_CHARS);
                o.pattern = Some(if request {
                    tag_request()
                } else {
                    TAG_RESPONSE.to_owned()
                });
            });
        }
        ("teams" | "permissions", Schema::Array(a)) => {
            if request {
                a.max_items = Some(MAX_SHARED_TEAMS);
            }
            a.unique_items = !request;
            each(a, |o| identifier(o, request));
        }
        ("changed", Schema::Array(a)) => {
            a.unique_items = true;
            each(a, |o| one_of(o, CHANGEABLE_FIELDS));
        }
        ("level", Schema::Object(o)) => {
            one_of(
                o,
                [Access::Read, Access::Write, Access::Owner].map(Access::as_str),
            );
        }
        ("action", Schema::Object(o)) => {
            let mut actions = vec![BASELINE_ACTION];
            actions.extend(RevisionAction::ALL.map(RevisionAction::as_str));
            one_of(o, actions);
        }
        // Problem: only error statuses, and always about:blank.
        ("status", Schema::Object(o)) if is_integer(o) => {
            o.minimum = Some(400.into());
            o.maximum = Some(599.into());
        }
        ("type", Schema::Object(o)) => one_of(o, ["about:blank"]),
        _ => {}
    }
}

fn length(o: &mut Object, min: usize, max: usize) {
    o.min_length = Some(min);
    o.max_length = Some(max);
}

/// See `auth::check_identifier`. NFC cannot be expressed as a pattern, so
/// the description of the security scheme states it.
fn identifier(o: &mut Object, request: bool) {
    length(o, 1, MAX_IDENTIFIER_CHARS);
    // Requests are trimmed before checking; responses are already canonical.
    o.pattern = Some(if request {
        identifier_request()
    } else {
        CANONICAL_IDENTIFIER.to_owned()
    });
}

fn one_of<'a>(o: &mut Object, values: impl IntoIterator<Item = &'a str>) {
    o.enum_values = Some(values.into_iter().map(Value::from).collect());
}

fn each(array: &mut Array, f: impl Fn(&mut Object)) {
    if let ArrayItems::RefOrSchema(items) = &mut array.items
        && let RefOr::T(Schema::Object(o)) = items.as_mut()
    {
        f(o);
    }
}

fn is_integer(o: &Object) -> bool {
    matches!(o.schema_type, SchemaType::Type(Type::Integer))
}

#[cfg(test)]
mod tests {
    use regex::Regex;
    use unicode_normalization::UnicodeNormalization;

    use super::*;
    use crate::{auth::check_identifier, notes::model::normalize_tag};

    fn every_char() -> impl Iterator<Item = char> {
        (0..=u32::from(char::MAX)).filter_map(char::from_u32)
    }

    fn nfc_len(s: &str) -> usize {
        s.nfc().count()
    }

    #[test]
    fn expanding_characters_are_exactly_these() {
        for c in every_char() {
            let listed = NFC_EXPANDS.iter().any(|&(a, b)| (a..=b).contains(&c));
            assert_eq!(
                listed,
                nfc_len(&c.to_string()) > 1,
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    // What the patterns promise one character at a time, checked against the
    // code for every character. Normalization can only shorten a string of
    // non-expanding characters, so the per-character promise carries over.

    #[test]
    fn a_character_the_identifier_pattern_allows_is_accepted() {
        let pattern = Regex::new(&identifier_request()).unwrap();
        for c in every_char() {
            let s = c.to_string();
            if pattern.is_match(&s) {
                let canonical = crate::auth::canonical_identifier(&s);
                assert_eq!(canonical.chars().count(), 1, "U+{:04X}", u32::from(c));
                check_identifier("team", &canonical).unwrap();
            }
        }
    }

    #[test]
    fn a_character_the_tag_patterns_allow_is_accepted_and_stored_as_allowed() {
        let request = Regex::new(&tag_request()).unwrap();
        let response = Regex::new(TAG_RESPONSE).unwrap();
        for c in every_char() {
            let s = c.to_string();
            if request.is_match(&s) {
                let tag = normalize_tag(&s).unwrap();
                assert_eq!(tag.chars().count(), 1, "U+{:04X}", u32::from(c));
                assert!(response.is_match(&tag), "U+{:04X} -> {tag:?}", u32::from(c));
            }
            // And the response pattern covers everything the code accepts.
            if let Ok(tag) = normalize_tag(&s) {
                assert!(response.is_match(&tag), "U+{:04X} -> {tag:?}", u32::from(c));
            }
        }
    }
}
