//! Facts the `OpenAPI` document must state, taken from the code's own
//! constants rather than restated in annotations, so the two cannot drift.

use serde_json::json;
use utoipa::{
    Modify,
    openapi::{
        self, Content, Header, HttpMethod, ObjectBuilder, Ref, RefOr, ResponseBuilder, Type,
        path::{Operation, ParameterIn},
        schema::{KnownFormat, SchemaFormat},
    },
};

use crate::notes::{
    handlers::IF_MATCH_PATTERN,
    pagination::{DEFAULT_LIMIT, MAX_LIMIT},
};

pub struct Facts;

impl Modify for Facts {
    fn modify(&self, openapi: &mut openapi::OpenApi) {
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
