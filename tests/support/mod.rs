//! Spec conformance: every response a test receives is checked against the
//! committed `OpenAPI` document, so the spec cannot claim what the code does
//! not do.
//!
//! The validator covers the JSON Schema subset the spec uses. A keyword it
//! does not know fails the check rather than passing silently.

use std::{
    collections::{HashMap, HashSet},
    sync::{Mutex, OnceLock},
};

use axum::http::{HeaderMap, Method, StatusCode, header};
use regex::Regex;
use serde_json::Value;

fn spec() -> &'static Value {
    static SPEC: OnceLock<Value> = OnceLock::new();
    SPEC.get_or_init(|| serde_json::to_value(notes_service::openapi()).unwrap())
}

/// Keywords the validator understands; anything else in a schema is an error.
const KNOWN: [&str; 20] = [
    "type",
    "format",
    "enum",
    "required",
    "properties",
    "additionalProperties",
    "items",
    "allOf",
    "$ref",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "maxItems",
    "uniqueItems",
    "pattern",
    "minProperties",
    "description",
    "example",
    "examples",
];
const IGNORED: [&str; 1] = ["default"];

/// Whether `body` is a valid request body by the spec's schema `name`.
///
/// # Errors
///
/// The first rule `body` breaks.
pub fn request_conforms(name: &str, body: &Value) -> Result<(), String> {
    validate(
        body,
        &serde_json::json!({"$ref": format!("#/components/schemas/{name}")}),
        "$",
    )
}

/// Whether a request's path and query parameters are valid by the spec.
/// (Headers and bodies are checked separately.) A parameter the spec does
/// not list, or one given twice, is not valid. Integers must be written in
/// canonical decimal, so this is at least as strict as the spec.
///
/// # Errors
///
/// The first rule the request target breaks.
pub fn target_conforms(method: &Method, uri: &str) -> Result<(), String> {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let (template, item) = find_path(path).ok_or("no such path")?;
    let op = item
        .get(method.as_str().to_lowercase())
        .ok_or("no such operation")?;
    let params: Vec<&Value> = op["parameters"].as_array().into_iter().flatten().collect();

    for (t, segment) in template.split('/').zip(path.split('/')) {
        if let Some(name) = t.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
            parameter(&params, "path", name, &decode(segment, false)?)?;
        }
    }
    let given = query_params(query)?;
    let mut seen = HashSet::new();
    for (name, value) in &given {
        if !seen.insert(name.as_str()) {
            return Err(format!("query parameter {name} given twice"));
        }
        parameter(&params, "query", name, value)?;
    }
    for p in params
        .iter()
        .filter(|p| p["in"] == "query" && p["required"] == true)
    {
        let name = p["name"].as_str().unwrap_or_default();
        if !seen.contains(name) {
            return Err(format!("required query parameter {name} is missing"));
        }
    }
    Ok(())
}

fn query_params(query: &str) -> Result<Vec<(String, String)>, String> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            Ok((decode(k, true)?, decode(v, true)?))
        })
        .collect()
}

/// Percent-decoding, with `+` as a space in query strings (form encoding).
fn decode(raw: &str, form: bool) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut rest = raw.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        match b {
            b'+' if form => bytes.push(b' '),
            b'%' => {
                let byte = tail
                    .get(..2)
                    .and_then(|hex| std::str::from_utf8(hex).ok())
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                    .ok_or("bad percent-encoding")?;
                bytes.push(byte);
                rest = &tail[2..];
            }
            _ => bytes.push(b),
        }
    }
    String::from_utf8(bytes).map_err(|_| "percent-encoding is not UTF-8".to_owned())
}

fn parameter(params: &[&Value], location: &str, name: &str, raw: &str) -> Result<(), String> {
    let param = params
        .iter()
        .find(|p| p["in"] == location && p["name"] == name)
        .ok_or_else(|| format!("{location} parameter {name} is not documented"))?;
    let schema = &param["schema"];
    let value = if resolve(schema)["type"] == "integer" {
        raw.parse::<i64>()
            .ok()
            .filter(|n| n.to_string() == raw)
            .map(Value::from)
            .ok_or_else(|| format!("{name}={raw:?} is not an integer"))?
    } else {
        Value::String(raw.to_owned())
    };
    validate(&value, schema, &format!("{location} parameter {name}"))
}

/// Check one exchange. `uri` may carry a query string.
///
/// `well_formed`: the test writes its requests to be valid, so any request
/// the service accepts (2xx or 304) must be valid by the spec too. Junk
/// input passes `false`: the service may accept it in spellings the spec
/// does not promise (`limit=05`).
///
/// # Panics
///
/// With a message naming the operation and the broken claim.
pub fn check_response(
    well_formed: bool,
    method: &Method,
    uri: &str,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) {
    // Served outside the API surface: the document and its UI.
    if matches!(uri, "/openapi.json" | "/docs") {
        return;
    }
    if let Err(problem) = conformance(method, uri, status, headers, body) {
        panic!("spec conformance: {method} {uri} -> {status}: {problem}");
    }
    if well_formed
        && (status.is_success() || status == StatusCode::NOT_MODIFIED)
        && let Err(problem) = target_conforms(method, uri)
    {
        panic!("spec conformance: {method} {uri} was accepted ({status}), but {problem}");
    }
}

fn conformance(
    method: &Method,
    uri: &str,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), String> {
    let path = uri.split('?').next().unwrap_or_default();
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or_default().trim().to_owned());

    let Some((template, item)) = find_path(path) else {
        return off_surface(status, content_type.as_deref(), body, StatusCode::NOT_FOUND);
    };
    let Some(op) = item.get(method.as_str().to_lowercase()) else {
        // HEAD is served for every GET by the HTTP stack.
        if method == Method::HEAD && item.get("get").is_some() {
            return Ok(());
        }
        return off_surface(
            status,
            content_type.as_deref(),
            body,
            StatusCode::METHOD_NOT_ALLOWED,
        );
    };
    let response = op["responses"]
        .get(status.as_str())
        .ok_or_else(|| format!("status {status} is not documented for {template}"))?;

    for (name, _) in response
        .get("headers")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if !headers.contains_key(name.as_str()) {
            return Err(format!("documented header {name} is missing"));
        }
    }

    match response.get("content").and_then(Value::as_object) {
        None => {
            if body.is_empty() {
                Ok(())
            } else {
                Err("documented without a body, but one was sent".into())
            }
        }
        Some(content) => {
            let ct = content_type.ok_or("no Content-Type on a response with a body")?;
            let media = content
                .get(&ct)
                .ok_or_else(|| format!("Content-Type {ct} is not documented"))?;
            let value: Value =
                serde_json::from_slice(body).map_err(|e| format!("body is not JSON: {e}"))?;
            validate(&value, &media["schema"], "$")
        }
    }
}

/// A response for a path or method the spec does not have must be the
/// router's problem+json fallback.
fn off_surface(
    status: StatusCode,
    content_type: Option<&str>,
    body: &[u8],
    expected: StatusCode,
) -> Result<(), String> {
    if status != expected {
        return Err(format!(
            "undocumented route answered {status}, expected {expected}"
        ));
    }
    if content_type != Some("application/problem+json") {
        return Err("undocumented route did not answer with problem+json".into());
    }
    let value: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    validate(
        &value,
        &serde_json::json!({"$ref": "#/components/schemas/Problem"}),
        "$",
    )
}

fn find_path(path: &str) -> Option<(&'static str, &'static Value)> {
    let segments: Vec<&str> = path.split('/').collect();
    spec()["paths"]
        .as_object()?
        .iter()
        .find_map(|(template, item)| {
            let parts: Vec<&str> = template.split('/').collect();
            let matches = parts.len() == segments.len()
                && parts.iter().zip(&segments).all(|(t, s)| {
                    (t.starts_with('{') && t.ends_with('}') && !s.is_empty()) || t == s
                });
            matches.then_some((template.as_str(), item))
        })
}

fn resolve(schema: &Value) -> &Value {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(reference) => {
            let name = reference.rsplit('/').next().unwrap_or_default();
            resolve(&spec()["components"]["schemas"][name])
        }
        None => schema,
    }
}

fn validate(value: &Value, schema: &Value, at: &str) -> Result<(), String> {
    validate_inner(value, schema, at, false)
}

/// `extras_ok`: validating one part of an `allOf`, which knows only its own
/// properties; the caller checks fields against the union of the parts.
fn validate_inner(value: &Value, schema: &Value, at: &str, extras_ok: bool) -> Result<(), String> {
    let schema = resolve(schema);
    let Some(rules) = schema.as_object() else {
        return Err(format!("{at}: schema is not an object"));
    };
    for keyword in rules.keys() {
        if !KNOWN.contains(&keyword.as_str()) && !IGNORED.contains(&keyword.as_str()) {
            return Err(format!("{at}: validator does not know keyword {keyword}"));
        }
    }
    if let Some(parts) = rules.get("allOf").and_then(Value::as_array) {
        for part in parts {
            validate_inner(value, part, at, true)?;
        }
        if !extras_ok && let Value::Object(fields) = value {
            for name in fields.keys() {
                let known = parts
                    .iter()
                    .any(|p| resolve(p)["properties"].get(name).is_some());
                if !known {
                    return Err(format!("{at}.{name}: sent but not documented"));
                }
            }
        }
    }
    if let Some(types) = rules.get("type") {
        let allowed: Vec<&str> = match types {
            Value::String(t) => vec![t.as_str()],
            Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
            _ => return Err(format!("{at}: bad type keyword")),
        };
        let actual = match value {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        let ok = allowed.contains(&actual) || (actual == "integer" && allowed.contains(&"number"));
        if !ok {
            return Err(format!("{at}: {actual}, but the spec says {allowed:?}"));
        }
        if actual == "null" {
            return Ok(());
        }
    }
    if let Some(values) = rules.get("enum").and_then(Value::as_array)
        && !values.contains(value)
    {
        return Err(format!("{at}: {value} is not one of {values:?}"));
    }
    match value {
        Value::String(s) => string(s, rules, at)?,
        Value::Number(n) => {
            let n = n.as_f64().unwrap_or_default();
            if rules
                .get("minimum")
                .and_then(Value::as_f64)
                .is_some_and(|min| n < min)
                || rules
                    .get("maximum")
                    .and_then(Value::as_f64)
                    .is_some_and(|max| n > max)
            {
                return Err(format!("{at}: {n} is out of the documented range"));
            }
        }
        Value::Array(items) => array(items, rules, at)?,
        Value::Object(fields) => object(fields, rules, at, extras_ok)?,
        Value::Null | Value::Bool(_) => {}
    }
    Ok(())
}

fn array(items: &[Value], rules: &serde_json::Map<String, Value>, at: &str) -> Result<(), String> {
    if rules
        .get("maxItems")
        .and_then(Value::as_u64)
        .is_some_and(|max| items.len() as u64 > max)
    {
        return Err(format!("{at}: {} items, more than maxItems", items.len()));
    }
    if rules.get("uniqueItems") == Some(&Value::Bool(true)) {
        let distinct: HashSet<String> = items.iter().map(Value::to_string).collect();
        if distinct.len() != items.len() {
            return Err(format!("{at}: items are documented unique but repeat"));
        }
    }
    if let Some(item_schema) = rules.get("items") {
        for (i, item) in items.iter().enumerate() {
            validate(item, item_schema, &format!("{at}[{i}]"))?;
        }
    }
    Ok(())
}

fn object(
    fields: &serde_json::Map<String, Value>,
    rules: &serde_json::Map<String, Value>,
    at: &str,
    extras_ok: bool,
) -> Result<(), String> {
    if rules
        .get("minProperties")
        .and_then(Value::as_u64)
        .is_some_and(|min| (fields.len() as u64) < min)
    {
        return Err(format!("{at}: fewer than minProperties fields"));
    }
    for name in rules
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = name.as_str().unwrap_or_default();
        if !fields.contains_key(name) {
            return Err(format!("{at}.{name}: required but missing"));
        }
    }
    let properties = rules.get("properties").and_then(Value::as_object);
    for (name, field) in fields {
        match properties.and_then(|p| p.get(name)) {
            Some(field_schema) => validate(field, field_schema, &format!("{at}.{name}"))?,
            None if extras_ok || rules.contains_key("allOf") => {}
            None => return Err(format!("{at}.{name}: sent but not documented")),
        }
    }
    Ok(())
}

fn string(s: &str, rules: &serde_json::Map<String, Value>, at: &str) -> Result<(), String> {
    let len = s.chars().count() as u64;
    if rules
        .get("minLength")
        .and_then(Value::as_u64)
        .is_some_and(|min| len < min)
        || rules
            .get("maxLength")
            .and_then(Value::as_u64)
            .is_some_and(|max| len > max)
    {
        return Err(format!("{at}: length {len} is out of the documented range"));
    }
    if let Some(pattern) = rules.get("pattern").and_then(Value::as_str)
        && !matches(pattern, s).map_err(|e| format!("{at}: bad pattern {pattern}: {e}"))?
    {
        return Err(format!("{at}: {s:?} does not match {pattern}"));
    }
    match rules.get("format").and_then(Value::as_str) {
        Some("uuid") if s.len() != 36 || s.parse::<uuid::Uuid>().is_err() => {
            Err(format!("{at}: not a uuid"))
        }
        Some("date-time")
            if time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .is_err() =>
        {
            Err(format!("{at}: not an RFC 3339 date-time"))
        }
        _ => Ok(()),
    }
}

/// Patterns compiled once: the model test checks thousands of strings.
fn matches(pattern: &str, s: &str) -> Result<bool, regex::Error> {
    static CACHE: OnceLock<Mutex<HashMap<String, Regex>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Mutex::default).lock().unwrap();
    if !cache.contains_key(pattern) {
        cache.insert(pattern.to_owned(), Regex::new(pattern)?);
    }
    Ok(cache[pattern].is_match(s))
}
