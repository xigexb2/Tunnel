//! Parameter decoding and validation.
//!
//! Parameters arrive as strings serialized according to their OpenAPI
//! `style` and `explode`. Each location's validator decodes the raw text into
//! the JSON value the schema describes (scalar, array or object), coerces
//! scalars by declared type, then runs the compiled schema validator.

use serde_json::{Map, Value};

use super::coerce::{self, deref};
use super::error::{ErrorClass, Location, Violation};
use super::form;
use super::spec::{CompiledParam, ParamStyle};

/// Parse a query string into key-value pairs.
///
/// Uses `application/x-www-form-urlencoded` rules, so `+` decodes to a space.
/// That matches what most OpenAPI tooling and web frameworks do with query
/// strings, even though RFC 3986 itself gives `+` no special meaning.
pub fn parse_query_string(query: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(query.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

/// Validate path parameters captured from the route template.
pub fn validate_path_params(
    captured: &[(&str, &str)],
    compiled_params: &[CompiledParam],
    root: &Value,
    errors: &mut Vec<Violation>,
) {
    for param in compiled_params {
        let raw = captured.iter().find(|(name, _)| *name == param.name).map(|(_, v)| *v);
        match raw {
            Some(raw) if param.content_type.is_some() => validate_content(raw, param, Location::Path, errors),
            Some(raw) => validate_value(decode_path(raw, param, root), param, Location::Path, errors),
            None => report_missing(param, Location::Path, errors),
        }
    }
}

/// Validate query parameters.
pub fn validate_query_params(
    query_pairs: &[(String, String)],
    compiled_params: &[CompiledParam],
    root: &Value,
    errors: &mut Vec<Violation>,
) {
    validate_pairs(query_pairs, compiled_params, Location::Query, root, errors);
}

/// Validate the parameters carried by name-value pairs: the query string
/// or the cookies.
fn validate_pairs(
    pairs: &[(String, String)],
    compiled_params: &[CompiledParam],
    location: Location,
    root: &Value,
    errors: &mut Vec<Violation>,
) {
    for param in compiled_params {
        // OpenAPI 3.0.4, `allowEmptyValue`: clients "MAY pass a
        // zero-length string value in place of parameters that would
        // otherwise be omitted entirely, which the server SHOULD interpret
        // as the parameter being unused."
        let sent: Vec<(String, String)>;
        let pairs = if param.allow_empty_value {
            sent = pairs.iter().filter(|(k, v)| !(*k == param.name && v.is_empty())).cloned().collect();
            &sent
        } else {
            pairs
        };
        if param.content_type.is_some() {
            let mut sent = false;
            for (_, raw) in pairs.iter().filter(|(k, _)| *k == param.name) {
                sent = true;
                validate_content(raw, param, location, errors);
            }
            if !sent {
                report_missing(param, location, errors);
            }
            continue;
        }
        match decode_pairs(pairs, param, root) {
            Ok(Some(values)) => {
                for value in values {
                    validate_value(value, param, location, errors);
                }
            }
            Ok(None) => report_missing(param, location, errors),
            Err(message) => errors.push(Violation::new(
                location,
                ErrorClass::InvalidEncoding,
                Some("style"),
                &param.name,
                format!("Invalid value for {} parameter '{}': {message}", location.as_str(), param.name),
            )),
        }
    }
}

/// Validate header parameters (`simple` style).
///
/// A header sent on several lines is one value: RFC 9110, 5.3, "A
/// recipient MAY combine multiple field lines within a field section that
/// have the same field name into one field line ... by appending each
/// subsequent field line value to the initial field line value in order,
/// separated by a comma (",") and optional whitespace", which is what a
/// backend reading the header as one value sees. (Each line was validated
/// alone, so a list with an item on each line was not a list.) The items
/// of an array or an object are separated by commas with optional
/// whitespace around them, as in any HTTP list.
pub fn validate_header_params(
    headers: &[(String, String)],
    compiled_params: &[CompiledParam],
    root: &Value,
    errors: &mut Vec<Violation>,
) {
    for param in compiled_params {
        let lines: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&param.name))
            .map(|(_, v)| v.trim_matches(OWS))
            .collect();
        if lines.is_empty() {
            report_missing(param, Location::Header, errors);
            continue;
        }
        if param.content_type.is_some() {
            validate_content(&lines.join(", "), param, Location::Header, errors);
            continue;
        }
        let schema = param.schema.as_ref();
        let raw = if coerce::is_array_schema(root, schema) || coerce::is_object_schema(root, schema) {
            lines
                .iter()
                .flat_map(|line| line.split(','))
                .map(|item| item.trim_matches(OWS))
                .collect::<Vec<_>>()
                .join(",")
        } else {
            lines.join(", ")
        };
        let value = decode_delimited(&raw, ',', param.explode, schema, root);
        validate_value(value, param, Location::Header, errors);
    }
}

/// Optional whitespace in an HTTP field value (RFC 9110, 5.6.3).
const OWS: &[char] = &[' ', '\t'];

/// Validate cookie parameters. Their style is `form`, as for the query
/// string, and so is their decoding: each cookie of a name is one value
/// of it (an item of an exploded array), and an exploded object spreads
/// its properties over cookies of their names.
pub fn validate_cookie_params(
    cookies: &[(String, String)],
    compiled_params: &[CompiledParam],
    root: &Value,
    errors: &mut Vec<Violation>,
) {
    // Cookie values containing commas or spaces are commonly sent quoted
    // (RFC 6265 cookie-value).
    let pairs: Vec<(String, String)> = cookies
        .iter()
        .map(|(name, raw)| {
            let value = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(raw);
            (name.clone(), value.to_string())
        })
        .collect();
    validate_pairs(&pairs, compiled_params, Location::Cookie, root, errors);
}

/// Whether a query-string key is carried by this parameter, given its style.
/// Used to decide which keys are "undeclared" in strict mode.
pub fn query_key_belongs_to(key: &str, param: &CompiledParam, root: &Value) -> bool {
    if key == param.name {
        return true;
    }
    match param.style {
        ParamStyle::DeepObject => key.starts_with(&format!("{}[", param.name)),
        ParamStyle::Form if param.explode => {
            object_properties(param.schema.as_ref(), root).is_some_and(|p| p.contains_key(key))
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Decoding by style
// ---------------------------------------------------------------------------

fn decode_path(raw: &str, param: &CompiledParam, root: &Value) -> Value {
    let schema = param.schema.as_ref();
    match param.style {
        ParamStyle::Label => {
            // `.value`; exploded arrays and objects use `.` between items.
            let body = raw.strip_prefix('.').unwrap_or(raw);
            let delimiter = if param.explode { '.' } else { ',' };
            decode_delimited(body, delimiter, param.explode, schema, root)
        }
        ParamStyle::Matrix => {
            // `;name=value`; exploded forms repeat `;name=v` or list `;k=v`.
            let body = raw.strip_prefix(';').unwrap_or(raw);
            if param.explode {
                let pairs: Vec<(&str, &str)> =
                    body.split(';').filter(|s| !s.is_empty()).map(|s| s.split_once('=').unwrap_or((s, ""))).collect();
                if coerce::is_object_schema(root, schema) {
                    object_from_pairs(&pairs, schema, root)
                } else if coerce::is_array_schema(root, schema) {
                    let items_schema = coerce::items_schema(root, schema);
                    Value::Array(
                        pairs
                            .iter()
                            .filter(|(k, _)| *k == param.name)
                            .map(|(_, v)| coerce::coerce(v, root, items_schema))
                            .collect(),
                    )
                } else {
                    let value = pairs.iter().find(|(k, _)| *k == param.name).map(|(_, v)| *v).unwrap_or(body);
                    coerce::coerce(value, root, schema)
                }
            } else {
                let value = body.strip_prefix(&format!("{}=", param.name)).unwrap_or(body);
                decode_delimited(value, ',', false, schema, root)
            }
        }
        // `simple`: `a,b,c` for arrays, `k,v,k,v` for objects, or
        // `k=v,k=v` when exploded.
        _ => decode_delimited(raw, ',', param.explode, schema, root),
    }
}

/// Decode a query or cookie parameter. `Ok(None)` means no key carries
/// it; otherwise every value to validate (scalars may repeat). `Err`
/// reports a value that contradicts the declared serialization style.
fn decode_pairs(pairs: &[(String, String)], param: &CompiledParam, root: &Value) -> Result<Option<Vec<Value>>, String> {
    let schema = param.schema.as_ref();

    if param.style == ParamStyle::DeepObject {
        let prefix = format!("{}[", param.name);
        let mut value = Value::Null;
        let mut found = false;
        for (key, raw) in pairs {
            if !key.starts_with(&prefix) {
                continue;
            }
            found = true;
            let (_, path) = form::split_bracket_path(key)?;
            let leaf_schema = form::navigate(root, schema, &path);
            form::insert_path(&mut value, &path, coerce::coerce(raw, root, leaf_schema))?;
        }
        return Ok(found.then_some(vec![value]));
    }

    let delimiter = match param.style {
        ParamStyle::SpaceDelimited => ' ',
        ParamStyle::PipeDelimited => '|',
        _ => ',',
    };
    let values: Vec<&str> = pairs.iter().filter(|(k, _)| *k == param.name).map(|(_, v)| v.as_str()).collect();

    if coerce::is_object_schema(root, schema) {
        // Exploded form objects spread their properties as separate keys.
        if param.style == ParamStyle::Form
            && param.explode
            && let Some(properties) = object_properties(schema, root)
        {
            let mut object = Map::new();
            for (key, raw) in pairs {
                if let Some(prop_schema) = properties.get(key) {
                    let value = coerce::coerce(raw, root, Some(deref(root, prop_schema)));
                    if object.insert(key.clone(), value).is_some() {
                        // One backend keeps the first, another the last.
                        return Err(format!("the property '{key}' is given twice"));
                    }
                }
            }
            if !object.is_empty() {
                return Ok(Some(vec![Value::Object(object)]));
            }
        }
        // Each value of the key is an object of its own (the first was
        // validated alone).
        if values.is_empty() {
            return Ok(None);
        }
        return Ok(Some(values.iter().map(|v| decode_delimited(v, delimiter, false, schema, root)).collect()));
    }

    if coerce::is_array_schema(root, schema) {
        if values.is_empty() {
            return Ok(None);
        }
        // Exploded (the default of `form`), each value is one item. A
        // comma in one is refused: a client that sends comma lists and
        // one that sends an item per key cannot be told apart. Otherwise
        // the style's delimiter separates the items of each value.
        let split = !(param.style == ParamStyle::Form && param.explode);
        if !split && let Some(bad) = values.iter().find(|v| v.contains(',')) {
            return Err(format!("the parameter is exploded (one item per key) but '{bad}' is a comma-separated list"));
        }
        let items_schema = coerce::items_schema(root, schema);
        let items = values
            .iter()
            .flat_map(|v| if split { v.split(delimiter).collect::<Vec<_>>() } else { vec![*v] })
            .map(|item| coerce::coerce(item, root, items_schema))
            .collect();
        return Ok(Some(vec![Value::Array(items)]));
    }

    if values.is_empty() {
        return Ok(None);
    }
    Ok(Some(values.iter().map(|v| coerce::coerce(v, root, schema)).collect()))
}

/// Decode a single delimited value: arrays split on the delimiter, objects
/// alternate `k,v` pairs (or `k=v` items when `kv_exploded`), scalars coerce.
fn decode_delimited(raw: &str, delimiter: char, kv_exploded: bool, schema: Option<&Value>, root: &Value) -> Value {
    if coerce::is_object_schema(root, schema) {
        let parts: Vec<&str> = raw.split(delimiter).collect();
        let pairs: Vec<(&str, &str)> = if kv_exploded {
            if !parts.iter().all(|p| p.contains('=')) {
                // Not `k=v` items: leave it a string so the type check fails.
                return Value::String(raw.to_string());
            }
            parts.iter().map(|p| p.split_once('=').unwrap_or((p, ""))).collect()
        } else {
            if !parts.len().is_multiple_of(2) {
                // Alternating `k,v` needs an even count; otherwise this is
                // not an object serialization.
                return Value::String(raw.to_string());
            }
            parts.chunks(2).map(|c| (c[0], c[1])).collect()
        };
        object_from_pairs(&pairs, schema, root)
    } else if coerce::is_array_schema(root, schema) {
        let items_schema = coerce::items_schema(root, schema);
        Value::Array(raw.split(delimiter).map(|item| coerce::coerce(item, root, items_schema)).collect())
    } else {
        coerce::coerce(raw, root, schema)
    }
}

fn object_from_pairs(pairs: &[(&str, &str)], schema: Option<&Value>, root: &Value) -> Value {
    let properties = object_properties(schema, root);
    let mut object = Map::new();
    for (key, raw) in pairs {
        let prop_schema = properties.and_then(|p| p.get(*key)).map(|s| deref(root, s));
        object.insert(key.to_string(), coerce::coerce(raw, root, prop_schema));
    }
    Value::Object(object)
}

fn object_properties<'a>(schema: Option<&'a Value>, root: &'a Value) -> Option<&'a Map<String, Value>> {
    schema.map(|s| deref(root, s)).and_then(|s| s.get("properties")).and_then(Value::as_object)
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

fn report_missing(param: &CompiledParam, location: Location, errors: &mut Vec<Violation>) {
    if param.required {
        errors.push(Violation::new(
            location,
            ErrorClass::MissingRequired,
            None,
            &param.name,
            format!("Required {} parameter '{}' is missing", location.as_str(), param.name),
        ));
    }
}

/// Validate the value of a parameter with `content`: a JSON document when
/// its media type is JSON, text otherwise. (Only its presence was checked.)
fn validate_content(raw: &str, param: &CompiledParam, location: Location, errors: &mut Vec<Violation>) {
    let json = param.content_type.as_ref().is_some_and(super::content_type::is_json);
    if !json {
        return validate_value(Value::String(raw.to_string()), param, location, errors);
    }
    match super::value::from_str(raw) {
        Ok(value) => validate_value(value, param, location, errors),
        Err(e) => errors.push(Violation::new(
            location,
            ErrorClass::InvalidSyntax,
            Some("invalid_json"),
            &param.name,
            format!("Invalid value for {} parameter '{}': not JSON: {e}", location.as_str(), param.name),
        )),
    }
}

/// Validate an already-decoded value against the parameter's compiled schema.
fn validate_value(value: Value, param: &CompiledParam, location: Location, errors: &mut Vec<Violation>) {
    let Some(validator) = &param.schema_validator else {
        return;
    };
    errors.extend(validator.iter_errors(&value).map(|err| {
        let mut violation = Violation::schema(location, &param.name, &err);
        violation.message =
            format!("Invalid value for {} parameter '{}': {}", location.as_str(), param.name, violation.message);
        violation
    }));
}

#[cfg(test)]
mod tests {
    use super::super::spec::ParamLocation;
    use super::*;

    /// A `form` query parameter `p`; `explode` as the document would
    /// write it (`None`: omitted).
    fn param(schema: &str, explode: Option<bool>) -> CompiledParam {
        styled(schema, explode, ParamStyle::Form)
    }

    fn styled(schema: &str, explode: Option<bool>, style: ParamStyle) -> CompiledParam {
        let schema: Value = serde_json::from_str(schema).unwrap();
        CompiledParam {
            name: "p".to_string(),
            location: ParamLocation::Query,
            required: true,
            style,
            explode: explode.unwrap_or(style.default_explode()),
            allow_empty_value: false,
            content_type: None,
            schema_validator: Some(jsonschema::validator_for(&schema).unwrap()),
            schema: Some(schema),
        }
    }

    fn query_errors(qs: &str, p: &CompiledParam) -> Vec<Violation> {
        let pairs = parse_query_string(qs);
        let mut errors = Vec::new();
        validate_query_params(&pairs, std::slice::from_ref(p), &Value::Null, &mut errors);
        errors
    }

    /// A header or a cookie sent twice is validated whole: the first one
    /// alone was, and a backend that reads the last got a value nothing
    /// had checked. Two lines of a header are one value, `1, 2`, which is
    /// not an integer.
    #[test]
    fn every_header_and_cookie_of_a_name_is_validated() {
        let p = param(r#"{"type": "integer"}"#, None);
        let pair = |value: &str| ("P".to_string(), value.to_string());
        let mut errors = Vec::new();
        validate_header_params(&[pair("1")], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        validate_header_params(&[pair("1"), pair("2")], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert_eq!(errors.len(), 1, "{errors:?}");

        let pair = |value: &str| ("p".to_string(), value.to_string());
        let mut errors = Vec::new();
        validate_cookie_params(&[pair("1"), pair("x")], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert_eq!(errors.len(), 1, "{errors:?}");
        // None at all is still one "missing".
        let mut errors = Vec::new();
        validate_cookie_params(&[], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert_eq!(errors.len(), 1, "{errors:?}");
    }

    #[test]
    fn test_parse_query_string() {
        let pairs = parse_query_string("page=1&limit=10&q=hello+world");
        assert_eq!(
            pairs,
            vec![
                ("page".to_string(), "1".to_string()),
                ("limit".to_string(), "10".to_string()),
                ("q".to_string(), "hello world".to_string()),
            ]
        );
    }

    #[test]
    fn test_parse_query_string_encoded() {
        let pairs = parse_query_string("name=%E4%B8%AD%E6%96%87");
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "name");
    }

    #[test]
    fn test_parse_empty_query() {
        assert!(parse_query_string("").is_empty());
    }

    #[test]
    fn test_string_param_keeps_json_looking_values() {
        let p = param(r#"{"type": "string"}"#, None);
        for v in ["123", "true", "null", "[1]", "{\"a\":1}", "\"quoted\""] {
            assert!(query_errors(&format!("p={v}"), &p).is_empty(), "value {v} must be a valid string");
        }
    }

    #[test]
    fn test_integer_param() {
        let p = param(r#"{"type": "integer", "minimum": 1}"#, None);
        assert!(query_errors("p=5", &p).is_empty());
        assert!(!query_errors("p=0", &p).is_empty());
        assert!(!query_errors("p=abc", &p).is_empty());
        assert!(!query_errors("p=1.5", &p).is_empty());
    }

    #[test]
    fn test_number_and_boolean_params() {
        let n = param(r#"{"type": "number"}"#, None);
        assert!(query_errors("p=1.5", &n).is_empty());
        assert!(!query_errors("p=x", &n).is_empty());

        let b = param(r#"{"type": "boolean"}"#, None);
        assert!(query_errors("p=true", &b).is_empty());
        assert!(!query_errors("p=yes", &b).is_empty());
    }

    #[test]
    fn test_array_param_exploded() {
        let p = param(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 2}"#, Some(true));
        assert!(query_errors("p=1&p=2", &p).is_empty());
        assert!(!query_errors("p=1", &p).is_empty());
        assert!(!query_errors("p=1&p=x", &p).is_empty());
        // Exploded, a comma in an item is refused, even where the item
        // could be a string with a comma.
        assert!(!query_errors("p=1,2", &p).is_empty());
        let s = param(r#"{"type": "array", "items": {"type": "string"}}"#, Some(true));
        assert!(!query_errors("p=a,b", &s).is_empty());
        // `form` explodes by default (it accepted comma lists as well).
        let p = param(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 2}"#, None);
        assert!(query_errors("p=1&p=2", &p).is_empty());
        assert!(!query_errors("p=1,2", &p).is_empty());
    }

    #[test]
    fn test_array_param_comma_separated() {
        let p = param(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 2}"#, Some(false));
        assert!(query_errors("p=1,2", &p).is_empty());
        assert!(!query_errors("p=1", &p).is_empty());
        // Not exploded, each repetition of the key is a list.
        assert!(query_errors("p=1,2&p=3", &p).is_empty());
        assert!(!query_errors("p=1,2&p=x", &p).is_empty());
    }

    #[test]
    fn test_delimited_styles() {
        let schema = r#"{"type": "array", "items": {"type": "integer"}, "minItems": 3}"#;
        assert!(query_errors("p=1|2|3", &styled(schema, None, ParamStyle::PipeDelimited)).is_empty());
        assert!(query_errors("p=1%202%203", &styled(schema, None, ParamStyle::SpaceDelimited)).is_empty());
        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(query_errors("p=a|1|b|true", &styled(obj, None, ParamStyle::PipeDelimited)).is_empty());
    }

    /// A key given twice: each value is validated, and a property of an
    /// exploded or deep object given twice is refused (the first or the
    /// last was validated alone).
    #[test]
    fn test_repeated_keys() {
        let obj = r#"{"type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(!query_errors("a=1&a=x", &param(obj, None)).is_empty());
        assert!(!query_errors("a=1&a=2", &param(obj, None)).is_empty());
        assert!(query_errors("p=a,1&p=b,true", &param(obj, Some(false))).is_empty());
        assert!(!query_errors("p=a,1&p=a,x", &param(obj, Some(false))).is_empty());
        let deep = styled(obj, None, ParamStyle::DeepObject);
        assert!(query_errors("p[a]=1&p[b]=true", &deep).is_empty());
        assert!(!query_errors("p[a]=1&p[a]=2", &deep).is_empty());
        assert!(!query_errors("p[a]x=1", &deep).is_empty());
        assert!(!query_errors("p[a=1", &deep).is_empty());
        let int = param(r#"{"type": "integer"}"#, None);
        assert!(!query_errors("p=1&p=x", &int).is_empty());
        assert!(!query_errors("p=x&p=1", &int).is_empty());
    }

    #[test]
    fn test_form_objects() {
        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(query_errors("a=1&b=true", &param(obj, None)).is_empty());
        assert!(query_errors("p=a,1,b,true", &param(obj, Some(false))).is_empty());
        assert!(!query_errors("a=x&b=true", &param(obj, None)).is_empty());
    }

    #[test]
    fn test_deep_object() {
        let obj = r#"{"type": "object", "required": ["a"], "properties": {"a": {"type": "integer"}, "n": {"type": "object", "properties": {"c": {"type": "boolean"}}}}}"#;
        let p = styled(obj, None, ParamStyle::DeepObject);
        assert!(query_errors("p[a]=1&p[n][c]=true", &p).is_empty());
        assert!(!query_errors("p[a]=x", &p).is_empty());
        assert_eq!(query_errors("other=1", &p)[0].class, ErrorClass::MissingRequired);
        // Sparse indexes and runaway nesting are rejected, not allocated.
        assert_eq!(query_errors("p[9999]=1", &p)[0].class, ErrorClass::InvalidEncoding);
        let deep = format!("p{}=1", "[x]".repeat(form::MAX_NESTING + 1));
        assert_eq!(query_errors(&deep, &p)[0].class, ErrorClass::InvalidEncoding);
        assert!(query_key_belongs_to("p[a]", &p, &Value::Null));
        assert!(!query_key_belongs_to("q", &p, &Value::Null));
    }

    /// Without a `type`, a value that looks like JSON is still a string,
    /// which `pattern` checks (it was parsed into an object, which
    /// `pattern` does not check).
    #[test]
    fn test_untyped_schema_keeps_strings() {
        let p = param(r#"{"pattern": "^[a-z]+$"}"#, None);
        assert!(query_errors("p=abc", &p).is_empty());
        assert!(!query_errors("p=%7B%22a%22%3A%22%3Cx%3E%22%7D", &p).is_empty());
        assert!(!query_errors("p=%5B%22%3Cx%3E%22%5D", &p).is_empty());
        assert!(!query_errors("p=%22abc%22", &p).is_empty());
    }

    /// With `allowEmptyValue`, an empty value is the parameter not sent: a
    /// required one is missing, an optional one is not validated.
    #[test]
    fn test_allow_empty_value() {
        let mut p = param(r#"{"type": "integer"}"#, None);
        assert!(!query_errors("p=", &p).is_empty());
        p.allow_empty_value = true;
        let errors = query_errors("p=", &p);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::MissingRequired);
        assert!(!query_errors("p=x", &p).is_empty());
        p.required = false;
        assert!(query_errors("p=", &p).is_empty());
        assert!(query_errors("p", &p).is_empty());
        assert!(query_errors("p=&p=3", &p).is_empty());
        assert!(!query_errors("p=&p=x", &p).is_empty());
    }

    /// The text of a parameter is never `null`: an empty value or the
    /// word `null` is a string, which an integer refuses and a string
    /// checks with its own constraints. (Both were `null`.)
    #[test]
    fn test_nullable_type_list() {
        let p = param(r#"{"type": ["integer", "null"]}"#, None);
        assert!(!query_errors("p=", &p).is_empty());
        assert!(!query_errors("p=null", &p).is_empty());
        assert!(query_errors("p=3", &p).is_empty());
        let s = param(r#"{"type": ["string", "null"], "minLength": 5}"#, None);
        assert!(!query_errors("p=null", &s).is_empty());
        assert!(!query_errors("p=", &s).is_empty());
    }

    fn path_errors(raw: &str, p: &CompiledParam) -> Vec<Violation> {
        let mut errors = Vec::new();
        validate_path_params(&[("p", raw)], std::slice::from_ref(p), &Value::Null, &mut errors);
        errors
    }

    #[test]
    fn test_path_styles() {
        let int = r#"{"type": "integer"}"#;
        assert!(path_errors("42", &styled(int, None, ParamStyle::Simple)).is_empty());
        assert!(!path_errors("x", &styled(int, None, ParamStyle::Simple)).is_empty());
        assert!(path_errors(".42", &styled(int, None, ParamStyle::Label)).is_empty());
        assert!(path_errors(";p=42", &styled(int, None, ParamStyle::Matrix)).is_empty());

        let arr = r#"{"type": "array", "items": {"type": "integer"}, "minItems": 3}"#;
        assert!(path_errors("1,2,3", &styled(arr, None, ParamStyle::Simple)).is_empty());
        assert!(path_errors(".1,2,3", &styled(arr, None, ParamStyle::Label)).is_empty());
        assert!(path_errors(".1.2.3", &styled(arr, Some(true), ParamStyle::Label)).is_empty());
        assert!(path_errors(";p=1,2,3", &styled(arr, None, ParamStyle::Matrix)).is_empty());
        assert!(path_errors(";p=1;p=2;p=3", &styled(arr, Some(true), ParamStyle::Matrix)).is_empty());

        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(path_errors("a,1,b,true", &styled(obj, None, ParamStyle::Simple)).is_empty());
        assert!(path_errors("a=1,b=true", &styled(obj, Some(true), ParamStyle::Simple)).is_empty());
        assert!(path_errors(".a,1,b,true", &styled(obj, None, ParamStyle::Label)).is_empty());
        assert!(path_errors(".a=1.b=true", &styled(obj, Some(true), ParamStyle::Label)).is_empty());
        assert!(path_errors(";p=a,1,b,true", &styled(obj, None, ParamStyle::Matrix)).is_empty());
        assert!(path_errors(";a=1;b=true", &styled(obj, Some(true), ParamStyle::Matrix)).is_empty());
        assert!(!path_errors(";a=x;b=true", &styled(obj, Some(true), ParamStyle::Matrix)).is_empty());
    }

    #[test]
    fn test_malformed_object_serializations_fail_type_check() {
        let obj = r#"{"type": "object", "properties": {"a": {"type": "integer"}}}"#;
        assert!(!path_errors("I am not an object", &styled(obj, None, ParamStyle::Simple)).is_empty());
        assert!(!path_errors("a,1,b", &styled(obj, None, ParamStyle::Simple)).is_empty());
        assert!(!path_errors("a=1,b", &styled(obj, Some(true), ParamStyle::Simple)).is_empty());
    }

    /// A header on several lines is one comma-separated value, and the
    /// items of a list may have whitespace around them.
    #[test]
    fn test_header_lines_are_combined() {
        let header_errors = |lines: &[&str], p: &CompiledParam| {
            let headers: Vec<_> = lines.iter().map(|v| ("X-P".to_string(), v.to_string())).collect();
            let mut errors = Vec::new();
            validate_header_params(&headers, std::slice::from_ref(p), &Value::Null, &mut errors);
            errors
        };
        let mut arr =
            styled(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 3}"#, None, ParamStyle::Simple);
        arr.name = "x-p".to_string();
        assert!(header_errors(&["1, 2", "3"], &arr).is_empty());
        assert!(header_errors(&["1,2,3"], &arr).is_empty());
        assert!(!header_errors(&["1", "x", "3"], &arr).is_empty());
        let mut one = styled(r#"{"type": "string", "pattern": "^[a-z]+$"}"#, None, ParamStyle::Simple);
        one.name = "x-p".to_string();
        assert!(header_errors(&[" abc "], &one).is_empty());
        // Two lines are `abc, def`, which the pattern refuses (each line
        // was valid alone).
        assert!(!header_errors(&["abc", "def"], &one).is_empty());
    }

    #[test]
    fn test_header_and_cookie_objects() {
        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        let mut p = styled(obj, None, ParamStyle::Simple);
        p.name = "X-P".to_string();
        let headers = vec![("x-p".to_string(), "a,1,b,true".to_string())];
        let mut errors = Vec::new();
        validate_header_params(&headers, std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");

        let arr = r#"{"type": "array", "items": {"type": "boolean"}, "minItems": 2}"#;
        let cookie_errors = |cookies: &[(&str, &str)], p: &CompiledParam| {
            let cookies: Vec<_> = cookies.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let mut errors = Vec::new();
            validate_cookie_params(&cookies, std::slice::from_ref(p), &Value::Null, &mut errors);
            errors
        };
        let p = styled(arr, Some(false), ParamStyle::Form);
        assert!(cookie_errors(&[("p", "\"true,false\"")], &p).is_empty());
        // Exploded (the default), each cookie of the name is an item.
        let p = styled(arr, None, ParamStyle::Form);
        assert!(cookie_errors(&[("p", "true"), ("p", "false")], &p).is_empty());
        assert!(!cookie_errors(&[("p", "\"true,false\"")], &p).is_empty());
        // And an object spreads its properties over cookies.
        let p = styled(obj, None, ParamStyle::Form);
        assert!(cookie_errors(&[("a", "1"), ("b", "true")], &p).is_empty());
        assert!(!cookie_errors(&[("a", "x"), ("b", "true")], &p).is_empty());
    }
}
