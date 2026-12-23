use serde_json::Value;

use super::error::{ErrorClass, Location, Violation};
use super::spec::CompiledMediaType;
use super::{form, xml};

/// How a request body is turned into a JSON value for schema validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    Json,
    Form,
    Xml,
    /// A media type this crate cannot decode; only presence is checked.
    Opaque,
}

/// Validate a request body.
///
/// The body is decoded according to `kind` and checked against the matched
/// media type's schema. Opaque media types are only checked for presence.
pub fn validate_body(
    body: Option<&[u8]>,
    body_required: bool,
    media: Option<&CompiledMediaType>,
    kind: BodyKind,
    root: &Value,
    errors: &mut Vec<Violation>,
) {
    let raw = match body {
        None | Some(b"") if body_required => {
            errors.push(Violation::new(
                Location::Body,
                ErrorClass::MissingRequired,
                None,
                "",
                "Request body is required but missing",
            ));
            return;
        }
        None => return,
        // An explicitly present but empty XML body is not a document.
        Some(b"") if kind == BodyKind::Xml => {
            errors.push(Violation::new(
                Location::Body,
                ErrorClass::InvalidSyntax,
                Some("invalid_xml"),
                "",
                "Request body is empty; expected an XML document",
            ));
            return;
        }
        Some(b"") => return,
        Some(raw) => raw,
    };

    let decoded = match kind {
        BodyKind::Json => super::value::from_slice(raw).map_err(|e| {
            vec![Violation::new(
                Location::Body,
                ErrorClass::InvalidSyntax,
                Some("invalid_json"),
                "",
                format!("Failed to parse request body as JSON: {e}"),
            )]
        }),
        BodyKind::Form => form::decode(raw, media, root),
        BodyKind::Xml => xml::decode(raw, media, root),
        BodyKind::Opaque => return,
    };

    let value = match decoded {
        Ok(value) => value,
        Err(mut decode_errors) => {
            errors.append(&mut decode_errors);
            return;
        }
    };

    if let Some(validator) = media.and_then(|m| m.schema_validator.as_ref()) {
        errors.extend(
            validator
                .iter_errors(&value)
                .map(|err| Violation::schema(Location::Body, &err.instance_path().to_string(), &err)),
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn media(schema: Value) -> CompiledMediaType {
        CompiledMediaType {
            media_type: "application/json".parse().unwrap(),
            schema_validator: Some(jsonschema::validator_for(&schema).unwrap()),
            schema: Some(schema),
            encoding: None,
        }
    }

    fn run(body: Option<&[u8]>, required: bool, media: Option<&CompiledMediaType>, kind: BodyKind) -> Vec<Violation> {
        let mut errors = Vec::new();
        validate_body(body, required, media, kind, &Value::Null, &mut errors);
        errors
    }

    #[test]
    fn test_valid_body() {
        let m = media(json!({"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}));
        assert!(run(Some(br#"{"name": "Alice"}"#), true, Some(&m), BodyKind::Json).is_empty());
    }

    #[test]
    fn test_invalid_body_schema() {
        let m = media(json!({"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}));
        let errors = run(Some(br#"{"age": 25}"#), true, Some(&m), BodyKind::Json);
        assert_eq!(errors[0].class, ErrorClass::MissingRequired);
        assert_eq!(errors[0].target, "/name");
    }

    #[test]
    fn test_missing_required_body() {
        let errors = run(None, true, None, BodyKind::Json);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::MissingRequired);
        assert_eq!(errors[0].target, "");
    }

    #[test]
    fn test_missing_optional_body() {
        assert!(run(None, false, None, BodyKind::Json).is_empty());
    }

    #[test]
    fn test_opaque_body_is_not_parsed() {
        let m = media(json!({"type": "object"}));
        assert!(run(Some(b"\x00\x01binary"), true, Some(&m), BodyKind::Opaque).is_empty());
    }

    /// A key twice in an object is a syntax error: one backend reads the
    /// first, another the last. (The last was validated.)
    #[test]
    fn test_duplicate_key() {
        let m = media(json!({"type": "object", "properties": {"role": {"enum": ["user"]}}}));
        let errors = run(Some(br#"{"role": "user", "role": "admin"}"#), true, Some(&m), BodyKind::Json);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::InvalidSyntax);
        assert!(run(Some(br#"{"role": "user"}"#), true, Some(&m), BodyKind::Json).is_empty());
    }

    #[test]
    fn test_invalid_json() {
        let errors = run(Some(b"not json"), true, None, BodyKind::Json);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::InvalidSyntax);
    }

    #[test]
    fn test_form_body_is_decoded_and_validated() {
        let m = media(json!({"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}));
        assert!(run(Some(b"n=5"), true, Some(&m), BodyKind::Form).is_empty());
        assert!(!run(Some(b"n=x"), true, Some(&m), BodyKind::Form).is_empty());
        assert!(!run(Some(b"other=1"), true, Some(&m), BodyKind::Form).is_empty());
    }
}
