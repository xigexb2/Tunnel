use mime::Mime;

use super::body::BodyKind;
use super::error::{ErrorClass, Location, Violation};

/// Parse a `Content-Type` header value or a spec media type into a [`Mime`].
///
/// Parameters such as `charset` are retained on the value but ignored when
/// matching. Returns `None` for a malformed value.
pub fn parse_media_type(value: &str) -> Option<Mime> {
    value.trim().parse().ok()
}

/// Whether a media type carries a JSON body: `application/json` or any
/// `+json` structured suffix such as `application/vnd.api+json`.
pub fn is_json(media_type: &Mime) -> bool {
    media_type.subtype() == mime::JSON || media_type.suffix() == Some(mime::JSON)
}

/// Whether a media type carries an XML body: `application/xml`, `text/xml`
/// or any `+xml` structured suffix such as `application/soap+xml`.
pub fn is_xml(media_type: &Mime) -> bool {
    media_type.subtype() == mime::XML || media_type.suffix() == Some(mime::XML)
}

/// How the body of a request with this media type should be decoded.
pub fn body_kind(media_type: &Mime) -> BodyKind {
    if is_json(media_type) {
        BodyKind::Json
    } else if is_xml(media_type) {
        BodyKind::Xml
    } else if media_type.type_() == mime::APPLICATION && media_type.subtype() == mime::WWW_FORM_URLENCODED {
        BodyKind::Form
    } else {
        BodyKind::Opaque
    }
}

/// Whether a concrete request media type satisfies a media type from the spec.
///
/// `expected` may be a wildcard such as `*/*` or `application/*`. Type and
/// subtype are compared case-insensitively and parameters are ignored.
pub fn media_type_matches(expected: &Mime, actual: &Mime) -> bool {
    if expected.type_() == mime::STAR {
        return true;
    }
    if !expected.type_().as_str().eq_ignore_ascii_case(actual.type_().as_str()) {
        return false;
    }
    expected.subtype() == mime::STAR || expected.subtype().as_str().eq_ignore_ascii_case(actual.subtype().as_str())
}

/// Check that the request `Content-Type` matches one of the spec's media types.
pub fn validate_content_type(
    request_content_type: Option<&str>,
    expected_media_types: &[&Mime],
    errors: &mut Vec<Violation>,
) {
    let expected_list = || expected_media_types.iter().map(|m| m.essence_str()).collect::<Vec<_>>().join(", ");
    let report =
        |class, detail, message| Violation::new(Location::Header, class, Some(detail), "content-type", message);

    if expected_media_types.is_empty() {
        // `content: {}`: no media type has a schema for the body. (The
        // body was accepted unchecked.)
        errors.push(report(
            ErrorClass::UnsupportedMediaType,
            "unsupported",
            "The request body of the operation declares no media type".to_string(),
        ));
        return;
    }

    let Some(raw) = request_content_type else {
        errors.push(report(
            ErrorClass::InvalidMediaType,
            "missing",
            format!("Missing Content-Type header. Expected one of: {}", expected_list()),
        ));
        return;
    };

    let Some(actual) = parse_media_type(raw) else {
        errors.push(report(
            ErrorClass::InvalidMediaType,
            "malformed",
            format!("Malformed Content-Type '{}'. Expected one of: {}", raw.trim(), expected_list()),
        ));
        return;
    };

    if !expected_media_types.iter().any(|expected| media_type_matches(expected, &actual)) {
        errors.push(report(
            ErrorClass::UnsupportedMediaType,
            "unsupported",
            format!("Content-Type '{}' is not supported. Expected one of: {}", actual.essence_str(), expected_list()),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(request: Option<&str>, expected: &[&str]) -> Vec<Violation> {
        let parsed: Vec<Mime> = expected.iter().map(|m| m.parse().unwrap()).collect();
        let refs: Vec<&Mime> = parsed.iter().collect();
        let mut errors = Vec::new();
        validate_content_type(request, &refs, &mut errors);
        errors
    }

    #[test]
    fn test_exact_match() {
        assert!(check(Some("application/json"), &["application/json"]).is_empty());
    }

    #[test]
    fn test_match_with_charset() {
        assert!(check(Some("application/json; charset=utf-8"), &["application/json"]).is_empty());
    }

    #[test]
    fn test_match_is_case_insensitive() {
        assert!(check(Some("Application/JSON"), &["application/json"]).is_empty());
    }

    #[test]
    fn test_wildcard_match() {
        assert!(check(Some("application/json"), &["application/*"]).is_empty());
        assert!(check(Some("text/plain"), &["*/*"]).is_empty());
        assert!(!check(Some("text/plain"), &["application/*"]).is_empty());
    }

    #[test]
    fn test_structured_suffix_is_not_a_match() {
        // OpenAPI media types are matched exactly; +json suffixes are distinct
        // types.
        assert!(!check(Some("application/vnd.api+json"), &["application/json"]).is_empty());
    }

    #[test]
    fn test_no_match() {
        let errors = check(Some("text/plain"), &["application/json"]);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::UnsupportedMediaType);
        assert_eq!(errors[0].target, "content-type");
    }

    #[test]
    fn test_missing_content_type() {
        let errors = check(None, &["application/json"]);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::InvalidMediaType);
    }

    #[test]
    fn test_malformed_content_type() {
        let errors = check(Some("json"), &["application/json"]);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.starts_with("Malformed Content-Type"));
    }

    #[test]
    fn test_is_json() {
        assert!(is_json(&"application/json".parse().unwrap()));
        assert!(is_json(&"application/vnd.api+json; charset=utf-8".parse().unwrap()));
        assert!(!is_json(&"text/plain".parse().unwrap()));
        assert!(!is_json(&"application/x-www-form-urlencoded".parse().unwrap()));
    }

    #[test]
    fn test_body_kind() {
        let kind = |s: &str| body_kind(&s.parse().unwrap());
        assert_eq!(kind("application/json"), BodyKind::Json);
        assert_eq!(kind("application/vnd.api+json"), BodyKind::Json);
        assert_eq!(kind("application/xml"), BodyKind::Xml);
        assert_eq!(kind("text/xml"), BodyKind::Xml);
        assert_eq!(kind("application/soap+xml"), BodyKind::Xml);
        assert_eq!(kind("application/x-www-form-urlencoded"), BodyKind::Form);
        assert_eq!(kind("multipart/form-data"), BodyKind::Opaque);
        assert_eq!(kind("text/plain"), BodyKind::Opaque);
    }

    /// No media type declared: any Content-Type is unsupported (it was
    /// accepted).
    #[test]
    fn test_empty_expected_refuses() {
        let errors = check(Some("application/json"), &[]);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::UnsupportedMediaType);
    }
}
