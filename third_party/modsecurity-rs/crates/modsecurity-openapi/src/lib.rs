//! Validation of HTTP requests against an OpenAPI 3.0.x or 3.1.x document.
//!
//! Standalone: no dependency on the engine or the rest of the workspace.
//!
//! A [`CompiledSpec`] is built once from the document. Per request,
//! [`CompiledSpec::match_operation`] finds the operation, then
//! [`MatchedOperation::validate_parameters`] checks the path, query, header
//! and cookie parameters and [`MatchedOperation::validate_body`] checks the
//! `Content-Type` and body. The two steps are separate because a proxy sees
//! the headers before the body. [`validate_request`] runs all of them.

#![forbid(unsafe_code)]

mod body;
mod coerce;
mod content_type;
mod dialect;
pub mod error;
mod form;
mod format;
mod params;
mod spec;
mod template;
#[cfg(test)]
mod tests;
mod value;
mod xml;
mod yaml;

pub use error::{ErrorClass, Location, Unmatched, ValidationResult, Violation};
pub use spec::{CompiledOperation, CompiledSpec};

/// The outcome of looking up a request's operation.
pub enum Match<'s> {
    Operation(MatchedOperation<'s>),
    Unmatched(Unmatched),
    /// A request path that backends read in different ways, so that it
    /// cannot be given one operation: it is refused, whether or not
    /// unmatched requests are let through.
    Refused(Violation),
}

/// An operation matched to a request path, ready to validate the request.
pub struct MatchedOperation<'s> {
    spec: &'s CompiledSpec,
    /// The OpenAPI path template that matched.
    pub template: &'s str,
    /// Path parameters captured from the request path, in template order.
    /// A `/` inside a value stays encoded as `%2F`.
    pub path_params: Vec<(&'s str, String)>,
    pub operation: &'s CompiledOperation,
}

impl CompiledSpec {
    /// Find the operation for `method` and `path`. `path` is the request
    /// path as sent, percent-encoded and without the query string; each
    /// segment is decoded before matching.
    ///
    /// A path with a `#`, a dot segment (`.` or `..`, also
    /// percent-encoded) or an empty segment (`//`; a trailing `/` is
    /// ignored) is [`Match::Refused`]. OpenAPI matches a request's path
    /// against the templates and says nothing of these; but a backend
    /// that resolves dot segments (RFC 3986, 5.2.4) or merges slashes
    /// serves `/files/../admin` as `/admin`, while one that does not sees
    /// `..` as the value of a parameter, and a `#` cannot be in a request
    /// target at all (RFC 9112, 3.2). (`/files/../admin` was the operation
    /// `/files/{a}/{b}`.)
    pub fn match_operation(&self, method: &str, path: &str) -> Match<'_> {
        if let Some(refused) = refuse_path(path) {
            return Match::Refused(refused);
        }
        let decoded = decode_path(path);
        match self.find(method, &decoded) {
            Ok((route, operation)) => Match::Operation(MatchedOperation {
                spec: self,
                template: route.template,
                path_params: route.params.iter().map(|(name, value)| (*name, value.to_string())).collect(),
                operation,
            }),
            Err(spec::Miss::Unmatched(unmatched)) => Match::Unmatched(unmatched),
            Err(spec::Miss::Ambiguous) => Match::Refused(Violation::new(
                Location::Path,
                ErrorClass::InvalidEncoding,
                Some("ambiguous_path"),
                "",
                "The request path matches more than one path template, or one in more than one way",
            )),
        }
    }

    /// Check the `Content-Type` and the body against `operation`'s request
    /// body. `body` is `None` when the request has none.
    ///
    /// An operation without a request body refuses a body: OpenAPI does
    /// not say what it means, and a backend may well read it. (It was
    /// accepted unchecked.)
    pub fn validate_body(
        &self,
        operation: &CompiledOperation,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Vec<Violation> {
        let mut violations = Vec::new();
        let has_body = body.is_some_and(|b| !b.is_empty());
        let Some(req_body) = &operation.request_body else {
            if has_body {
                violations.push(Violation::new(
                    Location::Body,
                    ErrorClass::ConstraintViolation,
                    Some("unexpected_body"),
                    "",
                    "The request has a body, and its operation declares none",
                ));
            }
            return violations;
        };

        // A request that carries no body has nothing for Content-Type to
        // describe, so the header is only demanded when a body is present or
        // required.
        if has_body || req_body.required {
            let expected: Vec<&mime::Mime> = req_body.media_types().collect();
            content_type::validate_content_type(content_type, &expected, &mut violations);
        }

        let request_media_type = content_type.and_then(content_type::parse_media_type);
        // The declared media type that accepts the request's Content-Type.
        let media = request_media_type.as_ref().and_then(|ct| req_body.find_media_type(ct));
        if has_body && media.is_none() {
            // The Content-Type was refused above: the body has no schema
            // to be validated against, and is not decoded for nothing.
            return violations;
        }
        // A body has a media type by now. Without a body, the kind is not
        // used: only `required` is checked.
        let kind = request_media_type.as_ref().map_or(body::BodyKind::Json, content_type::body_kind);
        body::validate_body(body, req_body.required, media, kind, self.document(), &mut violations);
        violations
    }
}

/// The byte a percent-escape stands for, from what follows its `%`: two
/// hex digits, and nothing else. (`u8::from_str_radix` takes a sign: `%+A`
/// was the byte 0x0A.)
pub(crate) fn hex_escape(digits: Option<&[u8]>) -> Option<u8> {
    match digits? {
        &[high, low] => {
            let digit = |b: u8| char::from(b).to_digit(16);
            Some((digit(high)? * 16 + digit(low)?) as u8)
        }
        _ => None,
    }
}

/// Why `path` is refused, if it is: see [`CompiledSpec::match_operation`].
fn refuse_path(path: &str) -> Option<Violation> {
    let refuse = |detail: &str, message: String| {
        Some(Violation::new(Location::Path, ErrorClass::InvalidEncoding, Some(detail), "", message))
    };
    if path.contains('#') {
        return refuse("fragment", "The request target has a '#'".to_string());
    }
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    for (i, segment) in segments.iter().enumerate() {
        let decoded = decode_path(segment);
        if decoded == "." || decoded == ".." {
            return refuse("dot_segment", format!("The request path has the dot segment '{segment}'"));
        }
        if segment.is_empty() && i + 1 < segments.len() {
            return refuse("empty_segment", "The request path has an empty segment ('//')".to_string());
        }
    }
    None
}

/// Percent-decode each path segment on its own, so an encoded `/` (`%2F`)
/// does not become a segment separator. Invalid escapes are kept as written.
fn decode_path(path: &str) -> String {
    if !path.contains('%') {
        return path.to_string();
    }
    let mut out = Vec::with_capacity(path.len());
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        let bytes = segment.as_bytes();
        let mut j = 0;
        while j < bytes.len() {
            let escape = (bytes[j] == b'%').then(|| hex_escape(bytes.get(j + 1..j + 3))).flatten();
            match escape {
                Some(b'/') => out.extend_from_slice(b"%2F"),
                Some(byte) => out.push(byte),
                None => {
                    out.push(bytes[j]);
                    j += 1;
                    continue;
                }
            }
            j += 3;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl MatchedOperation<'_> {
    /// Check the path, query, header and cookie parameters. Header names are
    /// matched case-insensitively; cookies are read from `Cookie` headers.
    pub fn validate_parameters(&self, query: Option<&str>, headers: &[(String, String)]) -> Vec<Violation> {
        let root = self.spec.document();
        let op = self.operation;
        let mut violations = Vec::new();

        // A `#` cannot be in a request target (RFC 9112, 3.2). Backends
        // differ on what follows it in a query string: the end of the
        // query, or part of a value.
        if query.is_some_and(|q| q.contains('#')) {
            violations.push(Violation::new(
                Location::Query,
                ErrorClass::InvalidEncoding,
                Some("fragment"),
                "",
                "The query string has a '#'",
            ));
        }

        let captured: Vec<(&str, &str)> =
            self.path_params.iter().map(|(name, value)| (*name, value.as_str())).collect();
        params::validate_path_params(&captured, &op.path_params, root, &mut violations);

        let query_pairs = query.map(params::parse_query_string).unwrap_or_default();
        params::validate_query_params(&query_pairs, &op.query_params, root, &mut violations);

        params::validate_header_params(headers, &op.header_params, root, &mut violations);

        let cookie_pairs = extract_cookies(headers);
        params::validate_cookie_params(&cookie_pairs, &op.cookie_params, root, &mut violations);

        violations
    }

    /// Query parameter names in `query` that the operation does not declare.
    pub fn undeclared_query_parameters(&self, query: &str) -> Vec<String> {
        let root = self.spec.document();
        let mut seen = std::collections::HashSet::new();
        params::parse_query_string(query)
            .into_iter()
            .map(|(key, _)| key)
            .filter(|key| !self.operation.query_params.iter().any(|p| params::query_key_belongs_to(key, p, root)))
            .filter(|key| seen.insert(key.clone()))
            .collect()
    }

    /// Check the `Content-Type` and the body; see
    /// [`CompiledSpec::validate_body`].
    pub fn validate_body(&self, content_type: Option<&str>, body: Option<&[u8]>) -> Vec<Violation> {
        self.spec.validate_body(self.operation, content_type, body)
    }
}

/// A whole request, for validating in one step.
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a [(String, String)],
    pub body: Option<&'a [u8]>,
}

pub fn validate_request(spec: &CompiledSpec, request: &Request<'_>) -> ValidationResult {
    let operation = match spec.match_operation(request.method, request.path) {
        Match::Operation(operation) => operation,
        Match::Unmatched(unmatched) => return ValidationResult::Unmatched(unmatched),
        Match::Refused(violation) => return ValidationResult::Invalid(vec![violation]),
    };
    let content_type = header(request.headers, "content-type");
    let mut violations = operation.validate_parameters(request.query, request.headers);
    violations.extend(operation.validate_body(content_type, request.body));
    if violations.is_empty() { ValidationResult::Valid } else { ValidationResult::Invalid(violations) }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// Extract cookies from the Cookie headers into name-value pairs, parsed
/// the same way as the `http.request.cookies` field.
fn extract_cookies(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| cookie::Cookie::split_parse(v).filter_map(Result::ok))
        .map(|c| (c.name().to_string(), c.value().to_string()))
        .collect()
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    const SPEC: &str = r#"{
  "openapi": "3.1.0",
  "info": { "title": "Test API", "version": "1.0" },
  "paths": {
    "/users": {
      "get": {
        "parameters": [
          { "name": "page", "in": "query", "required": true, "schema": { "type": "integer" } },
          { "name": "limit", "in": "query", "schema": { "type": "integer" } }
        ],
        "responses": { "200": { "description": "OK" } }
      },
      "post": {
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                  "name": { "type": "string" },
                  "email": { "type": "string" }
                }
              }
            }
          }
        },
        "responses": { "201": { "description": "Created" } }
      }
    },
    "/users/{id}": {
      "get": {
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } }
        ],
        "responses": { "200": { "description": "OK" } }
      }
    }
  }
}"#;

    fn spec() -> CompiledSpec {
        CompiledSpec::from_json(SPEC).unwrap()
    }

    fn get(path: &str, query: Option<&str>) -> ValidationResult {
        validate_request(&spec(), &Request { method: "GET", path, query, headers: &[], body: None })
    }

    fn post(content_type: &str, body: Option<&[u8]>) -> ValidationResult {
        let headers = [("Content-Type".to_string(), content_type.to_string())];
        validate_request(&spec(), &Request { method: "POST", path: "/users", query: None, headers: &headers, body })
    }

    fn violations(result: ValidationResult) -> Vec<Violation> {
        match result {
            ValidationResult::Invalid(v) => v,
            other => panic!("expected violations, got {other:?}"),
        }
    }

    /// A body whose Content-Type is refused is not decoded: the only
    /// violation is the Content-Type. (Its JSON syntax was checked too,
    /// with no schema.) And an operation whose body declares no media
    /// type refuses a body.
    #[test]
    fn a_refused_body_is_not_decoded() {
        let v = violations(post("text/plain", Some(b"{")));
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].class, ErrorClass::UnsupportedMediaType);

        let spec = CompiledSpec::from_json(
            r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"post": {
                "requestBody": {"content": {}}, "responses": {"200": {"description": "ok"}}}}}}"#,
        )
        .unwrap();
        let headers = [("Content-Type".to_string(), "application/json".to_string())];
        let request = Request { method: "POST", path: "/x", query: None, headers: &headers, body: Some(b"{}") };
        let v = violations(validate_request(&spec, &request));
        assert_eq!(v[0].class, ErrorClass::UnsupportedMediaType);
    }

    /// A body sent to an operation that declares none is refused; in a 3.0
    /// document a `requestBody` on GET, HEAD or DELETE is ignored, as the
    /// specification says, and in 3.1 it is used.
    #[test]
    fn a_body_where_none_is_declared() {
        let headers = [("Content-Type".to_string(), "application/json".to_string())];
        let request = |method, body| Request { method, path: "/users", query: Some("page=1"), headers: &headers, body };
        let v = violations(validate_request(&spec(), &request("GET", Some(b"{}"))));
        assert_eq!((v[0].class, v[0].detail.as_deref()), (ErrorClass::ConstraintViolation, Some("unexpected_body")));
        assert!(validate_request(&spec(), &request("GET", Some(b""))).is_valid());
        assert!(validate_request(&spec(), &request("GET", None)).is_valid());

        let doc = |version: &str| {
            CompiledSpec::from_json(&format!(
                r#"{{"openapi": "{version}", "info": {{"title": "t", "version": "1"}}, "paths": {{"/users": {{
                    "get": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"type": "object"}}}}}}}},
                        "responses": {{"200": {{"description": "ok"}}}}}},
                    "delete": {{"requestBody": {{"content": {{"application/json": {{"schema": {{"type": "object"}}}}}}}},
                        "responses": {{"200": {{"description": "ok"}}}}}}}}}}}}"#
            ))
            .unwrap()
        };
        for method in ["GET", "HEAD", "DELETE"] {
            assert!(!validate_request(&doc("3.0.4"), &request(method, Some(b"{}"))).is_valid(), "{method}");
            assert!(validate_request(&doc("3.1.1"), &request(method, Some(b"{}"))).is_valid(), "{method}");
            assert!(!validate_request(&doc("3.1.1"), &request(method, Some(b"[]"))).is_valid(), "{method}");
        }
    }

    /// A parameter with `content` is a document of its media type,
    /// validated against its schema (only its presence was checked). A
    /// parameter must have `schema` or `content`, not both, and `content`
    /// one entry.
    #[test]
    fn a_content_parameter_is_validated() {
        let doc = |parameter: &str| {
            CompiledSpec::from_json(&format!(
                r#"{{"openapi": "3.0.4", "info": {{"title": "t", "version": "1"}}, "paths": {{"/x": {{"get": {{
                    "parameters": [{parameter}], "responses": {{"200": {{"description": "ok"}}}}}}}}}}}}"#
            ))
        };
        let json = r#"{"application/json": {"schema": {"type": "object", "properties": {"a": {"type": "integer"}}}}}"#;
        let spec = doc(&format!(r#"{{"name": "f", "in": "query", "content": {json}}}"#)).unwrap();
        let get = |query: &str| {
            validate_request(
                &spec,
                &Request { method: "GET", path: "/x", query: Some(query), headers: &[], body: None },
            )
        };
        assert!(get("f=%7B%22a%22%3A1%7D").is_valid());
        assert_eq!(violations(get("f=%7B%22a%22%3A%22x%22%7D"))[0].class, ErrorClass::InvalidType);
        assert_eq!(violations(get("f=%7B"))[0].detail.as_deref(), Some("invalid_json"));
        assert_eq!(violations(get("f=1&f=%7B%7D"))[0].class, ErrorClass::InvalidType);

        let header = doc(r#"{"name": "X-F", "in": "header", "content": {"text/plain": {"schema": {"maxLength": 3}}}}"#);
        let spec = header.unwrap();
        let headers = [("x-f".to_string(), "abcd".to_string())];
        let request = Request { method: "GET", path: "/x", query: None, headers: &headers, body: None };
        assert_eq!(violations(validate_request(&spec, &request))[0].class, ErrorClass::ConstraintViolation);

        for refused in [
            format!(r#"{{"name": "f", "in": "query", "schema": {{}}, "content": {json}}}"#),
            r#"{"name": "f", "in": "query"}"#.to_string(),
            r#"{"name": "f", "in": "query", "content": {}}"#.to_string(),
            r#"{"name": "f", "in": "query", "content": {"text/plain": {}, "application/json": {}}}"#.to_string(),
        ] {
            assert!(matches!(doc(&refused), Err(error::SpecError::Parse(_))), "{refused}");
        }
    }

    /// The formats of OpenAPI 3.0.4 that constrain a value are checked
    /// (none was), and named in the violation.
    #[test]
    fn formats_are_checked() {
        let spec = CompiledSpec::from_json(
            r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {
                "parameters": [
                    {"name": "n", "in": "query", "schema": {"type": "integer", "format": "int32"}},
                    {"name": "d", "in": "query", "schema": {"type": "string", "format": "date"}},
                    {"name": "e", "in": "query", "schema": {"type": "string", "format": "email"}}
                ],
                "responses": {"200": {"description": "ok"}}}}}}"#,
        )
        .unwrap();
        let get = |query: &str| {
            validate_request(
                &spec,
                &Request { method: "GET", path: "/x", query: Some(query), headers: &[], body: None },
            )
        };
        assert!(get("n=2147483647&d=2026-12-20&e=not-an-email").is_valid());
        let v = violations(get("n=2147483648"));
        assert_eq!(
            (v[0].class, v[0].detail.as_deref()),
            (ErrorClass::ConstraintViolation, Some("format_violation:int32"))
        );
        assert_eq!(violations(get("d=2026-13-01"))[0].detail.as_deref(), Some("format_violation:date"));
    }

    /// A `pattern` whose match the regex engine gives up on (the backtrack
    /// limit) refuses the value when the answer would decide it.
    #[test]
    fn an_unfinished_pattern_match_refuses() {
        let spec = CompiledSpec::from_json(
            r#"{"openapi": "3.0.4", "info": {"title": "t", "version": "1"}, "paths": {"/x": {"get": {
                "parameters": [{"name": "s", "in": "query",
                    "schema": {"type": "string", "pattern": "^(a|aa)+\\1$"}}],
                "responses": {"200": {"description": "ok"}}}}}}"#,
        )
        .unwrap();
        let get = |query: &str| {
            validate_request(
                &spec,
                &Request { method: "GET", path: "/x", query: Some(query), headers: &[], body: None },
            )
        };
        assert!(get("s=aaaa").is_valid());
        let v = violations(get(&format!("s={}c", "a".repeat(40))));
        assert_eq!(
            (v[0].class, v[0].detail.as_deref()),
            (ErrorClass::ConstraintViolation, Some("pattern_backtrack_limit"))
        );
    }

    /// A `#`, a dot segment or an empty segment in the path, and a `#` in
    /// the query string, are refused.
    #[test]
    fn ambiguous_targets_are_refused() {
        for path in ["/users/../users", "/users/%2e%2E", "/users/./42", "//users", "/users//42", "/users#x"] {
            let Match::Refused(v) = spec().match_operation("GET", path) else { panic!("{path}") };
            assert_eq!((v.location, v.class), (Location::Path, ErrorClass::InvalidEncoding), "{path}");
        }
        assert!(matches!(spec().match_operation("GET", "/users/42/"), Match::Operation(_)));
        // Dots that are not a whole segment are a value as any other.
        assert!(matches!(spec().match_operation("GET", "/users/.x"), Match::Operation(_)));
        let v = violations(get("/users", Some("page=1#&page=x")));
        assert_eq!((v[0].location, v[0].detail.as_deref()), (Location::Query, Some("fragment")));
    }

    /// A template with two parameters in a segment loads and matches
    /// (it was a load error); a path two templates match, or one that
    /// splits two ways, is refused.
    #[test]
    fn several_parameters_in_a_segment() {
        let doc = |paths: &str| {
            CompiledSpec::from_json(&format!(
                r#"{{"openapi": "3.0.4", "info": {{"title": "t", "version": "1"}}, "paths": {{{paths}}}}}"#
            ))
            .unwrap()
        };
        let file = r#""/files/{name}.{ext}": {"get": {"parameters": [
            {"name": "name", "in": "path", "required": true, "schema": {"type": "string"}},
            {"name": "ext", "in": "path", "required": true, "schema": {"enum": ["pdf", "txt"]}}],
            "responses": {"200": {"description": "ok"}}}}"#;
        let spec = doc(file);
        let get = |spec: &CompiledSpec, path: &str| {
            validate_request(spec, &Request { method: "GET", path, query: None, headers: &[], body: None })
        };
        assert!(get(&spec, "/files/report.pdf").is_valid());
        assert_eq!(violations(get(&spec, "/files/report.exe"))[0].target, "ext");
        assert_eq!(violations(get(&spec, "/files/a.b.pdf"))[0].detail.as_deref(), Some("ambiguous_path"));
        assert!(matches!(get(&spec, "/files/report"), ValidationResult::Unmatched(Unmatched::Path)));

        let id = r#""/files/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}"#;
        let latest = r#""/files/latest.pdf": {"get": {"responses": {"200": {"description": "ok"}}}}"#;
        let spec = doc(&format!("{file}, {id}, {latest}"));
        assert_eq!(violations(get(&spec, "/files/report.pdf"))[0].detail.as_deref(), Some("ambiguous_path"));
        assert!(get(&spec, "/files/report").is_valid());
        // A concrete path wins.
        assert!(get(&spec, "/files/latest.pdf").is_valid());
    }

    #[test]
    fn valid_get_request() {
        assert!(get("/users", Some("page=1&limit=10")).is_valid());
        assert!(get("/users/42", None).is_valid());
    }

    #[test]
    fn unmatched_path_and_method() {
        let result = get("/nonexistent", None);
        assert!(matches!(result, ValidationResult::Unmatched(Unmatched::Path)));
        assert_eq!(result.http_status(), Some(404));

        let result = validate_request(
            &spec(),
            &Request { method: "DELETE", path: "/users", query: None, headers: &[], body: None },
        );
        assert!(matches!(
            &result,
            ValidationResult::Unmatched(Unmatched::Method { allowed }) if allowed == &["GET", "POST"]
        ));
        assert_eq!(result.http_status(), Some(405));
    }

    #[test]
    fn missing_required_query_param() {
        let result = get("/users", Some("limit=10"));
        assert_eq!(result.http_status(), Some(400));
        let v = violations(result);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].location, Location::Query);
        assert_eq!(v[0].class, ErrorClass::MissingRequired);
        assert_eq!(v[0].target, "page");
    }

    #[test]
    fn wrongly_typed_query_param() {
        let v = violations(get("/users", Some("page=abc")));
        assert_eq!(v[0].location, Location::Query);
        assert_eq!(v[0].class, ErrorClass::InvalidType);
        assert_eq!(v[0].target, "page");
        assert!(v[0].message.contains("query parameter 'page'"), "{}", v[0].message);
    }

    #[test]
    fn body_validation() {
        assert!(post("application/json", Some(br#"{"name": "Alice"}"#)).is_valid());

        let v = violations(post("application/json", None));
        assert_eq!((v[0].location, v[0].class), (Location::Body, ErrorClass::MissingRequired));
        assert_eq!(v[0].target, "");

        let v = violations(post("application/json", Some(br#"{"email": "a@example.com"}"#)));
        assert_eq!((v[0].location, v[0].class), (Location::Body, ErrorClass::MissingRequired));
        assert_eq!(v[0].target, "/name");

        // The media type is matched case-insensitively, so the schema applies.
        assert_eq!(
            post("Application/JSON; charset=utf-8", Some(br#"{"email": "a@example.com"}"#)).http_status(),
            Some(400)
        );

        let result = post("text/plain", Some(b"not json"));
        assert_eq!(result.http_status(), Some(415));
        let v = violations(result);
        assert_eq!((v[0].location, v[0].class), (Location::Header, ErrorClass::UnsupportedMediaType));
        assert_eq!(v[0].target, "content-type");
    }

    #[test]
    fn parameters_and_body_validate_separately() {
        let spec = spec();
        let Match::Operation(op) = spec.match_operation("POST", "/users") else {
            panic!("expected a match");
        };
        assert_eq!(op.template, "/users");
        assert!(op.validate_parameters(None, &[]).is_empty());
        let v = op.validate_body(Some("application/json"), Some(b"{}"));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].target, "/name");

        let Match::Operation(op) = spec.match_operation("GET", "/users/7") else {
            panic!("expected a match");
        };
        assert_eq!(op.path_params, [("id", "7".to_string())]);
        assert!(op.validate_body(None, None).is_empty(), "GET declares no body");
        assert_eq!(op.undeclared_query_parameters("id=1&x=2&x=3"), ["id", "x"]);
    }

    #[test]
    fn string_query_param_accepts_numeric_value() {
        let spec = CompiledSpec::from_json(
            r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/q": {"get": {
            "parameters": [{"name": "name", "in": "query", "required": true, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok"}}}}}}"#,
        )
        .unwrap();
        let result = validate_request(
            &spec,
            &Request { method: "GET", path: "/q", query: Some("name=123"), headers: &[], body: None },
        );
        assert!(result.is_valid());
    }

    #[test]
    fn form_body_is_not_parsed_as_json() {
        let spec = CompiledSpec::from_json(
            r#"{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/f": {"post": {
            "requestBody": {"required": true, "content": {"application/x-www-form-urlencoded": {"schema": {"type": "object"}}}},
            "responses": {"200": {"description": "ok"}}}}}}"#,
        )
        .unwrap();
        let headers = [("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string())];
        let result = validate_request(
            &spec,
            &Request { method: "POST", path: "/f", query: None, headers: &headers, body: Some(b"a=1&b=2") },
        );
        assert!(result.is_valid());
    }

    #[test]
    fn cookies_are_parsed_from_the_header() {
        let headers = [
            ("Cookie".to_string(), "a=1; b=x=y; c".to_string()),
            ("cookie".to_string(), "d=\"quoted\"; =nameless".to_string()),
        ];
        assert_eq!(
            extract_cookies(&headers),
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "x=y".to_string()),
                ("d".to_string(), "\"quoted\"".to_string()),
            ]
        );
    }

    #[test]
    fn path_segments_are_decoded_individually() {
        assert_eq!(decode_path("/a%20b/%34%32"), "/a b/42");
        assert_eq!(decode_path("/pets/4%2F2/x"), "/pets/4%2F2/x");
        assert_eq!(decode_path("/a%2fb"), "/a%2Fb");
        assert_eq!(decode_path("/a%zz/%4"), "/a%zz/%4");
        // A sign is not a hex digit.
        assert_eq!(decode_path("/a%+A/%-1"), "/a%+A/%-1");
        assert_eq!(decode_path("/plain"), "/plain");

        let spec = spec();
        let Match::Operation(op) = spec.match_operation("GET", "/users/%34%32") else {
            panic!("expected a match");
        };
        assert_eq!(op.path_params, [("id", "42".to_string())]);
        assert!(op.validate_parameters(None, &[]).is_empty());

        // An encoded slash stays inside the segment and is not an integer.
        let Match::Operation(op) = spec.match_operation("GET", "/users/4%2F2") else {
            panic!("expected a match");
        };
        assert_eq!(op.path_params, [("id", "4%2F2".to_string())]);
        assert_eq!(op.validate_parameters(None, &[]).len(), 1);
        assert!(matches!(spec.match_operation("GET", "/users%2F42"), Match::Unmatched(Unmatched::Path)));
    }

    #[test]
    fn undeclared_query_parameters_are_unique() {
        let spec = spec();
        let Match::Operation(op) = spec.match_operation("GET", "/users") else {
            panic!("expected a match");
        };
        assert_eq!(op.undeclared_query_parameters("x=1&y=2&x=3&page=1"), ["x", "y"]);
    }
}
