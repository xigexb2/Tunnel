//! The validation of the requests of the transactions against the document
//! of `SecOpenApiSpec`.

use std::borrow::Cow;
use std::fmt;

use modsecurity_openapi::{CompiledSpec, ErrorClass, Location, Match, MatchedOperation, Unmatched, Violation};

use crate::transaction::Transaction;

/// An OpenAPI document, compiled once when the rules are loaded and shared
/// by the transactions (`SecOpenApiSpec`).
pub struct OpenApiSpec {
    /// The file it was read from, for the debug log.
    file: String,
    compiled: CompiledSpec,
}

impl fmt::Debug for OpenApiSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenApiSpec").field("file", &self.file).finish_non_exhaustive()
    }
}

impl OpenApiSpec {
    /// Reads and compiles the document in `file`: JSON when its name ends
    /// in `.json`, YAML otherwise.
    pub(crate) fn load(file: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
        let json = std::path::Path::new(file).extension().is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let compiled = if json { CompiledSpec::from_json(&text) } else { CompiledSpec::from_yaml(&text) };
        let compiled = compiled.map_err(|e| e.to_string())?;
        Ok(OpenApiSpec { file: file.to_string(), compiled })
    }
}

/// The path of a request URI as it was sent (percent-encoded), and its
/// query string, without the scheme and host of an absolute URI. A `#` is
/// kept where it is, for the validator to refuse: a request target has no
/// fragment, and a backend may read what follows it as part of the query.
/// (What followed a `#` was dropped.)
fn path_and_query(uri: &[u8]) -> (&[u8], Option<&[u8]>) {
    let (path, query) = match uri.iter().position(|&c| c == b'?') {
        Some(q) => (&uri[..q], Some(&uri[q + 1..])),
        None => (uri, None),
    };
    // `scheme://host/path`: the path starts at the first `/` after the
    // host; an absolute URI without one asks for `/`.
    let path = match path.windows(3).position(|w| w == b"://") {
        Some(scheme_end) if path.first() != Some(&b'/') => {
            let host = &path[scheme_end + 3..];
            host.iter().position(|&c| c == b'/').map_or(&b"/"[..], |p| &host[p..])
        }
        _ => path,
    };
    (path, query)
}

fn lossy(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

impl<'a> Transaction<'a> {
    /// The document of the rules, when they have one.
    fn openapi_spec(&self) -> Option<&'a CompiledSpec> {
        let rules: &'a crate::rules_set::Rules = self.rules;
        rules.properties.settings.openapi_spec.as_deref().map(|spec| &spec.compiled)
    }

    /// The operation of the request in `spec`.
    fn openapi_operation(&self, spec: &'a CompiledSpec) -> Match<'a> {
        let (path, _) = path_and_query(&self.http.uri);
        spec.match_operation(&lossy(self.vars.request_method.value()), &lossy(path))
    }

    /// The request headers, in the order of the request, as the
    /// validator takes them.
    fn openapi_headers(&self) -> Vec<(String, String)> {
        let mut values = Vec::new();
        self.vars.request_headers.resolve(&mut values);
        values.iter().map(|v| (lossy(v.key()).into_owned(), lossy(v.value()).into_owned())).collect()
    }

    /// Before the rules of phase 1: finds the operation and validates
    /// the path, query, header and cookie parameters.
    pub(crate) fn validate_openapi_parameters(&mut self) {
        let Some(spec) = self.openapi_spec() else { return };
        let operation = match self.openapi_operation(spec) {
            Match::Operation(operation) => operation,
            Match::Unmatched(unmatched) => {
                let what = match unmatched {
                    Unmatched::Path => "path",
                    Unmatched::Method { .. } => "method",
                };
                crate::ms_dbg!(self, 4, "OpenAPI: no operation for the request ({what})");
                self.vars.openapi_unmatched.set(what.as_bytes(), 0);
                return;
            }
            Match::Refused(violation) => {
                crate::ms_dbg!(self, 4, "OpenAPI: the request path is refused: {}", violation.message);
                self.record_openapi_violations(&[violation]);
                return;
            }
        };
        crate::ms_dbg!(self, 4, "OpenAPI: the request is the operation {}", operation.template);
        self.vars.openapi_operation.set(operation.template.as_bytes(), 0);
        let (_, query) = path_and_query(&self.http.uri);
        let query = query.map(lossy);
        let violations = operation.validate_parameters(query.as_deref(), &self.openapi_headers());
        self.record_openapi_violations(&violations);
    }

    /// Before the rules of phase 2, when they see the body: validates
    /// the `Content-Type` and the body. A body cut at
    /// `SecRequestBodyLimit` (`ProcessPartial`) is not validated: it is
    /// a `body_size` violation.
    pub(crate) fn validate_openapi_body(&mut self) {
        let Some(spec) = self.openapi_spec() else { return };
        let Match::Operation(operation) = self.openapi_operation(spec) else { return };
        let violations = if self.body.request_over_limit {
            vec![Violation::new(
                Location::Body,
                ErrorClass::BodySize,
                None,
                "",
                "The request body is over SecRequestBodyLimit: it was not validated",
            )]
        } else {
            self.openapi_body_violations(&operation)
        };
        self.record_openapi_violations(&violations);
    }

    fn openapi_body_violations(&self, operation: &MatchedOperation<'_>) -> Vec<Violation> {
        let content_type = self.vars.request_headers.resolve_first(b"content-type");
        let content_type = content_type.as_deref().map(lossy);
        let body = &self.http.request_body;
        operation.validate_body(content_type.as_deref(), (!body.is_empty()).then_some(body.as_slice()))
    }

    /// Adds `violations` to `OPENAPI_VIOLATIONS` and `OPENAPI_ERROR_MSG`,
    /// and sets `OPENAPI_ERROR`.
    fn record_openapi_violations(&mut self, violations: &[Violation]) {
        for v in violations {
            let key = format!("{}:{}", v.location.as_str(), v.target);
            let value = match &v.detail {
                Some(detail) => format!("{}:{detail}", v.class.as_str()),
                None => v.class.as_str().to_string(),
            };
            crate::ms_dbg!(self, 4, "OpenAPI: {key}: {value}: {}", v.message);
            self.vars.openapi_violations.set(key.as_bytes(), value.as_bytes(), 0);
        }
        let mut messages = self.vars.openapi_error_msg.value().to_vec();
        for v in violations {
            if !messages.is_empty() {
                messages.extend_from_slice(b"; ");
            }
            messages.extend_from_slice(v.message.as_bytes());
        }
        self.vars.openapi_error_msg.set(&messages, 0);
        let error = !self.vars.openapi_violations.is_empty();
        self.vars.openapi_error.set_flag(error, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::path_and_query;

    #[test]
    fn the_path_and_the_query_of_a_uri() {
        let split = |uri: &str| {
            let (path, query) = path_and_query(uri.as_bytes());
            (String::from_utf8(path.to_vec()).unwrap(), query.map(|q| String::from_utf8(q.to_vec()).unwrap()))
        };
        assert_eq!(split("/pets/1"), ("/pets/1".into(), None));
        assert_eq!(split("/pets?limit=2"), ("/pets".into(), Some("limit=2".into())));
        assert_eq!(split("/pets?"), ("/pets".into(), Some("".into())));
        // A `#` stays, for the validator to refuse.
        assert_eq!(split("/a%2Fb?x=1#frag"), ("/a%2Fb".into(), Some("x=1#frag".into())));
        assert_eq!(split("/pets#a?b"), ("/pets#a".into(), Some("b".into())));
        assert_eq!(split("http://example.com/pets?x=1"), ("/pets".into(), Some("x=1".into())));
        assert_eq!(split("http://example.com"), ("/".into(), None));
        assert_eq!(split("http://example.com?x"), ("/".into(), Some("x".into())));
        // A path with `://` in it is a path.
        assert_eq!(split("/redirect/http://x/y"), ("/redirect/http://x/y".into(), None));
    }
}
