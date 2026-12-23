//! Validation of the request against an OpenAPI document
//! (`SecOpenApiSpec`), with the `modsecurity-openapi` crate.
//!
//! The engine validates and the rules decide, as with `REQBODY_ERROR`: with
//! a document configured, the request line, the query string, the headers
//! and the cookies are validated before the rules of phase 1 run, and the
//! body before the rules of phase 2 (when the rules see it:
//! `SecRequestBodyAccess On`). The results are variables:
//!
//! | variable | value |
//! |---|---|
//! | `OPENAPI_UNMATCHED` | `path` when no path of the document is the request's, `method` when the path has no operation for the method; empty when one matched |
//! | `OPENAPI_OPERATION` | the path template of the operation that matched (`/pets/{petId}`) |
//! | `OPENAPI_ERROR` | `1` when the request does not conform to its operation, `0` when it does (unset without a document, or with no operation matched) |
//! | `OPENAPI_ERROR_MSG` | the messages of the violations, separated by `; ` |
//! | `OPENAPI_VIOLATIONS` | one entry per violation: the key is where (`query:limit`, `header:X-Api-Key` (the name as the document spells it), `cookie:session`, `path:id`, `body:/items/0/name`, `body:` for the whole body), the value what (`invalid_type:expected:integer`, `missing_required`, ...) |
//!
//! Without the `openapi` feature no document can be loaded.
//!
//! Without a document, or with the rule engine off, nothing is validated
//! and the variables are empty.

#[cfg(not(feature = "openapi"))]
mod disabled;
#[cfg(all(test, feature = "openapi"))]
mod tests;
#[cfg(feature = "openapi")]
mod validate;

#[cfg(not(feature = "openapi"))]
pub use self::disabled::OpenApiSpec;
#[cfg(feature = "openapi")]
pub use self::validate::OpenApiSpec;

/// Why this build has no `SecOpenApiSpec`, when it has none.
pub(crate) const UNAVAILABLE: Option<&str> = if cfg!(feature = "openapi") {
    None
} else {
    Some("This version of ModSecurity was not compiled with OpenAPI support.")
};
