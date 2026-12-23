//! The validation of a build without the `openapi` feature: no document can
//! be loaded, so nothing is validated.

use crate::transaction::Transaction;

/// An OpenAPI document: there is none in this build.
#[derive(Debug)]
pub enum OpenApiSpec {}

impl OpenApiSpec {
    /// Fails: there is no support for OpenAPI.
    pub(crate) fn load(_file: &str) -> Result<Self, String> {
        Err(super::UNAVAILABLE.unwrap_or_default().to_string())
    }
}

impl Transaction<'_> {
    pub(crate) fn validate_openapi_parameters(&mut self) {}

    pub(crate) fn validate_openapi_body(&mut self) {}
}
