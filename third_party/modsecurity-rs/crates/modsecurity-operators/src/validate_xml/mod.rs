//! `@validateDTD` and `@validateSchema`: the validation of the document the
//! XML request body processor parsed. Without the `libxml2` feature they
//! always match.

#[cfg(not(feature = "libxml2"))]
mod disabled;
#[cfg(feature = "libxml2")]
mod dtd;
#[cfg(feature = "libxml2")]
mod schema;

#[cfg(not(feature = "libxml2"))]
pub(crate) use self::disabled::{ValidateDTD, ValidateSchema};
#[cfg(feature = "libxml2")]
pub(crate) use self::{dtd::ValidateDTD, schema::ValidateSchema};
