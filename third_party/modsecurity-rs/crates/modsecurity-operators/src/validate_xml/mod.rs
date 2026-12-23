//! `@validateDTD` and `@validateSchema`: the validation of the document the
//! XML request body processor parsed. Without the `libxml2` feature they
//! always match.

#[cfg(any(not(feature = "libxml2"), windows))]
mod disabled;
#[cfg(all(feature = "libxml2", not(windows)))]
mod dtd;
#[cfg(all(feature = "libxml2", not(windows)))]
mod schema;

#[cfg(any(not(feature = "libxml2"), windows))]
pub(crate) use self::disabled::{ValidateDTD, ValidateSchema};
#[cfg(all(feature = "libxml2", not(windows)))]
pub(crate) use self::{dtd::ValidateDTD, schema::ValidateSchema};
