//! The `@fuzzyHash` operator: matches when the ssdeep hash of the input is
//! similar enough to one of the hashes listed in a file. Without the
//! `ssdeep` feature it cannot be built.

#[cfg(not(feature = "ssdeep"))]
mod disabled;
#[cfg(feature = "ssdeep")]
mod operator;
#[cfg(feature = "ssdeep")]
mod ssdeep;

#[cfg(not(feature = "ssdeep"))]
pub(crate) use self::disabled::FuzzyHash;
#[cfg(feature = "ssdeep")]
pub(crate) use self::operator::FuzzyHash;
