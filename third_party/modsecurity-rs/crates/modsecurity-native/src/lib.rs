//! The C libraries the ModSecurity engine uses, behind safe Rust APIs.
//!
//! All the `unsafe` code of the engine lives here: the engine crate
//! (`modsecurity`) forbids it. Each module wraps one library and states,
//! next to every `unsafe` block, why the call is sound.

pub mod posix;
pub mod regex;

#[cfg(any(not(feature = "libxml2"), windows))]
mod disabled;
#[cfg(any(not(feature = "libxml2"), windows))]
pub use disabled::libxml2;
#[cfg(all(feature = "libxml2", not(windows)))]
pub mod libxml2;
#[cfg(feature = "lmdb")]
pub mod lmdb;
#[cfg(feature = "lua")]
pub mod lua;

#[cfg(feature = "testing")]
pub mod testing;
