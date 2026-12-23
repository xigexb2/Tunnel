//! Byte encodings shared by the engine, its body processors and the
//! transformations:
//!
//! - [`hex`]: hexadecimal digits and pairs;
//! - [`url`]: `%XX` (and `+`) decoding, in place;
//! - [`base64`]: encoding, and strict and forgiving decoding;
//! - [`find`]: the search for the next byte of a small set;
//! - [`in_place`]: the loop of the decoders whose escapes decode to at
//!   most one byte, which these and the transformations' decoders share;
//! - [`chars`]: byte classes, searching and splitting, and the escapes of
//!   values in logs, with the corner cases of their C and C++
//!   counterparts;
//! - [`cnum`]: the integer a text starts with, as C's `strtoll` and
//!   `atoll` read it;
//! - [`errno`]: the text of an error number, as C's `strerror` gives it,
//!   and of an `io::Error`.
//!
//! Nothing here reads a value as a C string: a caller that must stop at a
//! NUL byte cuts the value first ([`chars::c_str`]).

#![forbid(unsafe_code)]

pub mod base64;
pub mod chars;
pub mod cnum;
pub mod errno;
pub mod find;
pub mod hex;
pub mod in_place;
pub mod url;
