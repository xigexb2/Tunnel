//! The request body processors of ModSecurity: [`multipart`]
//! (`multipart/form-data`), [`json`] and [`xml`].
//!
//! Each one is given a whole body and the settings it needs, and reports
//! what it finds to its caller: the arguments, and for multipart the many
//! `MULTIPART_*` and `FILES*` variables. Multipart and XML report through
//! a context trait, which also has the debug log; the ModSecurity engine
//! implements them for its transaction. JSON, which logs nothing, calls a
//! closure for each argument. Nothing here knows about rules.
//!
//! For Unix: the file of an upload is given its permissions
//! (`SecUploadFileMode`) as a Unix mode.

#![forbid(unsafe_code)]

mod budget;
pub mod json;
pub mod multipart;
pub mod xml;
