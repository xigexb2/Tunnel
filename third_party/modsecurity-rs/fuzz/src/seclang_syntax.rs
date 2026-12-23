//! Reads arbitrary bytes with the SecLang grammar alone
//! (`modsecurity-seclang`), without the engine: nothing is applied, so
//! every input is read, `Include` and file names too.
//!
//! It renders the input as the snapshot tests of the crate do (their
//! `tests/common/render.rs`), which reads it as the engine does
//! (`statements`: at once, or statement by statement after a syntax error)
//! and statement by statement. Besides not panicking:
//!
//! - the two reads give the same statements and the same error; there is
//!   an error when the input could not be read at once, and none when it
//!   could (otherwise the engine would apply a file the grammar refuses);
//! - each statement-by-statement read moves forward;
//! - every span is where its node is: statements in order inside the
//!   input, and each node inside its statement (a variable inside its
//!   target or macro, actions and macros in order, quoted values between
//!   their quotes).

#[path = "../../crates/modsecurity-seclang/tests/common/render.rs"]
#[allow(dead_code)] // `q` is for the snapshot tests.
mod render;

/// Runs one input.
pub fn run(data: &[u8]) {
    render::render(data);
}
