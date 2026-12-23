//! The operators: [`operator::Operator`] is a matcher of the
//! `modsecurity-operators` crate, or one of the two operators that are part
//! of the engine itself because they need the transaction: `@inspectFile`
//! (it runs a Lua script or a program with it) and `@verifyChallenge` (it
//! checks a challenge token against its client).

pub mod inspect_file;
pub mod operator;
