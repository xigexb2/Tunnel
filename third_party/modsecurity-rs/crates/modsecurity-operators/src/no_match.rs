//! The `@noMatch` operator: never matches.

use crate::{Context, Operator};

/// Never matches.
#[derive(Debug)]
pub struct NoMatch;

impl Operator for NoMatch {
    fn name(&self) -> &'static str {
        "NoMatch"
    }
    fn evaluate(&self, _cx: &mut dyn Context, _input: &[u8]) -> bool {
        false
    }
}
