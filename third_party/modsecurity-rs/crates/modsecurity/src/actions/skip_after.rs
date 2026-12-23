//! `skipAfter:MARKER` — skips the rules up to (and including) the
//! `SecMarker` of that name.

use std::sync::Arc;

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct SkipAfter {
    /// Shared with the transactions that are skipping to it.
    skip_name: Arc<str>,
}

impl SkipAfter {
    pub fn new(skip_name: &str) -> Self {
        SkipAfter { skip_name: skip_name.into() }
    }
}

impl Action for SkipAfter {
    fn name(&self) -> &'static str {
        "skipAfter"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 5, "Setting skipAfter for: {}", self.skip_name);
        cx.skip_after(&self.skip_name);
    }
}
