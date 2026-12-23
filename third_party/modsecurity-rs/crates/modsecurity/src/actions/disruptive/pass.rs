//! `pass` — continues with the next rule; discards any pending
//! intervention.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct Pass;

impl Action for Pass {
    fn name(&self) -> &'static str {
        "pass"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        // The status, the URL and the log set so far go too.
        cx.reset_intervention();
        crate::ms_dbg!(cx, 8, "Running action pass");
    }
}
