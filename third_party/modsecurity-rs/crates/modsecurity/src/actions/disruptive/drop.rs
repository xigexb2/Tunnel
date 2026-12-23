//! `drop` — meant to close the connection; executes `deny` instead.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct Drop;

impl Action for Drop {
    fn name(&self) -> &'static str {
        "drop"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 8, "Running action drop [executing deny instead of drop.]");
        cx.deny();
    }
}
