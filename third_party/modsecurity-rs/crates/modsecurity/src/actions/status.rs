//! `status:N` — the HTTP status code used by the disruptive actions.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::utils::string::parse_digits;

#[derive(Debug)]
pub struct Status {
    status: u16,
}

impl Status {
    pub fn new(payload: &str) -> Result<Self, String> {
        let status = parse_digits(payload).ok_or_else(|| format!("Not a valid number: {}", payload))?;
        Ok(Status { status })
    }
}

impl Action for Status {
    fn name(&self) -> &'static str {
        "status"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        cx.set_intervention_status(self.status);
    }
}
