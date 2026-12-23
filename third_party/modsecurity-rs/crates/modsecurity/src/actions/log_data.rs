//! `logdata:'...'` — data (with macro expansion) logged with the rule
//! match.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct LogData {
    pub string: RunTimeString,
}

impl LogData {
    pub fn new(string: RunTimeString) -> Self {
        LogData { string }
    }
}

impl Action for LogData {
    fn name(&self) -> &'static str {
        "logdata"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        cx.set_log_data(cx.expand(&self.string));
    }
}
