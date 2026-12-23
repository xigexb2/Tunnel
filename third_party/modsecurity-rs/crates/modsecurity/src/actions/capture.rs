//! `capture` — a marker: `Rule` records its presence and the
//! operators store their captures in `TX:0..9` when it is set.

use crate::actions::action::Action;

#[derive(Debug)]
pub struct Capture;

impl Action for Capture {
    fn name(&self) -> &'static str {
        "capture"
    }
}
