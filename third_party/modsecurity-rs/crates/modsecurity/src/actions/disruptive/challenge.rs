//! `challenge`, `challenge:pow`, `challenge:interactive` — lets a client
//! that passed a challenge of the level asked for (the cookie `msc_pass`)
//! go on, shows the challenge page to a page load without one, and denies
//! anything else (`crate::challenge::challenge`). Without a level, the
//! connector's: interactive when it has a challenge provider. For phases 1
//! and 2: the challenge page answers the request.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::challenge::Level;

#[derive(Debug)]
pub struct Challenge {
    level: Option<Level>,
}

impl Challenge {
    /// `challenge` (no value) or `challenge:pow|interactive`.
    pub fn new(value: Option<&str>) -> Result<Self, String> {
        let level =
            match value {
                None => None,
                Some(name) => Some(Level::from_name(name).ok_or_else(|| {
                    format!("Challenge: if specified, the level must be: pow, interactive (not {name})")
                })?),
            };
        Ok(Challenge { level })
    }

    /// The level it asks for, if it names one.
    pub fn level(&self) -> Option<Level> {
        self.level
    }
}

impl Action for Challenge {
    fn name(&self) -> &'static str {
        "challenge"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 8, "Running action challenge");
        cx.challenge(self.level);
    }
}
