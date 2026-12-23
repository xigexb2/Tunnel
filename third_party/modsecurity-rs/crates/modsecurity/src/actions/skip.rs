//! `skip:N` — skips the next N rules (or chains) when the rule matches.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::utils::string::parse_digits;

#[derive(Debug)]
pub struct Skip {
    skip_next: usize,
}

impl Skip {
    pub fn new(payload: &str) -> Result<Self, String> {
        let skip_next =
            parse_digits(payload).ok_or_else(|| format!("Skip: The input \"{}\" is not a number.", payload))?;
        Ok(Skip { skip_next })
    }
}

impl Action for Skip {
    fn name(&self) -> &'static str {
        "skip"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 5, "Skipping the next {} rules.", self.skip_next);
        cx.skip_next(self.skip_next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::skip_after::SkipAfter;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    #[test]
    fn skip_and_skip_after() {
        assert_eq!(Skip::new("a").unwrap_err(), "Skip: The input \"a\" is not a number.");
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);
        let s = Skip::new("2").unwrap();
        s.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.eval.skip_next, 2);
        assert!(has_log(&t, "Skipping the next 2 rules."));

        SkipAfter::new("END_HOST_CHECK").evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.eval.marker.as_deref(), Some("END_HOST_CHECK"));
        assert!(has_log(&t, "Setting skipAfter for: END_HOST_CHECK"));
    }
}
