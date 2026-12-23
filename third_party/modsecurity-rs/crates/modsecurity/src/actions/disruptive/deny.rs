//! `deny` — stops the transaction with the configured status (403 by
//! default).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct Deny;

impl Action for Deny {
    fn name(&self) -> &'static str {
        "deny"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 8, "Running action deny");
        cx.deny();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::disruptive::drop::Drop;
    use crate::actions::disruptive::pass::Pass;
    use crate::actions::status::Status;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// deny, drop, status, pass.
    #[test]
    fn deny_drop_pass() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![RuleAction::from(Deny)]);
        assert!(r.has_disruptive_action());
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);

        Deny.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert!(has_log(&t, "Running action deny"));
        assert!(t.outcome.intervention.is_disruptive() && rm.is_disruptive);
        let it = t.outcome.intervention.clone().take().unwrap();
        // Its log is the line of the rule, once its actions have all run
        // (`intervention::tests`).
        assert_eq!((it.status, it.log.as_str()), (403, ""));

        Pass.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert!(has_log(&t, "Running action pass"));
        assert_eq!(t.outcome.intervention, crate::intervention::PendingIntervention::default());

        // A status set before is kept.
        let s = Status::new("404").unwrap();
        s.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        Drop.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert!(has_log(&t, "Running action drop [executing deny instead of drop.]"));
        assert!(t.outcome.intervention.is_disruptive());
        assert_eq!(t.outcome.intervention.status(), Some(404));

        // `status:200` would let the request through: deny answers 403.
        Pass.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        Status::new("200").unwrap().evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        Deny.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.outcome.intervention.status(), Some(403));

        assert_eq!(Status::new("abc").unwrap_err(), "Not a valid number: abc");
    }
}
