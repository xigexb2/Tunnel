//! `block`: does what the `SecDefaultAction` of the rule's phase says to
//! do with a request (`deny`, `pass`, ...). What that is belongs to the
//! rule set, so the action has no behavior of its own: the evaluation runs
//! the `block_actions` of the rule's `Link` (`crate::eval`).

use crate::actions::action::Action;

#[derive(Debug)]
pub struct Block;

impl Action for Block {
    fn name(&self) -> &'static str {
        "block"
    }
}

#[cfg(test)]
mod tests {
    use crate::instance::ModSecurity;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// `block` runs the disruptive action of the phase's
    /// `SecDefaultAction`, and nothing else of it.
    #[test]
    fn block_runs_default_disruptive_actions() {
        let run = |conf: &str| {
            let ms = ModSecurity::new();
            let mut rules = rules();
            rules.load(&format!("SecRuleEngine On\n{conf}")).unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            (t.outcome.intervention.status(), has_log(&t, "Marking request as disruptive."), logs(&t))
        };

        let (status, marked, logs) =
            run("SecDefaultAction \"phase:1,log,deny,status:403\"\nSecAction \"id:1,phase:1,block\"");
        assert!(marked, "{logs:?}");
        assert_eq!(status, Some(403));

        // Nothing happens in a phase without default actions.
        let (status, marked, _) = run("SecAction \"id:1,phase:1,block\"");
        assert!(marked);
        assert_eq!(status, None);
    }

    /// `block` is a disruptive action however it is written: it does not
    /// run when the rule engine only detects. (`BLOCK` used to, as in
    /// C++: the action was recognised by its name in lower case.)
    #[test]
    fn block_in_capitals_is_still_disruptive() {
        let denied = |engine: &str, block: &str| {
            let ms = ModSecurity::new();
            let mut rules = rules();
            rules
                .load(&format!(
                    "SecRuleEngine {engine}\nSecDefaultAction \"phase:1,log,deny,status:403\"\n\
                     SecAction \"id:1,phase:1,{block}\""
                ))
                .unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            t.intervention().is_some()
        };
        for block in ["block", "BLOCK", "Block"] {
            assert!(denied("On", block), "{block}");
            assert!(!denied("DetectionOnly", block), "{block}");
        }
    }
}
