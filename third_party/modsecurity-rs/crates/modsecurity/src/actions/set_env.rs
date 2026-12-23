//! `setenv:name=value` — sets a variable of the transaction's `ENV`.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;
use crate::utils::string::ssplit_pair;

#[derive(Debug)]
pub struct SetEnv {
    pub string: RunTimeString,
}

impl SetEnv {
    pub fn new(string: RunTimeString) -> Self {
        SetEnv { string }
    }
}

impl Action for SetEnv {
    fn name(&self) -> &'static str {
        "setenv"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let assignment = cx.expand(&self.string);
        let (name, value) = ssplit_pair(&assignment, b'=');
        crate::ms_dbg!(
            cx,
            8,
            "Setting environment variable: {} to {}",
            String::from_utf8_lossy(&name),
            String::from_utf8_lossy(&value)
        );

        // The transaction's own environment: what the `ENV` variable shows
        // and what a program run by `@inspectFile` gets. The environment
        // of the process is not touched.
        cx.set_env(name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    #[test]
    fn setenv() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);
        SetEnv::new(rts("MSRS_ACTIONS_TEST=a=b")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert!(has_log(&t, "Setting environment variable: MSRS_ACTIONS_TEST to a=b"));
        assert_eq!(t.variable_envs.get(b"MSRS_ACTIONS_TEST".as_slice()), Some(&b"a=b".to_vec()));
        // The process and other transactions do not see it.
        assert!(std::env::var_os("MSRS_ACTIONS_TEST").is_none());
        let other = Transaction::new(&ms, &rules, None);
        assert!(other.variable_envs.is_empty());
    }
}
