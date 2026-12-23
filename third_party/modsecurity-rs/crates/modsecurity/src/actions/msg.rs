//! `msg:'...'` — the message (with macro expansion) logged with the rule
//! match.
//!
//! The message of a rule or a chain goes to the error and audit logs; it
//! is never sent to the client. A rule may have several `msg` actions: the
//! last one counts. For instance:
//!
//! ```text
//! SecRule &REQUEST_HEADERS:Host "@eq 0" "id:60008,log,msg:'Request Missing a Host Header'"
//! ```

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct Msg {
    pub string: RunTimeString,
}

impl Msg {
    pub fn new(string: RunTimeString) -> Self {
        Msg { string }
    }
}

impl Action for Msg {
    fn name(&self) -> &'static str {
        "msg"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let (msg, expanded) = cx.expand_marked(&self.string);
        crate::ms_dbg!(cx, 9, "Saving msg: {}", String::from_utf8_lossy(&msg));
        cx.set_message(msg, expanded);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::log_data::LogData;
    use crate::actions::logging::Logging;
    use crate::actions::tag::Tag;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// msg, logdata, tag, log, nolog, auditlog, noauditlog.
    #[test]
    fn message_actions() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![RuleAction::Msg(Msg::new(rts("hello"))), RuleAction::Tag(Tag::new(rts("a/b")))]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        assert_eq!(&*r.actions().msg().unwrap().string.expand_in_rule(&t, &r), b"hello");
        assert!(r.has_expanded_tag("a/b", &t));

        let mut rm = RuleMessage::new(&r);
        Msg::new(rts("m1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.message, b"m1");
        assert!(has_log(&t, "Saving msg: m1"));
        LogData::new(rts("d1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.data, b"d1");
        Tag::new(rts("t1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        Tag::new(rts("t2")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(rm.tags, vec![b"t1".to_vec(), b"t2".to_vec()]);
        assert!(has_log(&t, "Rule tag: t2"));

        Logging::NoLog.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (false, false));
        Logging::AuditLog.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (false, true));
        Logging::Log.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (true, true));
        assert!(has_log(&t, "Saving transaction to logs"));
        Logging::NoAuditLog.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (true, false));
        // Without a `log` or a `nolog`, the server log follows the audit log.
        let mut rm = RuleMessage::new(&r);
        assert_eq!((rm.server_logged(), rm.audit_logged()), (true, true));
        Logging::NoAuditLog.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!((rm.server_logged(), rm.audit_logged()), (false, false));
    }
}
