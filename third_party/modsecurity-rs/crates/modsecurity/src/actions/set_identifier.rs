//! `setsid:'...'`, `setuid:'...'` and `setrsc:'...'`: who or what the
//! transaction is for. Each sets its variable (`SESSIONID`, `USERID`,
//! `RESOURCE`) and the record of its persistent collection (`SESSION`,
//! `USER`, `RESOURCE`).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

/// What a [`SetIdentifier`] identifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identifier {
    Session,
    User,
    Resource,
}

#[derive(Debug)]
pub struct SetIdentifier {
    identifier: Identifier,
    pub string: RunTimeString,
}

impl SetIdentifier {
    pub fn new(identifier: Identifier, string: RunTimeString) -> Self {
        SetIdentifier { identifier, string }
    }
}

impl Action for SetIdentifier {
    fn name(&self) -> &'static str {
        match self.identifier {
            Identifier::Session => "setsid",
            Identifier::User => "setuid",
            Identifier::Resource => "setrsc",
        }
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let value = cx.expand(&self.string);
        let what = match self.identifier {
            Identifier::Session => "Session ID",
            Identifier::User => "User collection",
            Identifier::Resource => "RESOURCE",
        };
        crate::ms_dbg!(cx, 8, "{} initiated with value: '{}'.", what, String::from_utf8_lossy(&value));
        cx.set_identifier(self.identifier, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::init_col::InitCol;
    use crate::instance::ModSecurity;
    use crate::rule::message::RuleMessage;
    use crate::test_support::*;
    use crate::transaction::Transaction;

    /// setsid, setuid, setrsc, initcol.
    #[test]
    fn collection_keys() {
        let ms = ModSecurity::new();
        let rules = rules();
        let r = rule(vec![]);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        let mut rm = RuleMessage::new(&r);

        SetIdentifier::new(Identifier::Session, rts("s1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.collections.session.key(), b"s1");
        assert!(has_log(&t, "Session ID initiated with value: 's1'."));
        SetIdentifier::new(Identifier::User, rts("u1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.collections.user.key(), b"u1");
        assert!(has_log(&t, "User collection initiated with value: 'u1'."));
        SetIdentifier::new(Identifier::Resource, rts("r1")).evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
        assert_eq!(t.collections.resource.key(), b"r1");
        assert!(has_log(&t, "RESOURCE initiated with value: 'r1'."));

        for (col, field) in [("ip", 0), ("global", 1), ("resource", 2)] {
            let a = InitCol::new(col, rts("k")).unwrap();
            a.evaluate(&mut ActionContext::new(&mut t, &r, &mut rm));
            let c = &t.collections;
            let key = [c.ip.key(), c.global.key(), c.resource.key()][field];
            assert_eq!(key, b"k");
            assert!(has_log(&t, &format!("Collection `{}' initialized with value: k", col)));
        }
        assert_eq!(
            InitCol::new("session", rts("x")).unwrap_err(),
            "Something wrong with initcol: collection must be `ip', `global' or `resource'"
        );
    }
}
