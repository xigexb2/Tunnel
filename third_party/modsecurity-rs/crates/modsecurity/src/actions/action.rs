//! The [`Action`] trait implemented by every SecLang action.
//!
//! Actions share no base data: an action keeps what it parsed from its
//! payload.

use crate::actions::context::ActionContext;

/// A SecLang action (`phase:2`, `deny`, `setvar:...`, `t:lowercase`, ...).
///
/// Actions are built from their rule text by constructors that parse and
/// validate the payload. A transformation rewrites a target value before
/// the operator runs; every other action is evaluated when the rule matches
/// ([`Action::evaluate`]). (What an action says about its rule, `id`,
/// `phase` and the like, is a [`RuleProperty`](crate::rule::RuleProperty),
/// not an action.)
///
/// Every action type is also a variant of
/// [`RuleAction`](crate::actions::rule_action::RuleAction), the closed set
/// rules store; code that needs a particular action matches on it.
pub trait Action: Send + Sync + std::fmt::Debug {
    /// The action name, as the reference manual spells it (`deny`,
    /// `skipAfter`): what the debug log prints.
    fn name(&self) -> &'static str;

    fn is_disruptive(&self) -> bool {
        false
    }

    /// Run time evaluation: what the action does to the transaction, the
    /// rule message and the intervention, through `cx`.
    fn evaluate(&self, _cx: &mut ActionContext<'_, '_, '_>) {}
}
