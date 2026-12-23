//! [`RuleAction`]: the closed set of SecLang actions.
//!
//! Every action the parser can build is one variant, holding the action's
//! own type. Code that needs to know which action it has (a transformation,
//! an `xmlns`, `block`) matches on the variant; the operations every
//! action has ([`Action`]: name, evaluate) are dispatched
//! by a `match` as well, so no action is behind a trait object.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::actions::{self, ctl, disruptive};

/// Declares [`RuleAction`] with one variant per action type, the
/// `From` conversions, and the dispatch of the [`Action`] operations.
macro_rules! rule_actions {
    ($($variant:ident($ty:ty),)*) => {
        /// A SecLang action of a rule, a `SecDefaultAction` or a
        /// `SecRuleUpdateActionById`.
        pub enum RuleAction {
            $($variant($ty),)*
        }

        $(
            impl From<$ty> for RuleAction {
                fn from(a: $ty) -> Self {
                    RuleAction::$variant(a)
                }
            }
        )*

        impl RuleAction {
            /// The action name.
            pub fn name(&self) -> &'static str {
                match self { $(RuleAction::$variant(a) => a.name(),)* }
            }

            pub fn is_disruptive(&self) -> bool {
                match self { $(RuleAction::$variant(a) => a.is_disruptive(),)* }
            }

            /// Whether the action names the record of a persistent
            /// collection for the transaction (`initcol`, `setsid`,
            /// `setuid`, `setrsc`). These run on every match of their
            /// rule, before its `setvar`s, which may write to the record.
            pub fn selects_a_record(&self) -> bool {
                matches!(self, Self::InitCol(_) | Self::SetIdentifier(_))
            }

            /// Runs the action.
            pub fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
                match self { $(RuleAction::$variant(a) => a.evaluate(cx),)* }
            }
        }

        /// The action's own `Debug` (the variant adds nothing).
        impl std::fmt::Debug for RuleAction {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self { $(RuleAction::$variant(a) => a.fmt(f),)* }
            }
        }
    };
}

rule_actions! {
    Allow(disruptive::allow::Allow),
    Block(actions::block::Block),
    Capture(actions::capture::Capture),
    Challenge(disruptive::challenge::Challenge),
    Ctl(ctl::Ctl),
    Deny(disruptive::deny::Deny),
    Drop(disruptive::drop::Drop),
    Exec(actions::exec::Exec),
    ExpireVar(actions::expire_var::ExpireVar),
    InitCol(actions::init_col::InitCol),
    LogData(actions::log_data::LogData),
    Logging(actions::logging::Logging),
    Msg(actions::msg::Msg),
    MultiMatch(actions::multi_match::MultiMatch),
    Pass(disruptive::pass::Pass),
    Redirect(disruptive::redirect::Redirect),
    Sanitize(actions::sanitize::Sanitize),
    SetEnv(actions::set_env::SetEnv),
    SetIdentifier(actions::set_identifier::SetIdentifier),
    SetVar(actions::set_var::SetVar),
    Severity(actions::severity::Severity),
    Skip(actions::skip::Skip),
    SkipAfter(actions::skip_after::SkipAfter),
    Status(actions::status::Status),
    Tag(actions::tag::Tag),
    XmlNs(actions::xmlns::XmlNs),
}
