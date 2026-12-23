//! The SecLang actions: one module per action (or group of actions that
//! do the same thing), the closed set of them
//! ([`rule_action::RuleAction`]), what an action may do ([`context`]) and
//! how the parser builds one by name ([`seclang`]).

pub mod action;
pub mod block;
pub mod capture;
pub mod context;
pub mod ctl;
pub mod disruptive;
pub mod exec;
pub mod expire_var;
pub mod init_col;
pub mod log_data;
pub mod logging;
pub mod msg;
pub mod multi_match;
pub mod rule_action;
pub mod sanitize;
pub mod seclang;
pub mod set_env;
pub mod set_identifier;
pub mod set_var;
pub mod severity;
pub mod skip;
pub mod skip_after;
pub mod status;
pub mod tag;
pub mod transformation;
pub mod xmlns;
