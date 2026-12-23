//! `log`, `nolog`, `auditlog` and `noauditlog`: where the match of the rule
//! is logged. `auditlog` and `noauditlog` are about the audit log alone
//! (the match is kept for it, and makes the transaction relevant for it);
//! `log` and `nolog` are about the server log and, as they imply the other
//! two, about the audit log.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Logging {
    Log,
    NoLog,
    AuditLog,
    NoAuditLog,
}

impl Logging {
    /// Whether the match goes to the server log, when the action says.
    pub(crate) fn server_log(self) -> Option<bool> {
        match self {
            Logging::Log => Some(true),
            Logging::NoLog => Some(false),
            Logging::AuditLog | Logging::NoAuditLog => None,
        }
    }

    /// Whether the match goes to the audit log.
    pub(crate) fn audit_log(self) -> bool {
        matches!(self, Logging::Log | Logging::AuditLog)
    }
}

impl Action for Logging {
    fn name(&self) -> &'static str {
        match self {
            Logging::Log => "log",
            Logging::NoLog => "nolog",
            Logging::AuditLog => "auditlog",
            Logging::NoAuditLog => "noauditlog",
        }
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        if self.audit_log() {
            crate::ms_dbg!(cx, 9, "Saving transaction to logs");
        }
        if let Some(server_log) = self.server_log() {
            cx.set_server_log(server_log);
        }
        cx.set_audit_log(self.audit_log());
    }
}
