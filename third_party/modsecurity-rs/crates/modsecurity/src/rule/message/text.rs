//! A rule message as text: the error log line, and the lines of the `H`
//! part of the native audit log. The values the `sanitize*` actions hide
//! are hidden (see `Transaction::logged_text`), and the request data is
//! masked when part H of the audit log is encrypted (its values are then
//! only in the encrypted entry).

use super::{REFERENCE_SHOWN, RuleMessage, Shown};
use crate::transaction::Transaction;
use crate::utils::string::{escape_quotes, limit_to, to_hex_if_needed};

impl RuleMessage<'_> {
    /// The log line of the message. `code` is the status code of a
    /// disruptive message (`Access denied with code 403`); without one the
    /// line says `Access denied`.
    pub fn log(&self, t: &Transaction<'_>, code: Option<u16>) -> String {
        let (mut line, after_code) = self.around_code(t);
        if let (true, Some(code)) = (self.is_disruptive, code) {
            line.push_str(" with code ");
            line.push_str(&code.to_string());
        }
        line.push_str(&after_code);
        line
    }

    /// The log line of the message after `[client <address>] `, in two
    /// parts: the status code of a disruptive message goes between them
    /// (`... Access denied` and ` (phase 1). ...`).
    pub(crate) fn log_around_code(&self, t: &Transaction<'_>) -> (String, String) {
        let (before, after) = self.around_code(t);
        (client(t) + &before, after)
    }

    /// The error log line: the client address, the line of [`Self::log`]
    /// without a status code, and the error log tail (the server address,
    /// the URI and the unique id).
    pub fn error_log(&self, t: &Transaction<'_>) -> String {
        let tail = to_hex_if_needed(&Self::error_log_tail(t), false);
        format!("{}{} {tail}", client(t), self.log(t, None))
    }

    /// The log line in two parts, around the place of the status code. For
    /// a message that does not disrupt the line is their concatenation.
    fn around_code(&self, t: &Transaction<'_>) -> (String, String) {
        let mut after: Vec<u8> = Vec::with_capacity(2048);
        let before = if self.is_disruptive {
            after.extend_from_slice(format!(" (phase {}). ", self.phase_number()).as_bytes());
            "ModSecurity: Access denied"
        } else {
            "ModSecurity: Warning. "
        };
        let shown = self.shown(t, t.rules.properties.audit_log.masks_message_data(), REFERENCE_SHOWN);
        after.extend_from_slice(&shown.matched);
        after.extend_from_slice(&self.details(t, &shown));
        (before.to_string(), to_hex_if_needed(&after, false))
    }

    /// The details of the log line: ` [file "..."] [line "..."] ...`.
    fn details(&self, t: &Transaction<'_>, shown: &Shown<'_>) -> Vec<u8> {
        let r = self.rule;
        let mut msg: Vec<u8> = Vec::new();
        let mut push = |s: &[u8]| msg.extend_from_slice(s);
        push(format!(" [file \"{}\"]", r.file_name()).as_bytes());
        push(format!(" [line \"{}\"]", r.line_number()).as_bytes());
        push(format!(" [id \"{}\"]", r.logged_id()).as_bytes());
        push(format!(" [rev \"{}\"]", to_hex_if_needed(r.metadata().rev.as_bytes(), true)).as_bytes());
        push(b" [msg \"");
        // All of it: the values of its macros come from the request.
        push(&escape_quotes(&shown.message));
        push(b"\"]");
        push(format!(" [data \"{}\"]", to_hex_if_needed(&shown.data, true)).as_bytes());
        // 0 without a severity.
        push(format!(" [severity \"{}\"]", self.severity.unwrap_or(0)).as_bytes());
        push(format!(" [ver \"{}\"]", to_hex_if_needed(r.metadata().ver.as_bytes(), true)).as_bytes());
        push(format!(" [maturity \"{}\"]", r.metadata().maturity).as_bytes());
        push(format!(" [accuracy \"{}\"]", r.metadata().accuracy).as_bytes());
        for a in &self.tags {
            push(format!(" [tag \"{}\"]", to_hex_if_needed(&t.logged_text(a), true)).as_bytes());
        }
        // The host name, the uri and the id can come from the request:
        // their quotes would close the field.
        push(b" [hostname \"");
        push(&escape_quotes(t.http.request_host_name.as_bytes()));
        push(b"\"]");
        push(b" [uri \"");
        push(&escape_quotes(&limit_to(200, &t.http.uri_no_query_string_decoded)));
        push(b"\"]");
        push(b" [unique_id \"");
        push(&escape_quotes(t.id.as_bytes()));
        push(b"\"] [ref \"");
        push(&shown.reference);
        push(b"\"]");
        msg
    }

    /// The tail of an error log line: the server address (as `hostname`),
    /// the uri and the unique id.
    pub(crate) fn error_log_tail(t: &Transaction<'_>) -> Vec<u8> {
        let mut msg: Vec<u8> = Vec::new();
        msg.extend_from_slice(b"[hostname \"");
        msg.extend_from_slice(&escape_quotes(t.http.server_ip_address.as_bytes()));
        msg.extend_from_slice(b"\"] [uri \"");
        msg.extend_from_slice(&escape_quotes(&limit_to(200, &t.http.uri_no_query_string_decoded)));
        msg.extend_from_slice(b"\"] [unique_id \"");
        msg.extend_from_slice(&escape_quotes(t.id.as_bytes()));
        msg.extend_from_slice(b"\"]");
        msg
    }
}

/// How a line that names the client starts.
fn client(t: &Transaction<'_>) -> String {
    to_hex_if_needed(format!("[client {}] ", t.http.client_ip_address).as_bytes(), false)
}
