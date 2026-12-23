//! A rule message as an entry of `messages` in the JSON audit log.

use crate::utils::json_writer::JsonGen;

use super::{REFERENCE_KEPT, RuleMessage};
use crate::transaction::Transaction;
use crate::utils::string::to_hex_if_needed;

impl RuleMessage<'_> {
    /// Writes the message of `t` as a JSON object: `message` and
    /// `details`, the values the `sanitize*` actions hide hidden, and with
    /// `mask` (part H encrypted) the request data masked.
    pub(crate) fn write_json(&self, t: &Transaction<'_>, g: &mut JsonGen, mask: bool) {
        // What the message kept of the reference: the text logs show less.
        let shown = self.shown(t, mask, REFERENCE_KEPT);
        g.map_open();
        g.add("message", &shown.message);
        g.string(b"details");
        g.map_open();
        g.add("match", &shown.matched);
        g.add("reference", &shown.reference);
        g.add("ruleId", self.rule.logged_id().to_string().as_bytes());
        g.add("file", self.rule.file_name.as_bytes());
        g.add("lineNumber", self.rule.line_number.to_string().as_bytes());
        g.add("data", to_hex_if_needed(&shown.data, false).as_bytes());
        // 0 without a severity.
        g.add("severity", self.severity.unwrap_or(0).to_string().as_bytes());
        g.add("ver", self.rule.metadata().ver.as_bytes());
        g.add("rev", self.rule.metadata().rev.as_bytes());
        g.string(b"tags");
        g.array_open();
        for tag in &self.tags {
            g.string(&t.logged_text(tag));
        }
        g.array_close();
        g.add("maturity", self.rule.metadata().maturity.to_string().as_bytes());
        g.add("accuracy", self.rule.metadata().accuracy.to_string().as_bytes());
        g.map_close();
        g.map_close();
    }
}
