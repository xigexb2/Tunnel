//! Requests against an OpenAPI document (`SecOpenApiSpec`): the first byte
//! picks the document (`openapi/v30.yaml` or `openapi/v31.yaml`, the same
//! document in the two dialects), the rest is a request as text: `METHOD
//! URI`, then header lines up to an empty line, then the body.
//!
//! The documents have every parameter location and style, and JSON, form
//! and XML bodies. The rules read every result, so that what the validator
//! reports is turned into variables and log lines too.

use modsecurity::ModSecurity;
use modsecurity::Transaction;
use modsecurity::{Rules, RulesBuilder, ServerLogFormat};

const RULES: &str = "SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 65536
SecRequestBodyNoFilesLimit 65536
SecRule OPENAPI_UNMATCHED|OPENAPI_OPERATION|OPENAPI_ERROR|OPENAPI_ERROR_MSG \"@rx .\" \"id:1,phase:1,pass,log\"
SecRule OPENAPI_VIOLATIONS \"@unconditionalMatch\" \"id:2,phase:1,pass,log,logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'\"
SecRule OPENAPI_VIOLATIONS \"@unconditionalMatch\" \"id:3,phase:2,pass,log,logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}: %{OPENAPI_ERROR_MSG}'\"
";

const DOCUMENTS: [&str; 2] = ["v30.yaml", "v31.yaml"];

thread_local! {
    /// The engine, and a rule set for each document.
    static ENGINE: &'static (ModSecurity, [Rules; 2]) = {
        let mut ms = ModSecurity::new();
        ms.set_server_log_cb(ServerLogFormat::Text, Box::new(|_, _| {}));
        let sets = DOCUMENTS.map(|document| {
            let mut set = RulesBuilder::new();
            let spec = format!("SecOpenApiSpec {}/openapi/{document}\n", env!("CARGO_MANIFEST_DIR"));
            set.load(&format!("{spec}{RULES}")).expect("the fuzz rules load");
            set.build()
        });
        Box::leak(Box::new((ms, sets)))
    };
}

/// `text` up to its first `separator`, and what follows it.
fn split_at_first<'a>(text: &'a [u8], separator: &[u8]) -> (&'a [u8], &'a [u8]) {
    match text.windows(separator.len()).position(|w| w == separator) {
        Some(at) => (&text[..at], &text[at + separator.len()..]),
        None => (text, &[]),
    }
}

/// Runs one input.
pub fn run(data: &[u8]) {
    let [document, request @ ..] = data else { return };
    let (head, body) = split_at_first(request, b"\n\n");
    let mut lines = head.split(|&c| c == b'\n');
    let (method, uri) = split_at_first(lines.next().unwrap_or_default(), b" ");
    ENGINE.with(|engine| {
        let (ms, sets) = *engine;
        let mut t = Transaction::new(ms, &sets[usize::from(*document) % sets.len()], None);
        t.process_connection("10.0.0.7", 12345, "10.0.0.1", 80);
        t.process_uri(uri, method, b"1.1");
        for line in lines {
            let (name, value) = split_at_first(line, b":");
            t.add_request_header(name, value.trim_ascii_start());
        }
        t.process_request_headers();
        let _ = t.intervention();
        t.append_request_body(body);
        t.process_request_body();
        let _ = t.intervention();
        t.process_logging();
    });
}
