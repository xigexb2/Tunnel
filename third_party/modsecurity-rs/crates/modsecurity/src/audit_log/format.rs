//! Rendering of an audit log entry from a transaction: the native format
//! (sections `--<boundary>-A--` ... `Z`), its index line for concurrent
//! logs, and the JSON format.

use crate::audit_log::writer::generate_boundary;
use crate::audit_log::{AuditLog, AuditLogFormat, Parts};
use crate::rules_set::properties::rule_engine_state_string;
use crate::transaction::Transaction;
use crate::utils::json_writer::JsonGen;
use crate::utils::string::{dash_if_empty, to_hex_if_needed};
use crate::utils::system::{iso8601_utc, strftime_local};
use crate::variables::variable_value::VariableValue;

/// The entry of `t` with `parts`, in the format of `audit`
/// (`SecAuditLogFormat`): JSON, or else native with a new boundary.
pub(crate) fn entry(audit: &AuditLog, t: &Transaction<'_>, parts: Parts) -> Vec<u8> {
    match audit.format {
        Some(AuditLogFormat::Json) => json(t, parts),
        _ => {
            // The native format has no place for an encrypted entry: what
            // is to be encrypted is left out.
            let encrypted = audit.encrypted_parts() & parts;
            if !encrypted.is_empty() {
                crate::ms_dbg!(
                    t,
                    1,
                    "Audit log parts {} are left out: SecAuditLogEncryptedParts needs SecAuditLogFormat JSON.",
                    encrypted.letters()
                );
            }
            native(
                t,
                parts - encrypted,
                &format!("-{}--", generate_boundary()),
                audit.prefix.as_deref().unwrap_or_default(),
            )
        }
    }
}

/// The time of the transaction as the native format writes it.
fn timestamp(t: &Transaction<'_>) -> String {
    strftime_local(t.time_stamp, "[%d/%b/%Y:%H:%M:%S %z]")
}

/// The index line of the native audit log format for an entry stored
/// in its own file (`SecAuditLogType Concurrent`).
pub(crate) fn native_index_line(t: &Transaction<'_>, filename: &str, size: usize, md5: &str) -> Vec<u8> {
    // With part B encrypted, what the line takes from the request headers
    // (but the host) and the query string are only in the encrypted entry.
    let b_encrypted = t.rules.properties.audit_log.encrypted_parts().contains(Parts::B);
    // A request header, or `-`.
    let header = |name: &[u8]| {
        let value = t.vars.request_headers.resolve_first(name);
        let logged = value.as_ref().map(|value| t.logged_request_header(name, value));
        dash_if_empty(logged.as_deref()).to_vec()
    };
    let hidden_header = |name: &[u8]| if b_encrypted { b"-".to_vec() } else { header(name) };
    let (host, referer, user_agent) = (header(b"Host"), hidden_header(b"REFERER"), hidden_header(b"User-Agent"));
    let remote_user = if b_encrypted { Vec::new() } else { crate::variables::computed::remote_user_name(t) };
    let uri = t.logged_uri();
    let uri = if b_encrypted { limit_to_path(&uri) } else { &uri[..] };
    let status_and_length = format!("{} {}", t.http.http_code_returned, t.http.response_body.len());
    // The referer is written twice, as the C++ library writes it: tools
    // that read the index count its fields.
    [
        &host[..],
        b" ",
        dash_if_empty(Some(t.http.client_ip_address.as_bytes())),
        b" ",
        dash_if_empty(Some(&remote_user)),
        b" ",
        timestamp(t).as_bytes(),
        b" \"",
        dash_if_empty(Some(t.vars.request_method.value())),
        b" ",
        uri,
        b" HTTP/",
        t.http.http_version.as_bytes(),
        b"\" ",
        status_and_length.as_bytes(),
        b" ",
        &referer,
        b" \"",
        &user_agent,
        b"\" ",
        t.id.as_bytes(),
        b" ",
        &referer,
        b" ",
        filename.as_bytes(),
        b" 0 ",
        size.to_string().as_bytes(),
        b" md5:",
        md5.as_bytes(),
        b"\n",
    ]
    .concat()
}

/// The audit log entry in the native format, with the given parts. Every
/// line starts with `prefix`.
pub(crate) fn native(t: &Transaction<'_>, parts: Parts, trailer: &str, prefix: &str) -> Vec<u8> {
    let mut a: Vec<u8> = Vec::new();
    // A line made of `pieces`.
    let line = |a: &mut Vec<u8>, pieces: &[&[u8]]| {
        a.extend_from_slice(prefix.as_bytes());
        for piece in pieces {
            a.extend_from_slice(piece);
        }
        a.push(b'\n');
    };
    let section = |a: &mut Vec<u8>, letter: &str| {
        line(a, &[format!("--{trailer}-{letter}--").as_bytes()]);
    };
    section(&mut a, "A");
    let connection = format!(
        " {} {} {} {} {}",
        t.id, t.http.client_ip_address, t.http.client_port, t.http.server_ip_address, t.http.server_port
    );
    line(&mut a, &[timestamp(t).as_bytes(), connection.as_bytes()]);

    if parts.contains(Parts::B) {
        section(&mut a, "B");
        let method = dash_if_empty(Some(t.vars.request_method.value()));
        line(&mut a, &[method, b" ", &t.logged_uri(), b" HTTP/", t.http.http_version.as_bytes()]);
        let mut l = Vec::new();
        t.vars.request_headers.resolve(&mut l);
        for h in &l {
            line(&mut a, &[h.key(), b": ", &t.logged_request_header(h.key(), h.value())]);
        }
        line(&mut a, &[]);
    }
    if parts.contains(Parts::C) {
        let body = t.logged_request_body();
        if !body.is_empty() {
            section(&mut a, "C");
            line(&mut a, &[&body]);
            line(&mut a, &[]);
        }
    }
    if parts.contains(Parts::D) {
        section(&mut a, "D");
        line(&mut a, &[]);
        // Reserved (intermediary response headers): a header and no
        // content.
    }
    if parts.contains(Parts::E) && !t.http.response_body.is_empty() {
        let body = to_hex_if_needed(&t.http.response_body, false);
        section(&mut a, "E");
        if !body.is_empty() {
            line(&mut a, &[body.as_bytes()]);
        }
        line(&mut a, &[]);
    }
    if parts.contains(Parts::F) {
        section(&mut a, "F");
        line(&mut a, &[format!("HTTP/{} {}", t.http.http_version, t.http.http_code_returned).as_bytes()]);
        let mut l = Vec::new();
        t.vars.response_headers.resolve(&mut l);
        for h in &l {
            line(&mut a, &[h.key(), b": ", &t.logged_response_header(h.key(), h.value())]);
        }
    }
    line(&mut a, &[]);
    if parts.contains(Parts::G) {
        section(&mut a, "G");
        a.push(b'\n');
        // Reserved (the actual response body): a header and no content.
    }
    if parts.contains(Parts::H) {
        section(&mut a, "H");
        let code = Some(t.http.http_code_returned);
        for m in t.outcome.rule_messages.iter().filter(|m| m.audit_log) {
            line(&mut a, &[m.log(t, code).as_bytes()]);
        }
        line(&mut a, &[]);
    }
    if parts.contains(Parts::I) {
        // The request body without the content of uploaded files. It
        // replaces part C: with both, C has the body and this is a header.
        section(&mut a, "I");
        if !parts.contains(Parts::C) {
            let body = t.logged_compact_request_body();
            if !body.is_empty() {
                line(&mut a, &[&body]);
            }
        }
        line(&mut a, &[]);
    }
    // Parts J (the uploaded files) and K (the rules that matched) are a
    // header and no content: the transaction keeps no record of each
    // uploaded file, nor of the rules that matched without a message.
    if parts.contains(Parts::J) {
        section(&mut a, "J");
        line(&mut a, &[]);
    }
    if parts.contains(Parts::K) {
        section(&mut a, "K");
        line(&mut a, &[]);
    }
    section(&mut a, "Z");
    a.push(b'\n');
    a
}

/// Writes `headers` (names and values as the log writes them, in the
/// order the log writes them) as the `headers` object of the JSON entry,
/// one key for each name, where its first occurrence is: a JSON object
/// with a key twice is refused by many parsers, and the others keep one
/// of the values.
///
/// The values of a name that occurs more than once (in any case) are
/// joined by `, `, which is how RFC 9110 (section 5.3) combines them,
/// under the name as it was first written. `Set-Cookie` is the header
/// that cannot be combined so: when it occurs more than once its value is
/// an array of the values.
fn json_headers(g: &mut JsonGen, headers: Vec<(Vec<u8>, Vec<u8>)>) {
    let mut by_name: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        match by_name.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            Some((_, values)) => values.push(value),
            None => by_name.push((name, vec![value])),
        }
    }
    g.string(b"headers");
    g.map_open();
    for (name, values) in &by_name {
        g.string(name);
        if values.len() > 1 && name.eq_ignore_ascii_case(b"Set-Cookie") {
            g.array_open();
            for value in values {
                g.string(value);
            }
            g.array_close();
        } else {
            g.string(&values.join(&b", "[..]));
        }
    }
    g.map_close();
}

/// The audit log entry in the JSON format, with the given parts.
///
/// With `SecAuditLogEncryptedParts`, the entry as it would be written
/// without encryption is sealed (see `encryption`), and the entry written
/// leaves the encrypted parts out (part H keeps its messages, their request
/// data masked) and has the sealed one in `transaction.encrypted`.
pub(crate) fn json(t: &Transaction<'_>, parts: Parts) -> Vec<u8> {
    let encrypted_parts = t.rules.properties.audit_log.encrypted_parts();
    let encrypted = encrypted_parts & parts;
    // The query string of the URI is of part B, and the URI is written
    // with or without part B: it is hidden with B encrypted, logged or not.
    let hidden = encrypted | (encrypted_parts & Parts::B);
    if encrypted.is_empty() {
        return json_entry(t, parts, hidden, |_| Ok(()));
    }
    if let Some((key, cipher)) = t.rules.properties.audit_log.encryption() {
        let whole = json_entry(t, parts, Parts::empty(), |_| Ok(()));
        let whole = whole.strip_suffix(b"\n").unwrap_or(&whole);
        let mut failed = None;
        let entry = json_entry(t, parts, hidden, |g| {
            g.string(b"encrypted");
            super::encryption::write_sealed_entry(g, key, cipher, encrypted, t.id.as_bytes(), whole)
                .map_err(|error| failed = Some(error))
        });
        // An entry that cannot be sealed is not written in clear.
        if let Some(error) = failed {
            crate::ms_dbg!(t, 1, "Cannot encrypt the audit log entry: {}", error);
            return Vec::new();
        }
        return entry;
    }
    crate::ms_dbg!(
        t,
        1,
        "Audit log parts {} are left out: SecAuditLogEncryptedParts without SecAuditLogEncryptionKey.",
        encrypted.letters()
    );
    json_entry(t, parts, hidden, |_| Ok(()))
}

/// The JSON entry with `parts`, without what `hidden` has (the parts of
/// it that are in `parts`, and with part B the query string of the URI);
/// `end` writes the last keys of `transaction`.
fn json_entry(
    t: &Transaction<'_>,
    parts: Parts,
    hidden: Parts,
    end: impl FnOnce(&mut JsonGen) -> Result<(), ()>,
) -> Vec<u8> {
    let server_id = crate::server_id::server_id();
    let mut g = JsonGen::new();
    let shown = |part: Parts| parts.contains(part) && !hidden.contains(part);

    g.map_open();
    g.string(b"transaction");
    g.map_open();

    // Part: A (header mandatory)
    g.add("client_ip", t.http.client_ip_address.as_bytes());
    // In UTC, in ISO 8601 (C++: `%c`, in local time without the zone).
    g.add("time_stamp", iso8601_utc(t.time_stamp).as_bytes());
    g.add("server_id", server_id.as_bytes());
    g.add_num("client_port", t.http.client_port.into());
    g.add("host_ip", t.http.server_ip_address.as_bytes());
    g.add_num("host_port", t.http.server_port.into());
    g.add("unique_id", t.id.as_bytes());
    g.string(b"is_interrupted");
    g.bool(t.outcome.is_interrupted);

    // request
    g.string(b"request");
    g.map_open();
    g.add("method", dash_if_empty(Some(t.vars.request_method.value())));
    g.add("http_version", t.http.http_version.as_bytes());
    g.add("hostname", t.http.request_host_name.as_bytes());
    // The query string is request data: with part B encrypted, only in
    // the encrypted entry.
    if hidden.contains(Parts::B) {
        g.add("uri", limit_to_path(&t.logged_uri()));
    } else {
        g.add("uri", &t.logged_uri());
    }
    // Part I, the body without the content of uploaded files, replaces
    // part C: with both, the body is the whole one.
    if parts.contains(Parts::C) {
        if shown(Parts::C) {
            g.add("body", to_hex_if_needed(&t.logged_request_body(), false).as_bytes());
        }
    } else if shown(Parts::I) {
        g.add("body", to_hex_if_needed(&t.logged_compact_request_body(), false).as_bytes());
    }
    if shown(Parts::B) {
        let mut l = Vec::new();
        t.vars.request_headers.resolve(&mut l);
        let logged = |h: &VariableValue| {
            let value = t.logged_request_header(h.key(), h.value());
            (to_hex_if_needed(h.key(), false).into_bytes(), to_hex_if_needed(&value, false).into_bytes())
        };
        json_headers(&mut g, l.iter().map(logged).collect());
    }
    g.map_close();

    // response
    g.string(b"response");
    g.map_open();
    if shown(Parts::E) {
        g.add("body", &t.http.response_body);
    }
    g.add_num("http_code", t.http.http_code_returned.into());
    if shown(Parts::F) {
        let mut l = Vec::new();
        t.vars.response_headers.resolve(&mut l);
        let logged = |h: &VariableValue| (h.key().to_vec(), t.logged_response_header(h.key(), h.value()).into_owned());
        json_headers(&mut g, l.iter().map(logged).collect());
    }
    g.map_close();

    // producer
    if parts.contains(Parts::H) {
        g.string(b"producer");
        g.map_open();
        g.add("modsecurity", t.ms.who_am_i().as_bytes());
        g.add("connector", t.ms.connector_information().as_bytes());
        g.add("secrules_engine", rule_engine_state_string(t.rule_engine_state()).as_bytes());
        g.string(b"components");
        g.array_open();
        for a in &t.rules.properties.components {
            g.string(a.as_bytes());
        }
        g.array_close();
        g.map_close();

        // messages
        g.string(b"messages");
        g.array_open();
        for message in t.outcome.rule_messages.iter().filter(|m| m.audit_log) {
            message.write_json(t, &mut g, hidden.contains(Parts::H));
        }
        g.array_close();

        // The rules whose scores were removed (`SecRemoveScoreById`, ...),
        // in the order of their ids, as strings; empty when none was. Not
        // in C++: as the ModSecurity fork that has these directives writes
        // it.
        g.string(b"score_removals");
        g.array_open();
        for id in &t.outcome.removed_scores {
            g.string(id.to_string().as_bytes());
        }
        g.array_close();
    }

    if end(&mut g).is_err() {
        return Vec::new();
    }
    g.map_close();
    g.map_close();
    let mut log = g.into_buf();
    log.push(b'\n');
    log
}

/// The path of a URI: what comes before its query string.
fn limit_to_path(uri: &[u8]) -> &[u8] {
    uri.iter().position(|&b| b == b'?').map_or(uri, |end| &uri[..end])
}
