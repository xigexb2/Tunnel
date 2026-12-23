//! The request as the connector reports it: the connection, the URI, the
//! headers and the body, each step followed by the rules of its phase.

use std::borrow::Cow;
use std::ops::Range;

use super::arguments::ArgumentOrigin;
use super::{BodyDirection, BodyProcessor, Given, Transaction};
use crate::phases::Phase;
use crate::utils::string::{getline_split, is_space, split};
use modsecurity_codec::url::percent_decoded;

impl Transaction<'_> {
    /// [`Self::process_connection`] with socket addresses. IPv6 addresses
    /// are written without brackets (`::1`), as servers report them.
    pub fn process_connection_addrs(&mut self, client: std::net::SocketAddr, server: std::net::SocketAddr) {
        let (c, s) = (client.ip().to_string(), server.ip().to_string());
        self.process_connection(&c, client.port(), &s, server.port());
    }

    /// Records the client and server addresses and ports and runs the
    /// rules of the connection phase.
    pub fn process_connection(&mut self, client: &str, c_port: u16, server: &str, s_port: u16) {
        self.http.client_ip_address = client.to_string();
        self.http.server_ip_address = server.to_string();
        if self.http.request_host_name.is_empty() {
            self.http.request_host_name = server.to_string();
        }
        self.http.client_port = c_port;
        self.http.server_port = s_port;
        crate::ms_dbg!(self, 4, "Transaction context created.");
        crate::ms_dbg!(self, 4, "Starting phase CONNECTION. (SecRules 0)");

        let off = self.vars.offset;
        self.vars.remote_host.set(self.http.client_ip_address.as_bytes(), off);
        self.vars.unique_id.set(self.id.as_bytes(), off);
        self.vars.remote_addr.set(self.http.client_ip_address.as_bytes(), off);
        self.vars.server_addr.set(self.http.server_ip_address.as_bytes(), off);
        self.vars.server_port.set(self.http.server_port.to_string().as_bytes(), off);
        self.vars.remote_port.set(self.http.client_port.to_string().as_bytes(), off);
        if !self.phase_runs() {
            return;
        }
        self.evaluate_phase(Phase::Connection);
    }

    /// Records the request line (URI, method, HTTP version) and fills the
    /// URI variables and the query string arguments. No rules run here.
    pub fn process_uri(&mut self, uri: &[u8], method: &[u8], http_version: &[u8]) {
        crate::ms_dbg!(self, 4, "Starting phase URI. (SecRules 0 + 1/2)");
        self.http.http_version = String::from_utf8_lossy(http_version).into_owned();
        self.http.uri = uri.to_vec();

        // The request line is what the request starts with: at offset 0.
        let uri_at = method.len() + 1;
        let protocol_at = uri_at + uri.len() + 1;
        let request_line = [method, b" ", uri, b" HTTP/", http_version].concat();
        self.vars.request_method.set(method, 0);
        self.vars.request_line.set(&request_line, 0);
        self.vars.request_protocol.set(&request_line[protocol_at..], protocol_at);
        self.vars.request_uri_raw.set(uri, uri_at);
        self.vars.offset = request_line.len();

        // The rules get the target in origin form, the path and the query
        // that a server serves. What another form has before them stays in
        // `REQUEST_URI_RAW` and `REQUEST_LINE`, and so does a fragment
        // (and in `http.uri`).
        let target = uri.split(|&c| c == b'#').next().unwrap_or_default();
        let origin = OriginForm::of(target, method);
        let (sent, at) = (origin.sent, uri_at + origin.at);
        let path_len = sent.iter().position(|&c| c == b'?').unwrap_or(sent.len());

        // A decoded value has the place and the length of what was decoded,
        // and a path that was not sent has no length.
        let path = match origin.implied_path {
            Some(implied) => implied.to_vec(),
            None => percent_decoded(&sent[..path_len]),
        };
        self.vars.path_info.set_with_len(&path, at, path_len);
        self.vars.request_filename.set_with_len(&path, at, path_len);
        if let Some(separator) = path.iter().rposition(|&c| c == b'/' || c == b'\\')
            && path.len() > separator + 1
        {
            self.vars.request_basename.set(&path[separator + 1..], at + separator + 1);
        }
        self.http.uri_no_query_string_decoded = path;

        let mut decoded = percent_decoded(sent);
        decoded.splice(0..0, origin.implied_path.unwrap_or_default().iter().copied());
        self.vars.request_uri.set_with_len(&decoded, at, sent.len());

        if let Some(query) = sent.get(path_len + 1..) {
            self.vars.query_string.set(query, at + path_len + 1);
        }
        // Without a query string, QUERY_STRING keeps what an earlier URI of
        // the transaction set, and its arguments are added again.
        let query = self.vars.query_string.value().to_vec();
        if !query.is_empty() {
            let query_at = self.vars.query_string.offset();
            self.extract_arguments(ArgumentOrigin::Get, &query, query_at);
        }

        self.vars.offset += 1;
    }

    /// Phase 1: runs the request headers rules.
    pub fn process_request_headers(&mut self) {
        crate::ms_dbg!(self, 4, "Starting phase REQUEST_HEADERS.  (SecRules 1)");
        if !self.phase_runs() {
            return;
        }
        self.validate_openapi_parameters();
        self.evaluate_phase(Phase::RequestHeaders);
    }

    /// Adds a request header: `REQUEST_HEADERS` and what is read from the
    /// headers (`AUTH_TYPE`, the cookies, the body processor of the
    /// `Content-Type`, `SERVER_NAME`).
    ///
    /// The blanks (SP, HTAB) around `value` are not part of the value of a
    /// field (RFC 9110, section 5.5), whether the server left them out or
    /// not: the rules and everything read from the header get the value
    /// without them, as the application does. The offsets count the header
    /// as it was given.
    pub fn add_request_header(&mut self, key: &[u8], value: &[u8]) {
        let given = value.len();
        let (blanks, value) = field_value(value);
        let off = self.vars.offset;
        self.vars.request_headers_names.set(key, key, off);
        let off = off + key.len() + 2 + blanks;
        self.vars.request_headers.set(key, value, off);

        let is = |name: &[u8]| key.eq_ignore_ascii_case(name);
        if is(b"authorization") {
            let ty = split(value, b' ').next().unwrap_or_default();
            self.vars.auth_type.set(ty, off);
        }

        if is(b"cookie") {
            for (name, val) in cookies(value) {
                let ckey = &value[name.clone()];
                self.vars.request_cookies_names.set(ckey, ckey, off + name.start);
                self.vars.request_cookies.set(ckey, &value[val.clone()], off + val.start);
            }
        }

        if is(b"content-type")
            && let Some(processor) = BodyProcessor::from_content_type(value)
        {
            self.body.from_content_type = Some(processor);
            self.vars.reqbody_processor.set(processor.name().as_bytes(), off);
        }

        if is(b"host") {
            self.vars.server_name.set(&server_name(value), off);
        }
        self.vars.offset = off + (given - blanks) + 1;
    }

    /// Sets `SERVER_NAME` to `host`, the host the server chose its virtual
    /// server by, for a server that knows it. It is not always the `Host`
    /// header: a request line with an absolute URI (`GET http://host/
    /// HTTP/1.1`) names the host, and the server ignores the header (RFC
    /// 9112, section 3.2.2). To be called after the request headers were
    /// added; the place of the value in the request stays the one of the
    /// `Host` header.
    pub fn set_server_name(&mut self, host: &[u8]) {
        let offset = self.vars.server_name.offset();
        self.vars.server_name.set(&server_name(host), offset);
    }

    /// Phase 2: parses the request body with its body processor and runs
    /// the request body rules. Without access to the body
    /// (`SecRequestBodyAccess Off`) the rules of the phase still run, on
    /// everything but the body: it is not parsed, and the audit log does
    /// not write it.
    pub fn process_request_body(&mut self) {
        crate::ms_dbg!(self, 4, "Starting phase REQUEST_BODY. (SecRules 2)");

        if !self.phase_runs() {
            return;
        }

        if self.vars.inbound_data_error.value().is_empty() {
            self.vars.inbound_data_error.set_flag(false, 0);
        }

        if self.request_body_access() {
            self.parse_request_body();
            self.set_full_request();
            self.set_request_body_variables();
            self.validate_openapi_body();
            self.body.given_to_rules = Given::Yes;
        } else {
            // No body, so no error in it: the rules that ask
            // (`REQBODY_ERROR "!@eq 0"`) get an answer.
            let off = self.vars.offset;
            self.vars.reqbody_error.set_flag(false, off);
            self.vars.reqbody_processor_error.set_flag(false, off);
            self.set_full_request();
            self.body.given_to_rules = Given::No;
        }

        self.evaluate_phase(Phase::RequestBody);
    }

    /// [`Self::append_request_body`] with the content of a file.
    ///
    /// With a `SecRequestBodyLimit`, at most one byte more than the limit is
    /// read: that byte tells [`Self::append_request_body`] that the body is
    /// over the limit, and the rest is cut off or rejected anyway.
    pub fn request_body_from_file(&mut self, path: &str) -> std::io::Result<bool> {
        use std::io::Read;
        if !self.rules_run() || !self.has_request_body_access() {
            crate::ms_dbg!(
                self,
                4,
                "Not loading request body from file. Rule engine or request body access is disabled."
            );
            return Ok(true);
        }
        let limit = self.body_limit(BodyDirection::Request);
        let read = || -> std::io::Result<(u64, Vec<u8>)> {
            let file = std::fs::File::open(path)?;
            let size = file.metadata()?.len();
            let max = if limit > 0 { limit.saturating_add(1) } else { u64::MAX };
            let mut s = Vec::with_capacity(usize::try_from(size.min(max)).unwrap_or(0));
            file.take(max).read_to_end(&mut s)?;
            Ok((size, s))
        };
        let (size, s) = read().inspect_err(|_| {
            crate::ms_dbg!(self, 3, "Failed to open request body at: {}", path);
        })?;
        crate::ms_dbg!(self, 9, "Adding request body: {} bytes. Limit set to: {}", size, limit);
        Ok(self.append_request_body(&s))
    }

    /// Adds `buf` to the request body, within `SecRequestBodyLimit`.
    /// Returns `false` when the body limit was hit and only a part was kept
    /// (`SecRequestBodyLimitAction ProcessPartial`); see
    /// `append_body` for the limit actions.
    ///
    /// A body no rule will be given is not kept, and has no limit: with
    /// the rule engine off, or without access to the request body
    /// (`SecRequestBodyAccess Off`, `ctl:requestBodyAccess=Off`).
    pub fn append_request_body(&mut self, buf: &[u8]) -> bool {
        if !self.rules_run() {
            crate::ms_dbg!(self, 4, "Not appending request body. Rule engine disabled.");
            return true;
        }
        if !self.has_request_body_access() {
            crate::ms_dbg!(self, 4, "Not appending request body. Request body access is disabled.");
            return true;
        }
        crate::ms_dbg!(
            self,
            9,
            "Appending request body: {} bytes. Limit set to: {}",
            buf.len(),
            self.body_limit(BodyDirection::Request)
        );
        self.append_body(BodyDirection::Request, buf)
    }

    /// Whether the request body went past `SecRequestBodyLimit`: no more
    /// of it is kept for the rules.
    pub(crate) fn request_body_limit_reached(&self) -> bool {
        self.body.request_over_limit
    }

    /// The length of the request body kept so far.
    pub fn request_body_length(&self) -> usize {
        self.http.request_body.len()
    }

    /// Sets the host name the logs report (ignored when empty).
    pub fn set_request_host_name(&mut self, hostname: &str) {
        if !hostname.is_empty() {
            self.http.request_host_name = hostname.to_string();
        }
    }

    /// Sets `TX:key` to `value`, as `setvar:tx.key=value` sets it: the
    /// connector gives the rules a value the request alone does not have
    /// (nginx's `modsecurity_tx_var`, a TLS fingerprint for instance). Keys
    /// ignore case, as those of `TX` do. Set before
    /// [`Self::process_request_headers`], the value is there for the rules
    /// of every phase.
    pub fn set_tx_var(&mut self, key: &[u8], value: &[u8]) {
        crate::ms_dbg!(
            self,
            8,
            "Saving variable: TX:{} with value: {}",
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
        self.collections.tx.set(key, value);
    }

    /// The value of `TX:key` so far (keys ignore case), for the connector
    /// to give to the server: nginx's `$modsecurity_tx_<key>`, a score the
    /// rules computed for the access log, for instance.
    pub fn tx_var(&self, key: &[u8]) -> Option<&[u8]> {
        self.collections.tx.get(key)
    }
}

/// The value of a header field without the blanks (SP, HTAB) around it,
/// and how many of them were before it.
fn field_value(given: &[u8]) -> (usize, &[u8]) {
    let blank = |c: &u8| matches!(c, b' ' | b'\t');
    let start = given.iter().position(|c| !blank(c)).unwrap_or(given.len());
    let end = given.iter().rposition(|c| !blank(c)).map_or(start, |last| last + 1);
    (start, &given[start..end])
}

/// The host of a `Host` header as a server compares it when it chooses the
/// virtual host: without the port, in lower case and without the dot that
/// can end a name (`Example.COM.:8080` is `example.com`). An IPv6 literal
/// keeps its brackets, which is how its colons are told from the one of
/// the port.
fn server_name(host: &[u8]) -> Cow<'_, [u8]> {
    let end = match host.first() {
        Some(b'[') => host.iter().position(|&c| c == b']').map_or(host.len(), |bracket| bracket + 1),
        _ => host.iter().position(|&c| c == b':').unwrap_or(host.len()),
    };
    let mut name = &host[..end];
    while let [rest @ .., b'.'] = name {
        name = rest;
    }
    if name.iter().any(u8::is_ascii_uppercase) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) }
}

/// A request target in origin form: its path and its query (RFC 9112,
/// section 3.2.1), which is what a server serves and what the rules on a
/// path are written for. A target in another form is read as servers read
/// it:
///
/// - `scheme://authority/path?query` (the absolute form) is its path and
///   query. Without a path it asks for `/` (RFC 9110, section 4.2.3), or
///   with `OPTIONS` for `*`, the server itself: `http://host?a=b` is
///   `/?a=b`.
/// - `scheme:/path`, `scheme:?query` and `scheme:` are what follows the
///   `:`, as Apache httpd serves them (`http:/admin` is `/admin`). There is
///   no authority, so nothing stands for a path that is not there.
/// - Anything else is kept as sent: `/path`, `*`, `host:443`, `?query`,
///   `http:admin`, and a scheme that is not one (RFC 3986, section 3.1:
///   a letter, then letters, digits, `+`, `-` and `.`).
struct OriginForm<'t> {
    /// Where the path and the query start in the target.
    at: usize,
    /// The path and the query, as sent.
    sent: &'t [u8],
    /// The path of an absolute form that has none: `/` or `*`.
    implied_path: Option<&'static [u8]>,
}

impl<'t> OriginForm<'t> {
    /// Reads `target`, a request target without its fragment.
    fn of(target: &'t [u8], method: &[u8]) -> Self {
        let as_sent = OriginForm { at: 0, sent: target, implied_path: None };
        if !target.first().is_some_and(u8::is_ascii_alphabetic) {
            return as_sent;
        }
        let scheme = target.iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')).count();
        let Some(rest) = target[scheme..].strip_prefix(b":") else {
            return as_sent;
        };
        if let Some(authority) = rest.strip_prefix(b"//") {
            let len = authority.iter().position(|&c| matches!(c, b'/' | b'?')).unwrap_or(authority.len());
            let sent = &authority[len..];
            let root: &[u8] = if method == b"OPTIONS" { b"*" } else { b"/" };
            let implied_path = matches!(sent.first(), None | Some(b'?')).then_some(root);
            OriginForm { at: scheme + 3 + len, sent, implied_path }
        } else if matches!(rest.first(), None | Some(b'/' | b'?')) {
            OriginForm { at: scheme + 1, sent: rest, implied_path: None }
        } else {
            as_sent
        }
    }
}

/// The cookies of a `Cookie` header: where the name and the value of each
/// are in it. The header is split at `;`; whitespace before a name and
/// after the last cookie is dropped, and a piece without `=` is a name
/// with an empty value (at the end of the name). A piece with a `=` and
/// nothing before it is a cookie with an empty name: its value is sent to
/// the application like any other. A piece with neither is skipped. Both
/// `REQUEST_COOKIES` and the audit log's hiding of cookie values read the
/// header with it.
pub(super) fn cookies(header: &[u8]) -> impl Iterator<Item = (Range<usize>, Range<usize>)> + '_ {
    let mut pieces = getline_split(header, b';').peekable();
    let mut start = 0;
    std::iter::from_fn(move || {
        loop {
            let piece = pieces.next()?;
            let at = start;
            start += piece.len() + 1;
            let len = if pieces.peek().is_none() {
                piece.iter().rposition(|&ch| !is_space(ch)).map_or(0, |p| p + 1)
            } else {
                piece.len()
            };
            let piece = &piece[..len];
            let equals = piece.iter().position(|&c| c == b'=');
            let (name, value) = match equals {
                None => (0..len, len..len),
                Some(p) => (0..p, p + 1..len),
            };
            let blanks = piece[name.clone()].iter().take_while(|&&ch| is_space(ch)).count();
            if equals.is_some() || name.len() > blanks {
                return Some((at + blanks..at + name.end, at + value.start..at + value.end));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use crate::{ModSecurity, RulesBuilder, Transaction};

    /// The rules that matched a request from 1.2.3.4, and the status it was
    /// denied with, under `SecRuleEngine <engine>`: rule 1 is a rule of
    /// phase 0 with `actions`, and rule 2 denies in phase 1.
    fn run_phase_0(engine: &str, actions: &str) -> (Vec<crate::rule::Id>, Option<u16>) {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(&format!(
                "SecRuleEngine {engine}\n\
                 SecRule REMOTE_ADDR \"@ipMatch 1.2.3.4\" \"id:1,phase:0,log,{actions}\"\n\
                 SecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,log,deny,status:403\"\n"
            ))
            .unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
        assert_eq!(t.vars.remote_addr.value(), b"1.2.3.4", "{engine}");
        // As a connector does: a denied connection goes no further.
        let mut denied = t.intervention();
        if denied.is_none() {
            t.process_uri(b"/", b"GET", b"1.1");
            t.process_request_headers();
            denied = t.intervention();
        }
        (t.rule_messages().iter().filter_map(|m| m.rule_id()).collect(), denied.map(|it| it.status))
    }

    /// With the engine off no rule runs, the ones of phase 0 included: in
    /// C++ rule 1 was logged, and could turn the engine on.
    #[test]
    fn the_engine_off_skips_phase_0() {
        for actions in ["deny,status:401", "pass,ctl:ruleEngine=On"] {
            assert_eq!(run_phase_0("Off", actions), (vec![], None), "{actions}");
        }
        assert_eq!(run_phase_0("On", "deny,status:401"), (vec![1], Some(401)));
        assert_eq!(run_phase_0("DetectionOnly", "deny,status:401"), (vec![1, 2], None));
        // A rule of phase 0 can still turn the engine off, or fully on.
        assert_eq!(run_phase_0("On", "pass,ctl:ruleEngine=Off"), (vec![1], None));
        assert_eq!(run_phase_0("DetectionOnly", "pass,ctl:ruleEngine=On"), (vec![1, 2], Some(403)));
    }

    /// The cookies of a `Cookie` header as `REQUEST_COOKIES` and
    /// `REQUEST_COOKIES_NAMES` have them: (name, value, where the name is,
    /// where the value is), counted from the start of the header's value
    /// as it is given (with the blanks before it).
    fn cookies(header: &str) -> Vec<(String, String, usize, usize)> {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_request_header(b"Cookie", header.as_bytes());
        let (mut names, mut values) = (Vec::new(), Vec::new());
        t.vars.request_cookies_names.resolve(&mut names);
        t.vars.request_cookies.resolve(&mut values);
        // The header is the first thing of the request.
        let base = "Cookie: ".len();
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        names
            .iter()
            .zip(&values)
            .map(|(n, v)| {
                let (at_name, at_value) = (n.origin()[0].offset - base, v.origin()[0].offset - base);
                assert!(header.as_bytes()[at_name..].starts_with(n.value()), "{header:?}");
                assert!(header.as_bytes()[at_value..].starts_with(v.value()), "{header:?}");
                (text(v.key()), text(v.value()), at_name, at_value)
            })
            .collect()
    }

    /// The request line is at offset 0 also when it is given after a
    /// header, or again. Before, some of its variables were placed after
    /// what the transaction had, and others (`QUERY_STRING`, `REQUEST_URI`)
    /// at the start.
    #[test]
    fn the_request_line_is_at_the_start() {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_request_header(b"Host", b"example.com");
        for _ in 0..2 {
            t.process_uri(b"/a/b?c=d", b"GET", b"1.1");
            let v = &t.vars;
            assert_eq!((v.request_method.offset(), v.request_line.offset()), (0, 0));
            assert_eq!((v.request_uri.offset(), v.request_uri_raw.offset()), (4, 4));
            assert_eq!((v.path_info.offset(), v.request_filename.offset()), (4, 4));
            assert_eq!((v.request_basename.offset(), v.query_string.offset()), (7, 9));
            assert_eq!(v.request_protocol.offset(), 13);
        }
    }

    /// A request target as the rules get it: where its path and query
    /// start, the two as sent, and the path that stands for a missing one.
    fn origin(method: &str, target: &str) -> (usize, String, Option<&'static str>) {
        let form = super::OriginForm::of(target.as_bytes(), method.as_bytes());
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        assert_eq!(&target.as_bytes()[form.at..], form.sent, "{target}");
        (form.at, text(form.sent), form.implied_path.map(|p| std::str::from_utf8(p).unwrap()))
    }

    /// The path and the query of a target in absolute form are found as a
    /// server finds them. Before, the path started at the first `/` after
    /// `://`, wherever it was (in the query of `http://host?x=/index.php`,
    /// which asks for `/`), and only `REQUEST_URI` left the scheme and the
    /// host out: `REQUEST_FILENAME` of `http://host/admin` was all of it.
    #[test]
    fn the_origin_form_of_a_request_target() {
        // The absolute form: after the authority.
        assert_eq!(origin("GET", "http://www.example.org/%61dmin/users?x=1"), (22, "/%61dmin/users?x=1".into(), None));
        assert_eq!(origin("GET", "https://user@www.example.org:8443/a/b.php"), (33, "/a/b.php".into(), None));
        assert_eq!(origin("GET", "HTTP://[::1]:8080/x/y?q=1"), (17, "/x/y?q=1".into(), None));
        assert_eq!(origin("GET", "svn+ssh://host/x"), (14, "/x".into(), None));
        assert_eq!(origin("GET", "h2c://host/x"), (10, "/x".into(), None));
        assert_eq!(origin("GET", "http:///admin"), (7, "/admin".into(), None));
        // Without a path: `/`, or `*` for OPTIONS. A `/` of the query is
        // not a path.
        assert_eq!(origin("GET", "http://www.example.org?x=/index.php"), (22, "?x=/index.php".into(), Some("/")));
        assert_eq!(origin("GET", "http://www.example.org"), (22, "".into(), Some("/")));
        assert_eq!(origin("OPTIONS", "http://www.example.org?a=b"), (22, "?a=b".into(), Some("*")));
        assert_eq!(origin("OPTIONS", "http://www.example.org"), (22, "".into(), Some("*")));
        assert_eq!(origin("OPTIONS", "http://www.example.org/"), (22, "/".into(), None));
        assert_eq!(origin("options", "http://www.example.org"), (22, "".into(), Some("/")));

        // A scheme and no authority: what follows the colon, and no path
        // where there is none.
        assert_eq!(origin("GET", "http:/admin/users"), (5, "/admin/users".into(), None));
        assert_eq!(origin("GET", "HTTPS:/admin?x=/y"), (6, "/admin?x=/y".into(), None));
        assert_eq!(origin("GET", "foo:/admin"), (4, "/admin".into(), None));
        assert_eq!(origin("GET", "http:?a=b"), (5, "?a=b".into(), None));
        assert_eq!(origin("GET", "http:"), (5, "".into(), None));
        assert_eq!(origin("OPTIONS", "a:"), (2, "".into(), None));

        // As sent: the origin form itself, the other forms of RFC 9112,
        // and what only looks like a scheme.
        for (method, target) in [
            ("GET", "/redirect?u=http://www.example.org/admin"),
            ("GET", "//www.example.org/admin"),
            ("GET", "/"),
            ("GET", ""),
            ("OPTIONS", "*"),
            ("CONNECT", "www.example.org:443"),
            ("GET", "?x=a://b/index.php"),
            ("OPTIONS", "?a=b"),
            ("GET", "http:admin"),
            ("GET", "1http://www.example.org/admin"),
            ("GET", "ht_tp://www.example.org/admin"),
            ("GET", "://www.example.org/admin"),
            ("GET", "http%3A//www.example.org/admin"),
            ("GET", "index.php?u=http://www.example.org/admin"),
        ] {
            assert_eq!(origin(method, target), (0, target.to_string(), None), "{method} {target}");
        }
    }

    /// The variables of the URI, each with its value and its origin (the
    /// place and the length of what it was read from).
    fn uri_variables(method: &str, uri: &str) -> Vec<(&'static str, String, usize, usize)> {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(uri.as_bytes(), method.as_bytes(), b"1.1");
        let v = &t.vars;
        [
            ("uri", &v.request_uri),
            ("raw", &v.request_uri_raw),
            ("filename", &v.request_filename),
            ("path_info", &v.path_info),
            ("basename", &v.request_basename),
            ("query", &v.query_string),
        ]
        .into_iter()
        .map(|(name, variable)| {
            let mut values = Vec::new();
            variable.evaluate_into(&mut values);
            let origin = values[0].origin().first().copied().unwrap_or_default();
            (name, String::from_utf8(variable.value().to_vec()).unwrap(), origin.offset, origin.length)
        })
        .collect()
    }

    /// The rules get the origin form of the target, decoded, at its place
    /// in the request line; `REQUEST_URI_RAW` is the target as sent, and
    /// `REQUEST_LINE` has it too.
    #[test]
    fn the_uri_variables_are_of_the_origin_form() {
        let s = |v: &str| v.to_string();
        assert_eq!(
            uri_variables("GET", "http://www.example.org/%61dmin/users?x=1#f"),
            [
                ("uri", s("/admin/users?x=1"), 26, 18),
                ("raw", s("http://www.example.org/%61dmin/users?x=1#f"), 4, 42),
                ("filename", s("/admin/users"), 26, 14),
                ("path_info", s("/admin/users"), 26, 14),
                ("basename", s("users"), 33, 5),
                ("query", s("x=1"), 41, 3),
            ]
        );
        // A path that was not sent has its place and no length.
        assert_eq!(
            uri_variables("OPTIONS", "http://h?x=/a"),
            [
                ("uri", s("*?x=/a"), 16, 5),
                ("raw", s("http://h?x=/a"), 8, 13),
                ("filename", s("*"), 16, 0),
                ("path_info", s("*"), 16, 0),
                ("basename", s(""), 0, 0),
                ("query", s("x=/a"), 17, 4),
            ]
        );
        assert_eq!(
            uri_variables("GET", "http://h"),
            [
                ("uri", s("/"), 12, 0),
                ("raw", s("http://h"), 4, 8),
                ("filename", s("/"), 12, 0),
                ("path_info", s("/"), 12, 0),
                ("basename", s(""), 0, 0),
                ("query", s(""), 0, 0),
            ]
        );
        // Nothing stands for the path of a target that is only a query.
        assert_eq!(
            uri_variables("GET", "http:?a=b"),
            [
                ("uri", s("?a=b"), 9, 4),
                ("raw", s("http:?a=b"), 4, 9),
                ("filename", s(""), 9, 0),
                ("path_info", s(""), 9, 0),
                ("basename", s(""), 0, 0),
                ("query", s("a=b"), 10, 3),
            ]
        );
        // The path is found before it is decoded.
        let encoded = uri_variables("GET", "http://h/%2F%2Fevil/a%3Fb?c");
        assert_eq!(encoded[0], ("uri", s("///evil/a?b?c"), 12, 19));
        assert_eq!(encoded[2], ("filename", s("///evil/a?b"), 12, 17));
        assert_eq!(encoded[5], ("query", s("c"), 30, 1));
    }

    /// `FULL_REQUEST` is the request line, an empty line, the headers, an
    /// empty line and the body, and `FULL_REQUEST_LENGTH` its length.
    /// Before, it started with the headers (and had two empty lines after
    /// them), so a rule on it did not see the URI, and it was empty
    /// without access to the request body.
    #[test]
    fn full_request_starts_with_the_request_line() {
        let ms = ModSecurity::new();
        for (access, body) in [("On", "b=1"), ("Off", "")] {
            let mut rules = RulesBuilder::new();
            rules.load(&format!("SecRuleEngine On\nSecRequestBodyAccess {access}\n")).unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/index.php?a=1#f", b"POST", b"1.1");
            t.add_request_header(b"Host", b"localhost");
            t.add_request_header(b"Content-Type", b"\tapplication/x-www-form-urlencoded");
            t.process_request_headers();
            // It is the request of phase 2.
            assert_eq!(t.vars.full_request.value(), b"", "{access}");
            t.append_request_body(b"b=1");
            t.process_request_body();
            let expected = format!(
                "POST /index.php?a=1#f HTTP/1.1\n\n\
                 Host: localhost\n\
                 Content-Type: application/x-www-form-urlencoded\n\n\
                 {body}"
            );
            assert_eq!(String::from_utf8_lossy(t.vars.full_request.value()), expected, "{access}");
            assert_eq!(t.vars.full_request_length.value(), expected.len().to_string().as_bytes(), "{access}");
        }

        // Without headers and without a body.
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.process_request_body();
        assert_eq!(t.vars.full_request.value(), b"GET / HTTP/1.1\n\n\n");
        assert_eq!(t.vars.full_request_length.value(), b"17");
    }

    /// The request headers named `name`, as `REQUEST_HEADERS` has them:
    /// (value, where it is in the request).
    fn headers(t: &Transaction<'_>, name: &str) -> Vec<(String, usize)> {
        let mut found = Vec::new();
        t.vars.request_headers.resolve_key(name.as_bytes(), &mut found);
        found.iter().map(|h| (String::from_utf8(h.value().to_vec()).unwrap(), h.origin()[0].offset)).collect()
    }

    /// The value of a header is without the spaces and tabs around it, and
    /// so is what is read from it. Before, the value was as the connector
    /// gave it: a tab before `application/x-www-form-urlencoded` left the
    /// body without a processor.
    #[test]
    fn a_header_value_is_without_the_blanks_around_it() {
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        // The request so far: `X-A: ` is at 0, its value of 9 bytes at 5,
        // and the next header starts after the line feed.
        t.add_request_header(b"X-A", b"\t value \t");
        t.add_request_header(b"X-B", b"a \t b");
        assert_eq!(headers(&t, "X-A"), [("value".to_string(), 7)]);
        assert_eq!(headers(&t, "X-B"), [("a \t b".to_string(), 20)]);

        // Blanks only: an empty value. Other white space is part of it.
        t.add_request_header(b"X-C", b" \t ");
        t.add_request_header(b"X-D", b"\x0b\x0c x\r\n");
        assert_eq!(headers(&t, "X-C")[0].0, "");
        assert_eq!(headers(&t, "X-D")[0].0, "\x0b\x0c x\r\n");

        // What is read from a header.
        t.add_request_header(b"Authorization", b" \tBasic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\t");
        t.add_request_header(b"Content-Type", b"\tapplication/x-www-form-urlencoded ");
        t.add_request_header(b"Cookie", b" a=1; b=2 \t");
        t.add_request_header(b"Host", b"\texample.com:8080 ");
        assert_eq!(t.vars.auth_type.value(), b"Basic");
        assert_eq!(crate::variables::computed::remote_user_name(&t), b"Aladdin");
        assert_eq!(t.vars.reqbody_processor.value(), b"URLENCODED");
        assert_eq!(t.vars.request_cookies.resolve_first(b"b").as_deref(), Some(&b"2"[..]));
        assert_eq!(t.vars.server_name.value(), b"example.com");
    }

    /// A server that serves the host of the request line says so.
    #[test]
    fn the_server_names_the_host_it_serves() {
        let ms = crate::ModSecurity::new();
        let rules = crate::RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_request_header(b"Host", b"public.test");
        let at = t.vars.server_name.offset();
        t.set_server_name(b"Admin.Test:8080");
        assert_eq!((t.vars.server_name.value(), t.vars.server_name.offset()), (&b"admin.test"[..], at));
        assert_eq!(t.vars.request_headers.resolve_first(b"host").as_deref(), Some(&b"public.test"[..]));
    }

    /// `SERVER_NAME` is the host as the server reads it: `Admin.Example.COM.`
    /// is the virtual host `admin.example.com`. Before, it was the header
    /// up to its first `:` as written, so a rule on the name of a host did
    /// not match it in another case or with a dot, and an IPv6 literal
    /// was cut at its first colon (`[2001`).
    #[test]
    fn server_name_is_the_host_as_the_server_reads_it() {
        let name = |host: &str| String::from_utf8(super::server_name(host.as_bytes()).into_owned()).unwrap();
        assert_eq!(name("admin.example.com"), "admin.example.com");
        assert_eq!(name("ADMIN.Example.com"), "admin.example.com");
        assert_eq!(name("Admin.Example.com:443"), "admin.example.com");
        assert_eq!(name("admin.example.com."), "admin.example.com");
        assert_eq!(name("admin.example.com..:8080"), "admin.example.com");
        assert_eq!(name("192.0.2.10:8080"), "192.0.2.10");
        assert_eq!(name("[2001:DB8::1]:8080"), "[2001:db8::1]");
        assert_eq!(name("[2001:db8::1]"), "[2001:db8::1]");
        // Without its closing bracket, all of it.
        assert_eq!(name("[2001:DB8::1"), "[2001:db8::1");
        assert_eq!(name(""), "");
        assert_eq!(name(":80"), "");
        assert_eq!(name("."), "");
        // Only ASCII letters have another case for a server.
        assert_eq!(name("\u{c9}.example"), "\u{c9}.example");

        // The origin is the place of the header's value.
        let ms = ModSecurity::new();
        let rules = RulesBuilder::new().build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_request_header(b"Host", b" WWW.Example.com.:8080");
        assert_eq!((t.vars.server_name.value(), t.vars.server_name.offset()), (&b"www.example.com"[..], 7));
    }

    /// Each cookie is found where it is in the header. Before, the cookies
    /// after one without `=` were placed one byte too far, and so were
    /// those after a piece of whitespace only (by the length of its
    /// whitespace), and the empty value of a cookie without `=` was
    /// placed one byte after its name.
    #[test]
    fn cookies_are_found_where_they_are() {
        let s = |n: &str, v: &str, a: usize, b: usize| (n.to_string(), v.to_string(), a, b);
        assert_eq!(cookies("a=1;b=2"), [s("a", "1", 0, 2), s("b", "2", 4, 6)]);
        assert_eq!(cookies("foo; bar=1"), [s("foo", "", 0, 3), s("bar", "1", 5, 9)]);
        assert_eq!(cookies(" ; a=b"), [s("a", "b", 3, 5)]);
        assert_eq!(cookies(" c ;d=4 "), [s("c ", "", 1, 3), s("d", "4", 4, 6)]);
        assert_eq!(cookies(";;e=5;"), [s("e", "5", 2, 4)]);
    }

    /// A cookie with an empty name is a cookie: `=x` and `  =x` have the
    /// value `x`, which the application receives. Before, the piece was
    /// skipped, and no rule on `REQUEST_COOKIES` saw the value. A piece
    /// with no name and no `=` is still nothing.
    #[test]
    fn a_cookie_with_an_empty_name_is_kept() {
        let s = |n: &str, v: &str, a: usize, b: usize| (n.to_string(), v.to_string(), a, b);
        assert_eq!(cookies("lang=en; =x"), [s("lang", "en", 0, 5), s("", "x", 9, 10)]);
        assert_eq!(cookies("lang=en;   =x"), [s("lang", "en", 0, 5), s("", "x", 11, 12)]);
        assert_eq!(cookies("=a=b;="), [s("", "a=b", 0, 1), s("", "", 5, 6)]);
        assert_eq!(cookies("a=1; ; b=2;;"), [s("a", "1", 0, 2), s("b", "2", 7, 9)]);
    }
}
