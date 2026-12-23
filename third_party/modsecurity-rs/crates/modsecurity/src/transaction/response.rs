//! The response as the connector reports it: the status, the headers and
//! the body, each step followed by the rules of its phase.

use super::{BodyDirection, Transaction};
use crate::phases::Phase;
use crate::utils::string::split;

impl Transaction<'_> {
    /// Phase 3: records the response status and protocol and runs the
    /// response headers rules.
    pub fn process_response_headers(&mut self, code: u16, proto: &str) {
        crate::ms_dbg!(self, 4, "Starting phase RESPONSE_HEADERS. (SecRules 3)");
        self.http.http_code_returned = code;
        let off = self.vars.offset;
        self.vars.response_status.set(code.to_string().as_bytes(), off);
        self.vars.response_protocol.set(proto.as_bytes(), off);

        if !self.phase_runs() {
            return;
        }
        self.evaluate_phase(Phase::ResponseHeaders);
    }

    /// Adds a response header (`RESPONSE_HEADERS`,
    /// `RESPONSE_CONTENT_TYPE`).
    pub fn add_response_header(&mut self, key: &[u8], value: &[u8]) {
        let off = self.vars.offset;
        self.vars.response_headers_names.set(key, key, off);
        self.vars.response_headers.set(key, value, off);
        if key.eq_ignore_ascii_case(b"content-type") {
            // The media type, without its parameters (`; charset=...`) and
            // the white space around it (`text/html ; charset=...`).
            if let Some(v) = split(value, b';').next() {
                self.vars.response_content_type.set(v.trim_ascii(), 0);
            }
        }
    }

    /// Whether the response's content type is one `SecResponseBodyMimeType`
    /// lists (in lower case), which every type is without such a directive.
    fn response_type_is_listed(&self) -> bool {
        let content_type = self.vars.response_content_type.value();
        match &self.rules.properties.response_body_mime_types {
            None => true,
            Some(listed) => listed.types.iter().any(|t| t.as_bytes().eq_ignore_ascii_case(content_type)),
        }
    }

    /// Whether the engine is given access to response bodies
    /// (`SecResponseBodyAccess On`).
    fn response_body_access(&self) -> bool {
        self.rules.properties.settings.response_body_access == Some(true)
    }

    /// Whether the rules of phase 4 will have the body of this response:
    /// with a rule engine that is not off, `SecResponseBodyAccess On` and
    /// a content type of `SecResponseBodyMimeType`. Only such a body is
    /// kept when it is appended. For a connector, once the response
    /// headers are given: a body that is inspected has to come whole (not
    /// as the ranges a client asks for), and one that is not can be sent
    /// as it comes.
    pub fn response_body_is_inspected(&self) -> bool {
        self.rules_run() && self.response_body_access() && self.response_type_is_listed()
    }

    /// Phase 4: runs the response body rules, with the response body when
    /// it is inspected (`SecResponseBodyAccess On` and a content type of
    /// `SecResponseBodyMimeType`). The rules run without it otherwise.
    pub fn process_response_body(&mut self) {
        crate::ms_dbg!(self, 4, "Starting phase RESPONSE_BODY. (SecRules 4)");

        if !self.phase_runs() {
            return;
        }

        if self.response_body_is_inspected() {
            let off = self.vars.offset;
            if self.vars.outbound_data_error.value().is_empty() {
                self.vars.outbound_data_error.set_flag(false, off);
            }
            self.vars.response_body.set(&self.http.response_body, off);
            self.vars.response_content_length.set(self.http.response_body.len().to_string().as_bytes(), off);
        } else {
            self.log_not_inspected();
        }
        self.evaluate_phase(Phase::ResponseBody);
    }

    /// Says in the debug log why the rules are not given the response body.
    fn log_not_inspected(&self) {
        let props = &self.rules.properties;
        if !self.response_body_access() {
            let setting = match props.settings.response_body_access {
                Some(_) => "SecResponseBodyAccess Off",
                None => "no SecResponseBodyAccess",
            };
            crate::ms_dbg!(self, 4, "Response body is disabled ({}): not inspected", setting);
            return;
        }
        crate::ms_dbg!(
            self,
            5,
            "Response Content-Type is {}. It is not marked to be inspected.",
            String::from_utf8_lossy(self.vars.response_content_type.value())
        );
        let listed = props.response_body_mime_types.iter().flat_map(|listed| &listed.types);
        crate::ms_dbg!(
            self,
            8,
            "Content-Type(s) marked to be inspected: {}",
            listed.flat_map(|t| [t, " "]).collect::<String>()
        );
    }

    /// Adds `buf` to the response body, within `SecResponseBodyLimit`.
    /// Returns `false` when the body limit was hit and only a part was
    /// kept (`SecResponseBodyLimitAction ProcessPartial`); see
    /// `append_body` for the limit actions.
    ///
    /// A body no rule will be given is not kept (the audit log has no
    /// response body either), and has no limit: with the rule engine off,
    /// without `SecResponseBodyAccess On`, or with a content type that is
    /// not inspected.
    pub fn append_response_body(&mut self, buf: &[u8]) -> bool {
        if !self.rules_run() {
            crate::ms_dbg!(self, 4, "Not appending response body. Rule engine disabled.");
            return true;
        }
        if !self.response_body_access() {
            crate::ms_dbg!(self, 4, "Not appending response body. Response body access is disabled.");
            return true;
        }
        if !self.response_type_is_listed() {
            crate::ms_dbg!(
                self,
                4,
                "Not appending response body. Response Content-Type is {}. It is not marked to be inspected.",
                String::from_utf8_lossy(self.vars.response_content_type.value())
            );
            return true;
        }

        crate::ms_dbg!(
            self,
            9,
            "Appending response body: {} bytes. Limit set to: {}",
            buf.len() + self.http.response_body.len(),
            self.body_limit(BodyDirection::Response)
        );
        self.append_body(BodyDirection::Response, buf)
    }

    /// Whether the response body went past `SecResponseBodyLimit`: no
    /// more of it is kept for the rules, whatever
    /// `SecResponseBodyLimitAction` says, so a connector that holds the
    /// response until the rules have seen its body need not hold the
    /// rest.
    pub fn response_body_limit_reached(&self) -> bool {
        self.body.response_over_limit
    }

    /// The response body kept so far.
    pub fn response_body(&self) -> &[u8] {
        &self.http.response_body
    }

    /// The length of the response body kept so far.
    pub fn response_body_length(&self) -> usize {
        self.http.response_body.len()
    }

    /// Sets the response status (`RESPONSE_STATUS`).
    pub fn update_status_code(&mut self, code: u16) {
        self.http.http_code_returned = code;
        let off = self.vars.offset;
        self.vars.response_status.set(code.to_string().as_bytes(), off);
    }
}

#[cfg(test)]
mod tests {
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesBuilder;
    use crate::transaction::Transaction;

    /// Whether a `text/plain` response body is inspected under `types`, the
    /// `SecResponseBodyMimeType*` directives of each load, in order.
    fn inspected(loads: &[&str]) -> bool {
        kept_and_inspected(loads).1
    }

    /// Whether the body of a `text/plain` response is kept, and whether it
    /// is inspected, under `loads`.
    fn kept_and_inspected(loads: &[&str]) -> (bool, bool) {
        kept_and_inspected_as(loads, "text/plain")
    }

    /// [`kept_and_inspected`] for a response with the `Content-Type` header
    /// `content_type`.
    fn kept_and_inspected_as(loads: &[&str], content_type: &str) -> (bool, bool) {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRuleEngine On\nSecResponseBodyAccess On\n\
                 SecRule RESPONSE_BODY \"@contains secret\" \"id:1,phase:4,deny,status:403\"",
            )
            .unwrap();
        for types in loads {
            rules.load(types).unwrap();
        }
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.process_request_body();
        t.add_response_header(b"Content-Type", content_type.as_bytes());
        t.process_response_headers(200, "HTTP 1.1");
        let said = t.response_body_is_inspected();
        t.append_response_body(b"a secret");
        let kept = !t.response_body().is_empty();
        t.process_response_body();
        let inspected = t.intervention().is_some_and(|i| i.status == 403);
        // What the transaction says after the headers is what happens,
        // and a body is kept when it is inspected.
        assert_eq!(said, inspected, "{loads:?}");
        assert_eq!(kept, inspected, "{loads:?}");
        (kept, inspected)
    }

    #[test]
    fn what_is_kept_and_what_is_inspected() {
        // No directive: every type.
        assert_eq!(kept_and_inspected(&[]), (true, true));
        assert_eq!(kept_and_inspected(&["SecResponseBodyMimeType TEXT/Plain"]), (true, true));
        assert_eq!(kept_and_inspected(&["SecResponseBodyMimeType text/html"]), (false, false));
        // A cleared list inspects no type. (Its bodies were kept, for the
        // audit log.)
        assert_eq!(kept_and_inspected(&["SecResponseBodyMimeTypesClear"]), (false, false));
    }

    /// The type of a response is its media type without the white space
    /// around it. (`text/plain ; charset=utf-8` was the type `text/plain `,
    /// which is not a listed one: the body was not inspected.)
    #[test]
    fn the_media_type_is_without_white_space() {
        let listed = ["SecResponseBodyMimeType text/plain"];
        for content_type in
            ["text/plain; charset=utf-8", "text/plain ; charset=utf-8", " text/plain", "text/plain\t", "Text/Plain ;"]
        {
            assert_eq!(kept_and_inspected_as(&listed, content_type), (true, true), "{content_type:?}");
        }
        assert_eq!(kept_and_inspected_as(&listed, "text/plain2 ; charset=utf-8"), (false, false));
        assert_eq!(kept_and_inspected_as(&listed, "text /plain"), (false, false));
    }

    /// A `text/plain` response of 8 bytes under `config`: the body the
    /// transaction keeps, whether the native audit log has a part E, the
    /// response of the JSON one, and whether the transaction was
    /// interrupted.
    fn kept_and_logged(config: &str) -> (Vec<u8>, bool, String, bool) {
        use crate::audit_log::{Parts, format};
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules.load(&format!("SecRuleEngine On\n{config}\n")).unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"GET", b"1.1");
        t.process_request_headers();
        t.process_request_body();
        t.add_response_header(b"Content-Type", b"text/plain");
        t.process_response_headers(200, "HTTP 1.1");
        t.append_response_body(b"a se");
        t.append_response_body(b"cret");
        let interrupted = t.intervention().is_some();
        t.process_response_body();
        let native = String::from_utf8(format::native(&t, Parts::all(), "-z--", "")).unwrap();
        let json = String::from_utf8(format::json(&t, Parts::E)).unwrap();
        let response = json[json.find("\"response\"").unwrap()..].to_string();
        assert_eq!(t.response_body_length(), t.response_body().len());
        (t.response_body().to_vec(), native.contains("-E--"), response, interrupted)
    }

    /// Without `SecResponseBodyAccess On` the engine is not given the
    /// response body: it keeps none, and the audit log has none to write
    /// (part E), whatever `SecResponseBodyMimeType` lists. With access,
    /// the listed types decide.
    #[test]
    fn a_response_body_without_access_is_not_kept_nor_logged() {
        let with_body =
            (b"a secret".to_vec(), true, "\"response\":{\"body\":\"a secret\",\"http_code\":200}}}\n".to_string());
        let without = (Vec::new(), false, "\"response\":{\"body\":\"\",\"http_code\":200}}}\n".to_string());
        let seen = |config: &str| {
            let (kept, native, json, interrupted) = kept_and_logged(config);
            assert!(!interrupted, "{config}");
            (kept, native, json)
        };
        assert_eq!(seen("SecResponseBodyAccess On"), with_body);
        assert_eq!(seen("SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain"), with_body);
        assert_eq!(seen("SecResponseBodyAccess On\nSecResponseBodyMimeTypesClear"), without);
        assert_eq!(seen("SecResponseBodyAccess On\nSecResponseBodyMimeType text/html"), without);
        for config in [
            "SecResponseBodyAccess Off",
            "",
            "SecResponseBodyAccess Off\nSecResponseBodyMimeType text/plain",
            "SecResponseBodyAccess Off\nSecResponseBodyMimeTypesClear",
            "SecResponseBodyAccess Off\nSecResponseBodyMimeType text/html",
        ] {
            assert_eq!(seen(config), without, "{config}");
        }

        // The limit is of the body that is kept: a response over
        // `SecResponseBodyLimit` is rejected with access, when its type is
        // inspected, and not otherwise. `Reject` is what the limit does
        // when no action is set.
        for limit in ["SecResponseBodyLimit 5\nSecResponseBodyLimitAction Reject\n", "SecResponseBodyLimit 5\n"] {
            assert!(kept_and_logged(&format!("{limit}SecResponseBodyAccess On")).3);
            let (kept, .., interrupted) = kept_and_logged(&format!("{limit}SecResponseBodyAccess Off"));
            assert_eq!((kept, interrupted), (Vec::new(), false));
            assert!(!kept_and_logged(&format!("{limit}SecResponseBodyAccess On\nSecResponseBodyMimeType text/html")).3);
            assert!(!kept_and_logged(&format!("{limit}SecResponseBodyAccess On\nSecResponseBodyMimeTypesClear")).3);
        }
        // `ProcessPartial` and a rule engine that only detects keep the
        // body up to the limit: nothing without access.
        let partial = "SecResponseBodyLimit 5\nSecResponseBodyLimitAction ProcessPartial\n";
        assert_eq!(kept_and_logged(&format!("{partial}SecResponseBodyAccess On")).0, b"a sec");
        assert_eq!(kept_and_logged(&format!("{partial}SecResponseBodyAccess Off")).0, b"");
    }

    /// The bodies of a request and of a response of `size` bytes each,
    /// given in pieces of 64 KB under `config`: what is kept of each, and
    /// the status of the intervention.
    fn kept_of_bodies(config: &str, size: usize) -> (usize, usize, Option<u16>) {
        let ms = ModSecurity::new();
        let mut rules = RulesBuilder::new();
        rules.load(config).unwrap();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"/", b"POST", b"1.1");
        t.add_request_header(b"Content-Type", b"text/plain");
        t.process_request_headers();
        let body = vec![b'a'; size];
        for piece in body.chunks(65_536) {
            t.append_request_body(piece);
        }
        t.process_request_body();
        let request = t.request_body_length();
        t.add_response_header(b"Content-Type", b"text/plain");
        t.process_response_headers(200, "HTTP 1.1");
        for piece in body.chunks(65_536) {
            t.append_response_body(piece);
        }
        t.process_response_body();
        (request, t.response_body_length(), t.intervention().map(|i| i.status))
    }

    /// What a server that holds a response until the rules have seen its
    /// body goes by: a body is inspected only when rules run, and past the
    /// limit no more of it is taken, whatever the limit action and the
    /// rule engine. (The body of a response was said to be inspected with
    /// the rule engine off.)
    #[test]
    fn what_a_server_holds_a_response_for() {
        let ms = ModSecurity::new();
        let run = |config: &str| {
            let mut rules = RulesBuilder::new();
            rules.load(&format!("SecResponseBodyAccess On\nSecResponseBodyLimit 10\n{config}\n")).unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.add_response_header(b"Content-Type", b"text/plain");
            t.process_response_headers(200, "HTTP 1.1");
            let inspected = t.response_body_is_inspected();
            t.append_response_body(b"0123456789");
            let at_the_limit = t.response_body_limit_reached();
            t.append_response_body(b"a");
            (inspected, at_the_limit, t.response_body_limit_reached(), t.response_body().len())
        };
        for config in [
            "SecRuleEngine On",
            "SecRuleEngine DetectionOnly",
            "SecRuleEngine DetectionOnly\nSecResponseBodyLimitAction Reject",
            "SecRuleEngine On\nSecResponseBodyLimitAction ProcessPartial",
            "SecRuleEngine DetectionOnly\nSecResponseBodyLimitAction ProcessPartial",
        ] {
            assert_eq!(run(config), (true, false, true, 10), "{config}");
        }
        assert_eq!(run("SecRuleEngine Off"), (false, false, false, 0));
    }

    /// A limit that is not set is the default of ModSecurity v2 (128 MB
    /// for a request, 512 KB for a response), not "no limit", and a limit
    /// rejects unless `ProcessPartial` is asked for. A body no rule is
    /// given (the engine off, no access) is not kept and has no limit, so
    /// that no configuration keeps a response of any size in memory.
    #[test]
    fn a_limit_that_is_not_set_is_the_default() {
        const KB: usize = 1024;
        let on = "SecRuleEngine On\nSecResponseBodyAccess On\n";
        assert_eq!(kept_of_bodies(on, 512 * KB), (512 * KB, 512 * KB, None));
        assert_eq!(kept_of_bodies(on, 512 * KB + 1), (512 * KB + 1, 512 * KB, Some(403)));
        let partial = format!("{on}SecResponseBodyLimitAction ProcessPartial\n");
        assert_eq!(kept_of_bodies(&partial, 600 * KB), (600 * KB, 512 * KB, None));
        // 0 is no limit.
        let unlimited = format!("{on}SecResponseBodyLimit 0\n");
        assert_eq!(kept_of_bodies(&unlimited, 600 * KB), (600 * KB, 600 * KB, None));
        // Rules that only detect see the body up to the limit.
        let detect = "SecRuleEngine DetectionOnly\nSecResponseBodyAccess On\nSecRequestBodyLimit 10\n";
        assert_eq!(kept_of_bodies(detect, 600 * KB), (10, 512 * KB, None));
        // A request body limit without an action rejects.
        let limit = "SecRuleEngine On\nSecRequestBodyLimit 10\n";
        assert_eq!(kept_of_bodies(limit, 11).2, Some(403));

        // No rule is given these bodies: none is kept, whatever the limit.
        let small = "SecRequestBodyLimit 10\nSecResponseBodyLimit 10\n";
        for config in [
            format!("SecRuleEngine Off\nSecResponseBodyAccess On\n{small}"),
            format!("SecRuleEngine On\nSecRequestBodyAccess Off\n{small}"),
            format!(
                "SecRuleEngine On\nSecResponseBodyAccess On\n{small}SecAction \"id:1,phase:1,pass,nolog,ctl:ruleEngine=Off\""
            ),
            format!("SecRuleEngine On\n{small}SecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyAccess=Off\""),
        ] {
            assert_eq!(kept_of_bodies(&config, 600 * KB), (0, 0, None), "{config}");
        }
    }

    #[test]
    fn the_types_listed_after_a_clear_are_inspected() {
        assert!(inspected(&["SecResponseBodyMimeType text/plain"]));
        assert!(!inspected(&["SecResponseBodyMimeType text/html"]));
        // In one load: the types after the clear are the list.
        assert!(inspected(&["SecResponseBodyMimeTypesClear\nSecResponseBodyMimeType text/plain"]));
        assert!(!inspected(&["SecResponseBodyMimeType text/plain\nSecResponseBodyMimeTypesClear"]));
        assert!(!inspected(&[
            "SecResponseBodyMimeType text/plain\nSecResponseBodyMimeTypesClear\nSecResponseBodyMimeType text/html"
        ]));
        // Across loads: a clear replaces what earlier loads listed, other
        // types add to it.
        assert!(!inspected(&[
            "SecResponseBodyMimeType text/plain",
            "SecResponseBodyMimeTypesClear\nSecResponseBodyMimeType text/html"
        ]));
        assert!(inspected(&[
            "SecResponseBodyMimeType text/html",
            "SecResponseBodyMimeTypesClear\nSecResponseBodyMimeType text/plain"
        ]));
        assert!(inspected(&["SecResponseBodyMimeType text/html", "SecResponseBodyMimeType text/plain"]));
        assert!(!inspected(&["SecResponseBodyMimeType text/plain", "SecResponseBodyMimeTypesClear"]));
    }

    /// `request_body_is_inspected` says whether `append_request_body`
    /// keeps what it is given: a connector need not read a body from
    /// where the server has it (a file) when it says no.
    #[test]
    fn a_request_body_is_kept_when_it_is_said_to_be_inspected() {
        let off_by_a_rule = "SecRuleEngine On\nSecRequestBodyAccess On\nSecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyAccess=Off\"";
        for (config, inspected) in [
            ("SecRuleEngine On\nSecRequestBodyAccess On", true),
            ("SecRuleEngine DetectionOnly\nSecRequestBodyAccess On", true),
            ("SecRuleEngine On", true),
            ("SecRuleEngine On\nSecRequestBodyAccess Off", false),
            ("SecRuleEngine Off\nSecRequestBodyAccess On", false),
            (off_by_a_rule, false),
        ] {
            let ms = ModSecurity::new();
            let mut rules = RulesBuilder::new();
            rules.load(config).unwrap();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.process_uri(b"/", b"POST", b"1.1");
            t.process_request_headers();
            assert_eq!(t.request_body_is_inspected(), inspected, "{config}");
            t.append_request_body(b"a=1");
            assert_eq!(!t.http.request_body.is_empty(), inspected, "{config}");
        }
    }
}
