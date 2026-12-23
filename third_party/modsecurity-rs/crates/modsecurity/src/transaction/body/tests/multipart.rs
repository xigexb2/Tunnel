/// Helpers shared by the request body processor tests: a transaction set up
/// as the regression test harness does, with a debug log kept in memory.
pub(crate) mod test_support {
    use crate::instance::ModSecurity;
    use crate::rules_set::Rules;
    pub use crate::test_support::{log, rules as new_rules};
    use crate::transaction::{BodyProcessor, Transaction};

    /// Runs a request with `headers` and `body` up to (and including) the
    /// request body phase; `processor` mimics `ctl:requestBodyProcessor`.
    pub fn run<'a>(
        ms: &'a ModSecurity,
        rules: &'a Rules,
        headers: &[(&[u8], &[u8])],
        body: &[u8],
        processor: Option<BodyProcessor>,
    ) -> Transaction<'a> {
        let mut t = Transaction::new(ms, rules, None);
        t.process_connection("200.249.12.31", 123, "200.249.12.31", 80);
        t.process_uri(b"/", b"POST", b"1.1");
        for (k, v) in headers {
            t.add_request_header(k, v);
        }
        t.process_request_headers();
        if let Some(p) = processor {
            t.body.chosen = Some(p);
        }
        t.append_request_body(body);
        t.process_request_body();
        t
    }
}

mod tests {
    use super::test_support::{log, new_rules, run};
    use crate::instance::ModSecurity;
    use crate::transaction::Transaction;

    fn ct(boundary: &str) -> Vec<u8> {
        format!("multipart/form-data; boundary={}", boundary).into_bytes()
    }

    const NORMAL: &[u8] = b"--0000\r\n\
Content-Disposition: form-data; name=\"name\"\r\n\
\r\n\
Brian Rectanus\r\n\
--0000\r\n\
Content-Disposition: form-data; name=\"email\"\r\n\
\r\n\
brian.rectanus@breach.com\r\n\
--0000\r\n\
Content-Disposition: form-data; name=\"image\"; filename=\"image.jpg\"\r\n\
Content-Type: image/jpeg\r\n\
\r\n\
BINARYDATA\r\n\
--0000--\r\n";

    #[test]
    fn normal_request() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], NORMAL, None);
        assert_eq!(t.vars.args.resolve_first(b"name").unwrap(), b"Brian Rectanus");
        assert_eq!(t.vars.args_post.resolve_first(b"email").unwrap(), b"brian.rectanus@breach.com");
        assert_eq!(t.vars.files.resolve_first(b"image").unwrap(), b"image.jpg");
        assert_eq!(t.vars.files_sizes.resolve_first(b"image").unwrap(), b"10");
        assert_eq!(t.vars.files_names.resolve_first(b"image").unwrap(), b"image");
        assert_eq!(t.vars.multipart_strict_error.value(), b"0");
        // 2: boundaries were seen and the final one matched
        assert_eq!(t.vars.multipart_unmatched_boundary.value(), b"0");
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        let l = log(&rules);
        assert!(l.iter().any(|m| m
            == "Multipart: Added file part to the list: name \"image\" file name \"image.jpg\" (offset 258, length 10)"));
        assert!(l.iter().any(|m| m == "Multipart: Cleanup started (keep files set to Not set)"));
    }

    #[test]
    fn final_boundary_missing() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let body = b"--0000\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(t.vars.reqbody_error_msg.value(), b"Multipart parsing error: Multipart: Final boundary missing.");
    }

    #[test]
    fn invalid_boundaries() {
        let cases: &[(&[u8], &str)] = &[
            (b"multipart/form-data", "Multipart: Boundary not found in C-T."),
            (b"multipart/form-data; BOUNDARY=a", "Multipart: Invalid boundary in C-T (case sensitivity)."),
            (b"multipart/form-data; boundary=a; boundary=b", "Multipart: Multiple boundary parameters in C-T."),
            (b"multipart/form-data; boundary=\"a", "Multipart: Invalid boundary in C-T (quote)."),
            (b"multipart/form-data; boundary=a\"", "Multipart: Invalid boundary in C-T (quote)."),
            (b"multipart/form-data, boundary=a", "Multipart: Invalid boundary in C-T (malformed)."),
            (b"multipart/form-data; boundaryx=a", "Multipart: Invalid boundary in C-T (parameter name)."),
            (b"multipart/form-data; boundary=a\x01", "Multipart: Invalid boundary in C-T (characters)."),
        ];
        for (header, err) in cases {
            let ms = ModSecurity::new();
            let rules = new_rules();
            let rules = rules.build();
            let t = run(&ms, &rules, &[(b"Content-Type", header)], b"--a\r\n", None);
            assert_eq!(
                String::from_utf8_lossy(t.vars.reqbody_error_msg.value()),
                format!("Multipart parsing error: {}", err),
                "{}",
                String::from_utf8_lossy(header)
            );
        }
    }

    /// "Multiple boundary parameters" is about parameters named
    /// `boundary`: the word inside a boundary (Firefox:
    /// `----geckoformboundary...`) with a `charset` parameter after it is
    /// one boundary parameter.
    #[test]
    fn the_word_boundary_in_a_boundary_is_not_a_second_parameter() {
        let body = |boundary: &str| String::from_utf8_lossy(NORMAL).replace("0000", boundary).into_bytes();
        for (header, boundary) in [
            (&b"multipart/form-data;boundary=----geckoformboundary4a7;charset=UTF-8"[..], "----geckoformboundary4a7"),
            (b"multipart/form-data; boundary=----geckoformboundary4a7; charset=UTF-8", "----geckoformboundary4a7"),
            (b"multipart/form-data; boundary=xBOUNDARYx; a=b", "xBOUNDARYx"),
            (b"multipart/form-data; boundary=myboundary", "myboundary"),
        ] {
            let ms = ModSecurity::new();
            let rules = new_rules();
            let rules = rules.build();
            let t = run(&ms, &rules, &[(b"Content-Type", header)], &body(boundary), None);
            let header = String::from_utf8_lossy(header);
            assert_eq!(String::from_utf8_lossy(t.vars.reqbody_error_msg.value()), "", "{header}");
            assert_eq!(t.vars.reqbody_error.value(), b"0", "{header}");
            assert_eq!(t.vars.args_post.resolve_first(b"name").unwrap(), b"Brian Rectanus", "{header}");
        }
    }

    /// Two parameters named `boundary` are refused, however they are
    /// separated and written, and so is the word with a `=` after it
    /// anywhere else in the header.
    #[test]
    fn two_boundary_parameters_are_refused() {
        for header in [
            &b"multipart/form-data; boundary=a; boundary=b"[..],
            b"multipart/form-data;boundary=a;boundary=b",
            b"multipart/form-data; boundary=a;\tboundary=b",
            b"multipart/form-data; boundary=a; BOUNDARY=b",
            b"multipart/form-data; BOUNDARY=a; boundary=b",
            b"multipart/form-data; boundary=a; boundary =b",
            b"multipart/form-data; boundary=a; charset=UTF-8; boundary=b",
            b"multipart/form-data; boundary=\"a\"; boundary=b",
            b"multipart/form-data; boundary=\"a; boundary=b\"",
            b"multipart/form-data; boundary=a, boundary=b",
            b"multipart/form-data; boundary=a boundary=b",
            b"multipart/form-data boundary=a; boundary=b",
            b"multipart/form-data; boundary=boundary=b",
            b"multipart/form-data; boundary=aBoundary=b",
            b"multipart/form-data; boundary=a; myboundary=b",
            b"multipart/form-data; boundary=a; x=\"boundary=b\"",
            b"multipart/form-databoundary=a; boundary=b",
        ] {
            assert_eq!(refusal(header), "Multipart: Multiple boundary parameters in C-T.");
        }
    }

    /// Why the Content-Type `header` of a multipart request is refused.
    fn refusal(header: &[u8]) -> String {
        {
            let ms = ModSecurity::new();
            let rules = new_rules();
            let rules = rules.build();
            let t = run(&ms, &rules, &[(b"Content-Type", header)], b"--a\r\n", None);
            let message = String::from_utf8_lossy(t.vars.reqbody_error_msg.value()).into_owned();
            let reason = message.strip_prefix("Multipart parsing error: ");
            reason.unwrap_or_else(|| panic!("{}: {message}", String::from_utf8_lossy(header))).to_string()
        }
    }

    /// A Content-Disposition header that is refused: the message has the
    /// code of the reason (the ones of ModSecurity v2), the reason in
    /// words and the header: the format of libmodsecurity 3.0.18, which
    /// its regression tests read.
    #[test]
    fn an_invalid_content_disposition_says_what_is_wrong() {
        let cases: &[(&str, &str)] = &[
            ("attachment; name=\"a\"", "(-1): disposition type is not form-data"),
            ("form-data name=\"a\"", "(-2): expected ';' after form-data"),
            ("form-data; name=\"a\"; ", "(-3): missing parameter after ';'"),
            ("form-data; name", "(-4): parameter has no value"),
            ("form-data; name ", "(-5): missing '=' after parameter name"),
            ("form-data; name=", "(-6): parameter value is empty"),
            ("form-data; name=\"", "(-7): end of header after opening quote"),
            ("form-data; name=\"a\\", "(-8): backslash at end of quoted value"),
            ("form-data; name=\"a\"; x=1", "(-11): unknown parameter"),
            ("form-data; name=\"a\" x", "(-12): expected ';' after parameter value"),
            ("form-data; name x", "(-13): expected '=' after parameter name"),
            ("form-data; name=\"a\"; name=\"b\"", "(-14): duplicate name parameter"),
            ("form-data; name=\"a", "(-10): closing quote not found"),
            (
                "form-data; name=\"a\"; filename=\"b\"; filename=\"c\"",
                "(-15): duplicate filename or filename* parameter",
            ),
            (
                "form-data; name=\"a\"; filename*=UTF-8''b; filename*=UTF-8''c",
                "(-15): duplicate filename or filename* parameter",
            ),
            ("form-data; name=\"a\"; filename*=\"UTF-8''b\"", "(-16): filename*: missing or invalid charset"),
            (
                "form-data; name=\"a\"; filename*=UTF-8'b",
                "(-17): filename*: invalid language or closing quote not found",
            ),
            (
                "form-data; name=\"a\"; filename*=UTF-8'en US'b",
                "(-17): filename*: invalid language or closing quote not found",
            ),
            ("form-data; name=\"a\"; filename*=UTF-8''b%ZZ", "(-18): filename*: invalid percent-encoding"),
            ("form-data; name=\"a\"; filename*=UTF-8''b c", "(-19): filename*: invalid character"),
        ];
        for (header, expected) in cases {
            let ms = ModSecurity::new();
            let rules = new_rules();
            let body = format!("--0000\r\nContent-Disposition: {header}\r\n\r\nx\r\n--0000--\r\n");
            let rules = rules.build();
            let t = run(&ms, &rules, &[(b"Content-Type", &ct("0000"))], body.as_bytes(), None);
            assert_eq!(t.vars.reqbody_error.value(), b"1", "{header}");
            let message = format!("Multipart: Invalid Content-Disposition header {expected}: {header}");
            let lines = log(&rules);
            assert!(lines.contains(&message), "{header}: {lines:#?}");
        }
    }

    /// A header that is refused ends the parsing: the empty lines after
    /// it do not read it again, and a second `name` of a header is not a
    /// name of the body (`MULTIPART_NAME` has the first one only).
    #[test]
    fn a_refused_part_header_is_read_once() {
        let names = |header: &str, empty_lines: usize| {
            let ms = ModSecurity::new();
            let rules = new_rules();
            let body = format!("--0000\r\nContent-Disposition: {header}\r\n{}", "\r\n".repeat(empty_lines));
            let rules = rules.build();
            let t = run(&ms, &rules, &[(b"Content-Type", &ct("0000"))], body.as_bytes(), None);
            assert_eq!(t.vars.reqbody_error.value(), b"1", "{header}");
            let refusals = log(&rules).iter().filter(|m| m.contains("Invalid Content-Disposition header")).count();
            assert_eq!(refusals, 1, "{header}");
            let mut names = Vec::new();
            t.vars.multipart_name.resolve(&mut names);
            names.iter().map(|v| String::from_utf8_lossy(v.value()).into_owned()).collect::<Vec<_>>()
        };
        assert_eq!(names("form-data; name=\"a\"; x", 50_000), ["a"]);
        assert_eq!(names("form-data; name=\"a\"; name=\"b\"", 3), ["a"]);
    }

    /// An empty boundary is an error of the body, quoted or not, which
    /// `REQBODY_ERROR_MSG` gives.
    #[test]
    fn an_empty_boundary_is_an_error() {
        for header in ["multipart/form-data; boundary=", "multipart/form-data; boundary=\"\""] {
            assert_eq!(refusal(header.as_bytes()), "Multipart: Invalid boundary in C-T (empty).", "{header}");
        }
    }

    /// `MULTIPART_UNMATCHED_BOUNDARY`: 0 without a line that looks like a
    /// boundary and is not one; 2 when such a line is in a part and a
    /// boundary follows it (it was data); 1 when none follows, and when
    /// the line is before the first boundary. (It was 2 for every body
    /// with a second boundary line, so `!@eq 0` refused them all.)
    #[test]
    fn unmatched_boundary() {
        let value = |body: &str| {
            let ms = ModSecurity::new();
            let rules = new_rules();
            let rules = rules.build();
            let t = run(&ms, &rules, &[(b"Content-Type", &ct("0000"))], body.as_bytes(), None);
            String::from_utf8_lossy(t.vars.multipart_unmatched_boundary.value()).into_owned()
        };
        let part = "--0000\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n";
        assert_eq!(value(&format!("{part}b\r\n--0000--\r\n")), "0");
        assert_eq!(value(&format!("{part}b\r\n{part}c\r\n--0000--\r\n")), "0");
        // A line of a PEM file, in a part.
        assert_eq!(value(&format!("{part}-----BEGIN\r\n--0000--\r\n")), "2");
        assert_eq!(value(&format!("{part}-----BEGIN\r\n{part}c\r\n--0000--\r\n")), "2");
        // The final boundary without a line end is a boundary too.
        assert_eq!(value(&format!("{part}-----BEGIN\r\n--0000--")), "2");
        // No boundary after it.
        assert_eq!(value(&format!("{part}-----BEGIN\r\n")), "1");
        assert_eq!(value(&format!("{part}b\r\n{part}--0001\r\n")), "1");
        // Before the first boundary, whatever follows.
        assert_eq!(value(&format!("--0001\r\n{part}b\r\n--0000--\r\n")), "1");
        assert_eq!(value(&format!("--0001\r\n{part}-----BEGIN\r\n--0000--\r\n")), "1");
    }

    /// `REQBODY_ERROR`, `MULTIPART_STRICT_ERROR`, `MULTIPART_DATA_AFTER` and
    /// the argument `a` of a body with the boundary `0000`.
    fn outcome(body: &str) -> (String, String, String, Option<String>) {
        let ms = ModSecurity::new();
        let rules = new_rules().build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct("0000"))], body.as_bytes(), None);
        let text = |value: &[u8]| String::from_utf8_lossy(value).into_owned();
        (
            text(t.vars.reqbody_error.value()),
            text(t.vars.multipart_strict_error.value()),
            text(t.vars.multipart_data_after.value()),
            t.vars.args.resolve_first(b"a").map(|value| text(&value)),
        )
    }

    #[test]
    fn padding_after_the_final_boundary() {
        let part = "--0000\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n";
        let accepted = ("0".into(), "0".into(), "0".into(), Some("b".into()));
        for end in ["--0000--", "--0000-- ", "--0000--\t", "--0000-- \t \t"] {
            assert_eq!(outcome(&format!("{part}{end}\r\n")), accepted, "{end:?} and a line break");
            assert_eq!(outcome(&format!("{part}{end}")), accepted, "{end:?}");
        }
        // What follows is data after the final boundary, as without padding.
        let followed = ("0".into(), "1".into(), "1".into(), Some("b".into()));
        assert_eq!(outcome(&format!("{part}--0000--\r\n{part}")), followed);
        assert_eq!(outcome(&format!("{part}--0000-- \r\n{part}")), followed);
        // Not padding.
        for end in ["--0000--x", "--0000-- x", "--0000--\x0b", "--0000--\r", "--0000 --", "--0000- -"] {
            assert_eq!(outcome(&format!("{part}{end}\r\n")), ("1".into(), "1".into(), "0".into(), None), "{end:?}");
        }
    }

    /// Ruby's Rack reads the line with padding as data of `a`: the content
    /// of the file `f` would be in a form field that no rule saw.
    #[test]
    fn padding_after_another_boundary_is_refused() {
        for padding in [" ", "\t"] {
            let body = format!(
                "--0000\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n\
                 --0000{padding}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"f\"\r\n\r\nattack\r\n\
                 --0000--\r\n"
            );
            assert_eq!(outcome(&body), ("1".into(), "1".into(), "0".into(), None), "{padding:?}");
        }
    }

    #[test]
    fn tolerated_parameter_after_boundary_and_flags() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let header = b"multipart/form-data boundary = \"0000\"; charset=utf-8";
        // the value ` "0000"; charset=utf-8` is not quoted; cut at the `;` it
        // still has invalid characters
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", header)], NORMAL, None);
        assert_eq!(
            t.vars.reqbody_error_msg.value(),
            b"Multipart parsing error: Multipart: Invalid boundary in C-T (characters)."
        );

        let ms = ModSecurity::new();
        let rules = new_rules();
        let header = b"multipart/form-data boundary =0000;charset=utf-8";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", header)], NORMAL, None);
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        assert_eq!(t.vars.multipart_missing_semicolon.value(), b"1");
        assert_eq!(t.vars.multipart_boundary_white_space.value(), b"1");
        assert_eq!(t.vars.multipart_strict_error.value(), b"1");
        assert!(log(&rules).iter().any(|m| m == "Multipart: Invalid parameter after boundary in C-T (tolerated)."));
    }

    #[test]
    fn content_disposition_parsing() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let body = b"--0000\r\n\
Content-Disposition: form-data; name='a'; filename=\"n\"; filename*=utf-8'en'na%20me.txt\r\n\
\r\n\
x\r\n\
--0000\r\n\
Content-Disposition: form-data;\r\n\
\x20name=\"b\\\"c\"\r\n\
\r\n\
y\r\n\
--0000--\r\n";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        assert_eq!(t.vars.reqbody_error.value(), b"0", "{:?}", log(&rules));
        let mut files = Vec::new();
        t.vars.files.resolve(&mut files);
        assert!(files.iter().any(|file| file.key() == b"a" && file.value() == b"na me.txt"));
        assert_eq!(t.vars.multipart_file_name_charset.resolve_first(b"a").unwrap(), b"utf-8");
        assert_eq!(t.vars.multipart_file_name_language.resolve_first(b"a").unwrap(), b"en");
        assert_eq!(t.vars.multipart_invalid_quoting.value(), b"1");
        assert_eq!(t.vars.multipart_header_folding.value(), b"1");
        assert_eq!(t.vars.args.resolve_first(b"b\"c").unwrap(), b"y");
        // the part headers, recorded per part name
        let mut l = Vec::new();
        t.vars.multipart_part_headers.resolve(&mut l);
        let headers: Vec<_> = l.iter().map(|v| String::from_utf8_lossy(v.value()).into_owned()).collect();
        assert!(headers.contains(&"Content-Disposition: form-data; name=\"b\\\"c\"".to_string()), "{:?}", headers);
    }

    /// A body of the parts `(name, file name, content)`: a part with a
    /// file name is a file, one without is a form field.
    fn form(parts: &[(&str, Option<&str>, &str)]) -> Vec<u8> {
        let mut body = String::new();
        for (name, file_name, content) in parts {
            let file_name = file_name.map(|file_name| format!("; filename=\"{file_name}\"")).unwrap_or_default();
            body +=
                &format!("--0000\r\nContent-Disposition: form-data; name=\"{name}\"{file_name}\r\n\r\n{content}\r\n");
        }
        (body + "--0000--\r\n").into_bytes()
    }

    /// Runs the request of `uri` with the multipart body `body` under
    /// `SecArgumentsLimit` `limit`, and gives the transaction and the
    /// debug log to `check`.
    fn with_arguments_limit(
        uri: &[u8],
        limit: u32,
        no_files_limit: Option<u64>,
        body: &[u8],
        check: impl FnOnce(&Transaction<'_>, &[String]),
    ) {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.arguments_limit = Some(limit);
        rules.properties.settings.request_body_no_files_limit = no_files_limit;
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_connection("200.249.12.31", 123, "200.249.12.31", 80);
        t.process_uri(uri, b"POST", b"1.1");
        t.add_request_header(b"Content-Type", &ct("0000"));
        t.process_request_headers();
        t.append_request_body(body);
        t.process_request_body();
        check(&t, &log(&rules));
    }

    /// The names of the entries of `ARGS_POST`.
    fn args_post(t: &Transaction<'_>) -> Vec<String> {
        t.vars.args_post.iter().map(|(key, _)| String::from_utf8_lossy(key).into_owned()).collect()
    }

    /// The form fields of a multipart body are arguments like those of
    /// the query string and of a URL-encoded body: `SecArgumentsLimit`
    /// counts them, with the ones the request has already. A field over
    /// the limit is in no `ARGS`, and the body is in error for it: the
    /// rules did not see the field.
    #[test]
    fn form_fields_count_against_the_arguments_limit() {
        const SKIPPED: &[u8] = b"SecArgumentsLimit exceeded";
        let fields = |names: &[&str]| form(&Vec::from_iter(names.iter().map(|name| (*name, None, "v"))));

        // One more than the limit: the last one is left out.
        with_arguments_limit(b"/", 3, None, &fields(&["a", "b", "c", "d"]), |t, log| {
            assert_eq!((t.vars.args.len(), args_post(t)), (3, vec!["a".to_string(), "b".into(), "c".into()]));
            assert_eq!((t.vars.reqbody_error.value(), t.vars.reqbody_processor_error.value()), (&b"1"[..], &b"1"[..]));
            assert_eq!(
                (t.vars.reqbody_error_msg.value(), t.vars.reqbody_processor_error_msg.value()),
                (SKIPPED, SKIPPED)
            );
            // Nothing is wrong with the body itself.
            assert_eq!(t.vars.multipart_strict_error.value(), b"0");
            assert!(log.iter().any(|line| line == "Skipping request argument, over limit (3)"), "{log:?}");
            let line = "Request body error: SecArgumentsLimit exceeded (3), multipart form fields were skipped";
            assert!(log.iter().any(|logged| logged == line), "{log:?}");
        });

        // As many as the limit: all are kept, and nothing is wrong.
        with_arguments_limit(b"/", 3, None, &fields(&["a", "b", "c"]), |t, _| {
            assert_eq!(args_post(t).len(), 3);
            assert_eq!((t.vars.reqbody_error.value(), t.vars.reqbody_processor_error.value()), (&b"0"[..], &b"0"[..]));
        });

        // Each field of a repeated name is one argument.
        with_arguments_limit(b"/", 2, None, &fields(&["a", "a", "a"]), |t, _| {
            assert_eq!(args_post(t), ["a", "a"]);
            assert_eq!(t.vars.reqbody_error_msg.value(), SKIPPED);
        });

        // The arguments of the query string are counted first.
        with_arguments_limit(b"/?q=1", 3, None, &fields(&["a", "b", "c"]), |t, _| {
            assert_eq!((t.vars.args_get.len(), args_post(t)), (1, vec!["a".to_string(), "b".into()]));
            assert_eq!(t.vars.reqbody_error_msg.value(), SKIPPED);
        });
        with_arguments_limit(b"/?q=1&r=2", 2, None, &fields(&["c"]), |t, _| {
            assert_eq!((t.vars.args_get.len(), args_post(t).len()), (2, 0));
            assert_eq!(t.vars.reqbody_error_msg.value(), SKIPPED);
        });

        // Files are no arguments: they take no place, and a body of
        // files only is in no error when the query string is over the
        // limit.
        let body = form(&[("f1", Some("a.txt"), "x"), ("f2", Some("b.txt"), "y"), ("x", None, "v")]);
        with_arguments_limit(b"/", 1, None, &body, |t, _| {
            assert_eq!((args_post(t), t.vars.files.len()), (vec!["x".to_string()], 2));
            assert_eq!(t.vars.reqbody_error.value(), b"0");
        });
        with_arguments_limit(b"/?q=1&r=2&s=3", 2, None, &form(&[("f1", Some("a.txt"), "x")]), |t, log| {
            assert_eq!((t.vars.args.len(), t.vars.files.len()), (2, 1));
            assert_eq!(t.vars.reqbody_error.value(), b"0");
            assert!(log.iter().any(|line| line == "Skipping request argument, over limit (2)"), "{log:?}");
        });

        // An error the body has already keeps its message.
        with_arguments_limit(b"/", 2, Some(2), &fields(&["a", "b", "c"]), |t, _| {
            assert_eq!(t.vars.reqbody_error.value(), b"1");
            assert_eq!(
                t.vars.reqbody_error_msg.value(),
                b"Request body excluding files is bigger than the maximum expected."
            );
        });
    }

    /// `ARGS_COMBINED_SIZE` has the names and the values of the form
    /// fields of a multipart body, and not its files.
    #[test]
    fn form_fields_count_in_the_combined_size_of_the_arguments() {
        let body = form(&[("name", None, "test"), ("name2", None, "test2"), ("f1", Some("a.txt"), "file data")]);
        with_arguments_limit(b"/?ab=cd", 100, None, &body, |t, log| {
            // `ab` and `cd`, then 4 + 4 and 5 + 5.
            assert_eq!(t.vars.args_combined_size.value(), b"22");
            let line = "Adding request argument (BODY): name \"name2\", value \"test2\"";
            assert!(log.iter().any(|logged| logged == line), "{log:?}");
        });
    }

    /// A `filename` and a `filename*` that are not the same set
    /// `TX:MSC_MULTIPART_FILENAME_MISMATCH`, and nothing else.
    #[test]
    fn file_names_that_differ_set_a_tx_variable() {
        let mismatch = |disposition: &str| {
            let ms = ModSecurity::new();
            let rules = new_rules().build();
            let body = format!("--0000\r\nContent-Disposition: {disposition}\r\n\r\nx\r\n--0000--\r\n");
            let t = run(&ms, &rules, &[(b"Content-Type", &ct("0000"))], body.as_bytes(), None);
            assert_eq!(t.vars.multipart_strict_error.value(), b"0", "{disposition}");
            assert_eq!(t.vars.reqbody_error.value(), b"0", "{disposition}");
            t.collections.tx.get(b"MSC_MULTIPART_FILENAME_MISMATCH").map(<[u8]>::to_vec)
        };
        assert_eq!(
            mismatch("form-data; name=\"a\"; filename=\"x.php\"; filename*=utf-8''x.jpg").as_deref(),
            Some(&b"1"[..])
        );
        assert_eq!(mismatch("form-data; name=\"a\"; filename=\"x.jpg\"; filename*=utf-8''x.jpg"), None);
        assert_eq!(mismatch("form-data; name=\"a\"; filename=\"x.jpg\""), None);
    }

    /// Part header names compare in any case: a duplicate in another case
    /// is flagged and refused, which ends the parsing with its own error.
    #[test]
    fn a_duplicate_part_header_in_any_case_is_refused() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let body = b"--0000\r\n\
content-disposition: form-data; name=\"a\"\r\n\
CONTENT-DISPOSITION: form-data; name=\"b\"\r\n\
\r\n\
v\r\n\
--0000--\r\n";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        let l = log(&rules);
        assert!(l.iter().any(|m| m == "Multipart: Duplicate part header: CONTENT-DISPOSITION."), "{l:?}");
        assert_eq!(t.vars.args.resolve_first(b"a"), None);
        assert_eq!(t.vars.args.resolve_first(b"b"), None);
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(
            t.vars.reqbody_error_msg.value(),
            b"Multipart parsing error: Multipart: Duplicate part header: CONTENT-DISPOSITION."
        );
        assert_eq!(t.vars.multipart_duplicate_part_header.value(), b"1");
        assert_eq!(t.vars.multipart_invalid_part.value(), b"1");
        assert_eq!(t.vars.multipart_strict_error.value(), b"1");
    }

    /// A folded header that grows too long is an error, and folded lines
    /// extend the header they follow.
    #[test]
    fn folded_part_headers() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let long = "y".repeat(3000);
        let body = format!(
            "--0000\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
X-Folded: one\r\n\
\ttwo\r\n\
X-Long: x\r\n\
\x20{long}\r\n\
\x20{long}\r\n\
\x20z\r\n\
\r\n\
v\r\n\
--0000--\r\n"
        );
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body.as_bytes(), None);
        let l = log(&rules);
        assert_eq!(l.iter().filter(|m| *m == "Multipart: Part header too long.").count(), 1, "{l:?}");
        assert_eq!(t.vars.reqbody_error_msg.value(), b"Multipart parsing error: Multipart: Part header too long.");
        assert_eq!(t.vars.multipart_invalid_part.value(), b"1");
        assert_eq!(t.vars.multipart_strict_error.value(), b"1");

        let rules = new_rules();
        let body = b"--0000\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\
X-Folded: one\r\n\
\ttwo\r\n\
\r\n\
v\r\n\
--0000--\r\n";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        let mut headers = Vec::new();
        t.vars.multipart_part_headers.resolve(&mut headers);
        let headers: Vec<_> = headers.iter().map(|v| String::from_utf8_lossy(v.value()).into_owned()).collect();
        assert!(headers.contains(&"X-Folded: one two".to_string()), "{headers:?}");
    }

    /// A part header the parser refuses ends the parsing: the body is in
    /// error with what was wrong with the header (not with the final
    /// boundary the parser never got to), and `MULTIPART_INVALID_PART` is
    /// set. (The error was recorded and the parsing went on, taking the
    /// lines after it as header lines.)
    #[test]
    fn a_part_header_error_ends_the_parsing() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let body = b"--0000\r\nContent-Type: text/plain\r\n\r\nx\r\n--0000--\r\n";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        let l = log(&rules);
        assert!(l.iter().any(|m| m == "Multipart: Part missing Content-Disposition header."));
        assert!(!l.iter().any(|m| m.starts_with("Multipart: Invalid part header (colon missing)")), "{l:?}");
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(
            t.vars.reqbody_error_msg.value(),
            b"Multipart parsing error: Multipart: Part missing Content-Disposition header."
        );
        assert_eq!(t.vars.multipart_invalid_part.value(), b"1");
    }

    #[test]
    fn data_before_and_after() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let body = b"junk\r\n--0000\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--0000--\r\nafter";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        assert_eq!(t.vars.multipart_data_before.value(), b"1");
        assert_eq!(t.vars.multipart_data_after.value(), b"1");
        assert_eq!(t.vars.args.resolve_first(b"a").unwrap(), b"b");
        let l = log(&rules);
        assert!(l.iter().any(|m| m == "Multipart: Ignoring data after last boundary (5bytes left)"));
    }

    #[test]
    fn lf_line_endings_and_unmatched_boundary() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let ct = ct("0000");
        let body = b"--0000\nContent-Disposition: form-data; name=\"a\"\n\nb --0000x\n--0000--\n";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        assert_eq!(t.vars.multipart_lf_line.value(), b"1");
        assert_eq!(t.vars.multipart_crlf_lf_lines.value(), b"0");
        assert_eq!(t.vars.multipart_unmatched_boundary.value(), b"2");
        assert_eq!(t.vars.args.resolve_first(b"a").unwrap(), b"b --0000x");
    }

    #[test]
    fn upload_files_are_saved_and_deleted() {
        let dir = std::env::temp_dir().join(format!("msrs-multipart-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.tmp_save_uploaded_files = Some(true);
        rules.properties.settings.upload_directory = Some(dir.to_string_lossy().into_owned());
        rules.properties.settings.upload_file_mode = Some(0o600);
        let ct = ct("0000");
        let rules = rules.build();
        let name;
        {
            let t = run(&ms, &rules, &[(b"Content-Type", &ct)], NORMAL, None);
            name = String::from_utf8(t.vars.files_tmp_names.resolve_first(b"image").unwrap().to_vec()).unwrap();
            assert!(name.starts_with(rules.properties.settings.upload_directory.as_deref().unwrap()), "{}", name);
            assert!(name.contains("-file-"));
            assert_eq!(std::fs::read(&name).unwrap(), b"BINARYDATA");
            assert_eq!(t.vars.files_tmp_content.resolve_first(b"image").unwrap(), b"BINARYDATA");
            assert_eq!(t.vars.files_combined_size.value(), b"10");
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&name).unwrap().permissions().mode() & 0o777, 0o600);
            let l = log(&rules);
            assert!(l.iter().any(|m| m.starts_with("Multipart: Created temporary file 1 (mode 0600): ")), "{:?}", l);
            assert!(l.iter().any(|m| m.starts_with("Multipart: Marking temporary file for deletion: ")));
        }
        // gone with the transaction
        assert!(!std::path::Path::new(&name).exists());

        // SecUploadKeepFiles On keeps them
        let mut rules = rules.into_builder();
        rules.properties.settings.upload_keep_files = Some(true);
        let rules = rules.build();
        let name;
        {
            let t = run(&ms, &rules, &[(b"Content-Type", &ct)], NORMAL, None);
            name = String::from_utf8(t.vars.files_tmp_names.resolve_first(b"image").unwrap().to_vec()).unwrap();
        }
        assert!(std::path::Path::new(&name).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `FILES_TMP_CONTENT` is the file as it is saved, line breaks
    /// included. (The line break held back at the end of each line, in
    /// case the boundary followed, was written to the file but left out
    /// of the variable.)
    #[test]
    fn files_tmp_content_is_the_file() {
        let dir = std::env::temp_dir().join(format!("msrs-multipart-content-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.tmp_save_uploaded_files = Some(true);
        rules.properties.settings.upload_directory = Some(dir.to_string_lossy().into_owned());
        let ct = ct("0000");
        let body = b"--0000\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"f.txt\"\r\n\r\n\
first line\r\nsecond\nthird\r\n\r\n\
--0000--\r\n";
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], body, None);
        let name = String::from_utf8(t.vars.files_tmp_names.resolve_first(b"f").unwrap().to_vec()).unwrap();
        let saved = std::fs::read(&name).unwrap();
        assert_eq!(saved, b"first line\r\nsecond\nthird\r\n");
        assert_eq!(t.vars.files_tmp_content.resolve_first(b"f").unwrap(), saved);
        assert_eq!(t.vars.files_sizes.resolve_first(b"f").unwrap(), saved.len().to_string().as_bytes());
        drop(t);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn upload_file_limit() {
        let dir = std::env::temp_dir().join(format!("msrs-multipart-limit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.tmp_save_uploaded_files = Some(true);
        rules.properties.settings.upload_directory = Some(dir.to_string_lossy().into_owned());
        rules.properties.settings.upload_file_limit = Some(1);
        let ct = ct("0000");
        // Files of several lines: each line is a buffer of the parser.
        let one = b"--0000\r\n\
Content-Disposition: form-data; name=\"f1\"; filename=\"1.txt\"\r\n\r\none\r\nand more\r\n\
--0000--\r\n";
        let two = b"--0000\r\n\
Content-Disposition: form-data; name=\"f1\"; filename=\"1.txt\"\r\n\r\none\r\nand more\r\n\
--0000\r\n\
Content-Disposition: form-data; name=\"f2\"; filename=\"2.txt\"\r\n\r\ntwo!\r\nagain\r\n\
--0000--\r\n";

        // As many files as the limit: each is written whole, and nothing
        // is wrong. (The last file allowed used to stop after its first
        // line, with the error.)
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], one, None);
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        assert_eq!(t.vars.multipart_strict_error.value(), b"0");
        // Not set, where `0` would be expected: the regression suite of
        // the original ModSecurity reads it so.
        assert_eq!(t.vars.multipart_file_limit_exceeded.value(), b"");
        let name = String::from_utf8(t.vars.files_tmp_names.resolve_first(b"f1").unwrap().to_vec()).unwrap();
        assert_eq!(std::fs::read(&name).unwrap(), b"one\r\nand more");
        assert_eq!(t.vars.files_tmp_content.resolve_first(b"f1").unwrap(), b"one\r\nand more");
        drop(t);

        // One more: it is counted, not written, and it is an error.
        let t = run(&ms, &rules, &[(b"Content-Type", &ct)], two, None);
        assert_eq!(
            t.vars.reqbody_error_msg.value(),
            b"Multipart parsing error: Multipart: Upload file limit exceeded 1. Use SecUploadFileLimit to change the limit."
        );
        assert_eq!(t.vars.files_sizes.resolve_first(b"f1").unwrap(), b"13");
        assert_eq!(t.vars.files_sizes.resolve_first(b"f2").unwrap(), b"11");
        assert_eq!(t.vars.files_tmp_names.len(), 1);
        assert_eq!(t.vars.files_tmp_content.resolve_first(b"f1").unwrap(), b"one\r\nand more");
        assert_eq!(t.vars.multipart_strict_error.value(), b"1");
        // (It was never set: a rule on it could not match.)
        assert_eq!(t.vars.multipart_file_limit_exceeded.value(), b"1");
        drop(t);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// Differential harness: runs the requests of regression test files through
/// the request body processors and prints the related debug log messages,
/// for comparison with the C++ implementation. Run with
/// `BODYPROC_REGRESSION=<file.json>[,...] cargo test --lib regression_dump -- --ignored --nocapture`.
mod regression_dump {
    use super::test_support::{log, new_rules};
    use crate::instance::ModSecurity;
    use crate::rules_set::RulesBuilder;
    use crate::rules_set::properties::{ParseXmlIntoArgs, parse_config_number, parse_octal_mode};
    use crate::transaction::{BodyProcessor, Transaction};
    use modsecurity_body::json::reader::{JsonValue, parse_tree};

    const PREFIXES: &[&str] = &[
        "Multipart",
        "Adding request argument",
        "Skipping request argument",
        "XML",
        "JSON",
        "Request body excluding files",
        "Registered XML",
        "Failed to register",
    ];

    fn s(v: Option<&JsonValue>) -> Vec<u8> {
        match v {
            Some(JsonValue::String(s)) => s.clone(),
            Some(JsonValue::Number(n)) => n.clone(),
            _ => Vec::new(),
        }
    }

    fn configure(rules: &mut RulesBuilder, lines: &[String]) -> (Option<BodyProcessor>, Option<ParseXmlIntoArgs>) {
        let p = &mut rules.properties;
        let mut processor = None;
        let mut ctl_args = None;
        for l in lines {
            let mut it = l.splitn(2, ' ');
            let d = it.next().unwrap_or("").to_ascii_lowercase();
            let v = it.next().unwrap_or("").trim().trim_matches('"').to_string();
            let b = |v: &str| {
                if v.eq_ignore_ascii_case("on") { Some(true) } else { Some(false) }
            };
            match d.as_str() {
                "secrequestbodyjsondepthlimit" => {
                    p.settings.request_body_json_depth_limit = Some(parse_config_number(&v).unwrap())
                }
                "secargumentslimit" => p.settings.arguments_limit = Some(parse_config_number(&v).unwrap()),
                "secrequestbodynofileslimit" => {
                    p.settings.request_body_no_files_limit = Some(parse_config_number(&v).unwrap())
                }
                "secrequestbodylimit" => p.settings.request_body_limit = Some(parse_config_number(&v).unwrap()),
                "secuploadfilelimit" => p.settings.upload_file_limit = Some(parse_config_number(&v).unwrap()),
                "secuploadfilemode" => p.settings.upload_file_mode = Some(parse_octal_mode(&v).unwrap()),
                "secuploaddir" => p.settings.upload_directory = Some(v.clone()),
                "secuploadkeepfiles" => p.settings.upload_keep_files = b(&v),
                "sectmpsaveuploadedfiles" => p.settings.tmp_save_uploaded_files = b(&v),
                "secxmlexternalentity" => p.settings.xml_external_entity = b(&v),
                "secparsexmlintoargs" => {
                    p.settings.parse_xml_into_args = match v.to_ascii_lowercase().as_str() {
                        "on" => Some(ParseXmlIntoArgs::On),
                        "onlyargs" => Some(ParseXmlIntoArgs::OnlyArgs),
                        _ => Some(ParseXmlIntoArgs::Off),
                    }
                }
                "secrule" => {
                    if l.contains("ctl:requestBodyProcessor=XML") {
                        processor = Some(BodyProcessor::Xml);
                    } else if l.contains("ctl:requestBodyProcessor=JSON") {
                        processor = Some(BodyProcessor::Json);
                    }
                    if l.contains("ctl:parseXmlIntoArgs=OnlyArgs") {
                        ctl_args = Some(ParseXmlIntoArgs::OnlyArgs);
                    } else if l.contains("ctl:parseXmlIntoArgs=On") {
                        ctl_args = Some(ParseXmlIntoArgs::On);
                    } else if l.contains("ctl:parseXmlIntoArgs=Off") {
                        ctl_args = Some(ParseXmlIntoArgs::Off);
                    }
                }
                _ => {}
            }
        }
        (processor, ctl_args)
    }

    /// Emulates the `SecRule XML...` rules of a test: XPath targets (with
    /// the rule's `xmlns` actions) and the validation operators.
    fn xml_rules(t: &mut Transaction<'_>, lines: &[String]) {
        use crate::actions::xmlns::XmlNs;
        use crate::operators::operator::Operator;

        for l in lines {
            let Some(rest) = l.strip_prefix("SecRule XML") else {
                continue;
            };
            let target = format!("XML{}", rest.split(' ').next().unwrap_or(""));
            let quoted: Vec<&str> = l.split('"').collect();
            let op = quoted.get(1).copied().unwrap_or("");
            let actions = quoted.get(3).copied().unwrap_or("");
            let mut acts: Vec<crate::actions::rule_action::RuleAction> = Vec::new();
            for a in actions.split(',') {
                if let Some(payload) = a.strip_prefix("xmlns:") {
                    let x = XmlNs::new(payload).unwrap();
                    acts.push(crate::actions::rule_action::RuleAction::from(x));
                }
            }
            let rule = crate::test_support::rule(acts);
            if target != "XML" {
                let v = crate::variables::new_variable(
                    "XML",
                    crate::variables::WrittenKey::Name(target.strip_prefix("XML:").unwrap_or(&target).to_string()),
                )
                .unwrap();
                let mut values = Vec::new();
                v.evaluate(t, Some(&rule), &mut values);
                for x in values {
                    println!("XMLVAR {}={}", String::from_utf8_lossy(x.key()), String::from_utf8_lossy(x.value()));
                }
            }
            let (name, param) = op.split_once(' ').unwrap_or((op, ""));
            let o: Operator = match name {
                "@validateDTD" | "@validateSchema" => {
                    crate::operators::operator::instantiate(&name[1..], param, "x.json").unwrap().unwrap()
                }
                _ => continue,
            };
            let mut rm = crate::rule::message::RuleMessage::new(&rule);
            println!(
                "OP {} -> {}",
                name,
                o.evaluate(&mut crate::operators::operator::MatchContext::new(t, &rule, &mut rm), b"")
            );
        }
    }

    #[test]
    #[ignore]
    fn regression_dump() {
        let Ok(files) = std::env::var("BODYPROC_REGRESSION") else {
            return;
        };
        // resources are relative to the test directory
        if let Ok(dir) = std::env::var("BODYPROC_CWD") {
            std::env::set_current_dir(dir).unwrap();
        }
        for f in files.split(',') {
            let data = std::fs::read(f).unwrap();
            let JsonValue::Array(tests) = parse_tree(&data).unwrap() else { panic!("not an array") };
            for (i, test) in tests.iter().enumerate() {
                println!("=== {} {}", i, String::from_utf8_lossy(&s(test.get("title"))));
                let lines: Vec<String> = match test.get("rules") {
                    Some(JsonValue::Array(a)) => {
                        a.iter().map(|r| String::from_utf8_lossy(&s(Some(r))).into_owned()).collect()
                    }
                    _ => Vec::new(),
                };
                let mut rules = new_rules();
                let (processor, ctl_args) = configure(&mut rules, &lines);
                let ms = ModSecurity::new();
                let rules = rules.build();
                {
                    let req = test.get("request").unwrap();
                    let mut t = Transaction::new(&ms, &rules, None);
                    t.process_connection("200.249.12.31", 123, "200.249.12.31", 80);
                    t.process_uri(&s(req.get("uri")), &s(req.get("method")), b"1.1");
                    if let Some(JsonValue::Object(h)) = req.get("headers") {
                        for (k, v) in h {
                            t.add_request_header(k, &s(Some(v)));
                        }
                    }
                    t.process_request_headers();
                    if let Some(p) = processor {
                        t.body.chosen = Some(p);
                    }
                    if let Some(a) = ctl_args {
                        t.ctl.parse_xml_into_args = Some(a);
                    }
                    let mut body = Vec::new();
                    if let Some(JsonValue::Array(b)) = req.get("body") {
                        for l in b {
                            body.extend_from_slice(&s(Some(l)));
                        }
                    }
                    t.append_request_body(&body);
                    t.process_request_body();
                    xml_rules(&mut t, &lines);
                    let mut vars = Vec::new();
                    t.vars.args.resolve(&mut vars);
                    for v in vars.iter().rev() {
                        println!("ARG {}={}", String::from_utf8_lossy(v.key()), String::from_utf8_lossy(v.value()));
                    }
                    println!("REQBODY_ERROR_MSG {}", String::from_utf8_lossy(t.vars.reqbody_error_msg.value()));
                }
                for m in log(&rules) {
                    if PREFIXES.iter().any(|p| m.starts_with(p)) {
                        println!("{}", m);
                    }
                }
            }
        }
    }
}
