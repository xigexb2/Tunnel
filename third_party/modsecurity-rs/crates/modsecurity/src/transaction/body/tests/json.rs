mod tests {
    use crate::instance::ModSecurity;
    use crate::rules_set::properties::parse_config_number;
    use crate::transaction::BodyProcessor;
    use crate::transaction::body::tests::multipart::test_support::{log, new_rules, run};

    fn args(body: &[u8], depth: Option<&str>, limit: Option<&str>) -> (Vec<(String, String)>, String) {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        if let Some(d) = depth {
            rules.properties.settings.request_body_json_depth_limit = Some(parse_config_number(d).unwrap());
        }
        if let Some(l) = limit {
            rules.properties.settings.arguments_limit = Some(parse_config_number(l).unwrap());
        }
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", b"application/json")], body, Some(BodyProcessor::Json));
        let mut l = Vec::new();
        t.vars.args.resolve(&mut l);
        let mut v: Vec<(String, String)> = l
            .iter()
            .map(|v| (String::from_utf8_lossy(v.key()).into_owned(), String::from_utf8_lossy(v.value()).into_owned()))
            .collect();
        v.sort();
        let _ = log(&rules);
        (v, String::from_utf8_lossy(t.vars.reqbody_error_msg.value()).into_owned())
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = p.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        v.sort();
        v
    }

    #[test]
    fn names_follow_the_document_structure() {
        let (a, err) = args(br#"{"a":[1,[2,3],{"b":null}],"c":true,"":"e","d":{},"f":-1.5e3}"#, None, None);
        assert_eq!(err, "");
        assert_eq!(
            a,
            pairs(&[
                ("json.a.array_0", "1"),
                ("json.a.array_1.array_0", "2"),
                ("json.a.array_1.array_1", "3"),
                ("json.a.array_2.b", ""),
                ("json.c", "true"),
                ("json.empty-key", "e"),
                ("json.f", "-1.5e3"),
            ])
        );
        let (a, _) = args(b"123", None, None);
        assert_eq!(a, pairs(&[("json", "123")]));
        let (a, _) = args(br#"[1,{"x":[]},[[["deep"]]]]"#, None, None);
        assert_eq!(a, pairs(&[("json.array_0", "1"), ("json.array_2.array_0.array_0.array_0", "deep")]));
    }

    #[test]
    fn errors() {
        let (_, err) = args(b"a", None, None);
        assert_eq!(err, "JSON parsing error: lexical error: invalid char in json text.");
        let (a, err) = args(br#"{"a":[1,2"#, None, None);
        assert_eq!(err, "JSON parsing error: parse error: premature EOF");
        assert_eq!(a.len(), 2);
        let (_, err) = args(br#"{"a":1} x"#, None, None);
        assert_eq!(err, "JSON parsing error: parse error: trailing garbage");
    }

    /// The error of the processor is one line: the `logdata` of a rule
    /// that reports it does not end with a line feed (`\x0a`), and a
    /// reason the processor adds is a sentence after it. (The text was
    /// yajl's, which ends with a line feed:
    /// `[data "JSON parsing error: parse error: trailing garbage\x0a"]`;
    /// owasp-modsecurity/ModSecurity#2278.)
    #[test]
    fn the_error_message_is_one_line() {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules
            .load(
                "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyJsonDepthLimit 1\n\
                 SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,pass,log,logdata:'%{reqbody_error_msg}'\"",
            )
            .unwrap();
        let rules = rules.build();
        let logged = |body: &[u8]| {
            let headers: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/json")];
            let t = run(&ms, &rules, headers, body, Some(BodyProcessor::Json));
            let line = t.rule_messages()[0].error_log(&t);
            let data = line.split("[data \"").nth(1).unwrap().split("\"]").next().unwrap().to_string();
            assert_eq!(t.vars.reqbody_error_msg.value(), t.vars.reqbody_processor_error_msg.value());
            assert_eq!(t.vars.reqbody_error_msg.value(), data.as_bytes());
            data
        };
        assert_eq!(logged(br#"{"a":1} x"#), "JSON parsing error: parse error: trailing garbage");
        assert_eq!(logged(br#"{"a":"#), "JSON parsing error: parse error: premature EOF");
        assert_eq!(logged(b"{a}"), "JSON parsing error: lexical error: invalid char in json text.");
        assert_eq!(
            logged(br#"{"a":{"b":1}}"#),
            "JSON parsing error: parse error: client cancelled parse via callback return value. \
             Parsing depth limit exceeded"
        );
    }

    #[test]
    fn limits() {
        let body = br#"{"key1":{"key2":{"key3":{"key4":{"key5":"thevalue"}}}}}"#;
        let (a, err) = args(body, Some("5"), None);
        assert_eq!(err, "");
        assert_eq!(a, pairs(&[("json.key1.key2.key3.key4.key5", "thevalue")]));
        let (a, err) = args(body, Some("4"), None);
        assert_eq!(
            err,
            "JSON parsing error: parse error: client cancelled parse via callback return value. Parsing depth limit exceeded"
        );
        assert!(a.is_empty());

        let (a, err) = args(br#"{"a":1,"b":2,"c":3}"#, None, Some("2"));
        assert_eq!(err, "JSON parsing error: parse error: client cancelled parse via callback return value");
        assert_eq!(a, pairs(&[("json.a", "1"), ("json.b", "2")]));
    }

    /// A long key repeated in the name of every value below it: the
    /// arguments stop at their allowance (8 times the body, and 64 KiB)
    /// with a request body processor error.
    #[test]
    fn arguments_over_their_allowance() {
        let values = vec!["1"; 100].join(",");
        let body = format!("{{\"{}\":[{values}]}}", "k".repeat(2_000));
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let t = run(&ms, &rules, &[(b"Content-Type", b"application/json")], body.as_bytes(), Some(BodyProcessor::Json));
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert_eq!(t.vars.reqbody_processor_error.value(), b"1");
        assert_eq!(
            t.vars.reqbody_processor_error_msg.value(),
            b"JSON parsing error: Argument names and values exceed the limit of 65536 bytes for a 2206 byte request body"
        );
        assert_eq!(t.vars.args.len(), 32);
    }

    /// A body is parsed on its own: nothing is left of one that was
    /// parsed before in the transaction and failed. (The open containers
    /// of the first stayed, and `3` was `json.a.array_2.array_0`.)
    #[test]
    fn repeated_processing_starts_from_nothing() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let mut t = run(&ms, &rules, &[], br#"{"a":[1,2"#, Some(BodyProcessor::Json));
        let error = t.vars.reqbody_error_msg.value().to_vec();
        assert_eq!(error, b"JSON parsing error: parse error: premature EOF");
        t.http.request_body = b"[3]".to_vec();
        t.process_request_body();
        assert_eq!(t.vars.args.resolve_first(b"json.array_0").unwrap(), b"3");
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        // Successful processing clears the flags, but retains earlier text.
        assert_eq!(t.vars.reqbody_error_msg.value(), error);
        assert_eq!(t.http.request_body, b"[3]");
        assert_eq!(t.vars.request_body.value(), b"[3]");
    }

    /// An error names the reason of the body that failed. (A depth limit
    /// exceeded once was added to every later error.)
    #[test]
    fn an_error_is_about_its_own_body() {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.request_body_json_depth_limit = Some(0);
        let rules = rules.build();
        let mut t = run(&ms, &rules, &[], b"[]", Some(BodyProcessor::Json));
        assert_eq!(t.vars.reqbody_error.value(), b"1");
        assert!(t.vars.reqbody_error_msg.value().ends_with(b". Parsing depth limit exceeded"));
        t.http.request_body = b"x".to_vec();
        t.process_request_body();
        let error = b"JSON parsing error: lexical error: invalid char in json text.";
        assert_eq!(t.vars.reqbody_error_msg.value(), error);
        t.http.request_body.clear();
        t.process_request_body();
        assert_eq!(t.vars.reqbody_error.value(), b"0");
        assert_eq!(t.vars.reqbody_error_msg.value(), error);
    }
}
