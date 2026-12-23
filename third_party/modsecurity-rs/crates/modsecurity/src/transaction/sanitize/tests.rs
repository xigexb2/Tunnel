use super::*;
use crate::audit_log::Parts;
use crate::audit_log::format;
use crate::instance::{ModSecurity, ServerLogFormat};
use crate::transaction::body::tests::multipart::test_support::{log, new_rules};

/// A request and its response.
#[derive(Default)]
struct Exchange<'e> {
    uri: &'e str,
    headers: &'e [(&'e str, &'e str)],
    body: &'e [u8],
    response_headers: &'e [(&'e str, &'e str)],
}

/// What was written of an exchange: its audit log entry in the native
/// format (parts A, B, C, F, Z, without the boundaries and part A) and
/// in JSON, and the debug log.
struct Logged {
    native: String,
    json: String,
    debug: Vec<String>,
}

fn logged(conf: &str, e: &Exchange<'_>) -> Logged {
    let ms = ModSecurity::new();
    let mut rules = new_rules();
    rules.load(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{conf}\n")).unwrap();
    let rules = rules.build();
    let mut t = Transaction::with_id(&ms, &rules, "ID", None);
    t.process_connection("1.2.3.4", 1234, "5.6.7.8", 80);
    t.process_uri(e.uri.as_bytes(), b"POST", b"1.1");
    for (k, v) in e.headers {
        t.add_request_header(k.as_bytes(), v.as_bytes());
    }
    t.process_request_headers();
    t.append_request_body(e.body);
    t.process_request_body();
    for (k, v) in e.response_headers {
        t.add_response_header(k.as_bytes(), v.as_bytes());
    }
    t.process_response_headers(200, "HTTP 1.1");
    t.process_logging();
    let parts = Parts::from_letters("ABCFZ");
    let native = String::from_utf8(format::native(&t, parts, "X", "")).unwrap();
    // Without the boundaries, part A (it has the date) and the empty
    // lines.
    let native = native.lines().skip(2).filter(|l| !l.starts_with("--X-") && !l.is_empty()).collect::<Vec<_>>();
    let json = String::from_utf8(format::json(&t, parts)).unwrap();
    Logged { native: native.join("\n"), json, debug: log(&rules) }
}

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

/// `sanitizeArg` hides the value of the arguments it names (in any case,
/// and named with escapes) in the query string and in a URL-encoded body,
/// with as many `*` as the value has bytes as sent. A rule in phase 1
/// hides an argument of the body, parsed later. Rules still see the
/// value.
#[test]
fn sanitize_arg() {
    let conf = r#"
        SecAction "id:1,phase:1,pass,nolog,sanitiseArg:password"
        SecRule ARGS:password "@streq s3cr t" "id:2,phase:2,pass,log,setvar:tx.seen=1"
        SecRule TX:seen "@eq 1" "id:3,phase:2,pass,log,sanitizeArg:'pin'"
    "#;
    let l = logged(
        conf,
        &Exchange {
            uri: "/login?user=bob&PassWord=s3cr+t&x=1",
            headers: &[FORM],
            body: b"pass%77ord=hunter2&pin=%31234&user=bob",
            ..Default::default()
        },
    );
    assert_eq!(
        l.native,
        "POST /login?user=bob&PassWord=******&x=1 HTTP/1.1\n\
         Content-Type: application/x-www-form-urlencoded\n\
         pass%77ord=*******&pin=******&user=bob\n\
         HTTP/1.1 200"
    );
    assert!(l.json.contains(r#""uri":"/login?user=bob&PassWord=******&x=1""#), "{}", l.json);
    assert!(l.json.contains(r#""body":"pass%77ord=*******&pin=******&user=bob""#), "{}", l.json);
    assert!(l.debug.iter().any(|d| d.contains("The audit log hides the argument pin")), "{:?}", l.debug);
}

/// `SecArgumentSeparator` separates the arguments it reads again.
#[test]
fn sanitize_arg_with_another_separator() {
    let l = logged(
        "SecArgumentSeparator ;\nSecAction \"id:1,phase:1,pass,nolog,sanitizeArg:b\"",
        &Exchange { uri: "/?a=1;b=2&c=3;d", ..Default::default() },
    );
    // `b`'s value is `2&c=3`.
    assert!(l.native.starts_with("POST /?a=1;b=*****;d HTTP/1.1"), "{}", l.native);
}

/// The headers `sanitizeRequestHeader` and `sanitizeResponseHeader` name
/// are hidden in parts B and F and in JSON; the others are kept.
#[test]
fn sanitize_headers() {
    let conf =
        r#"SecAction "id:1,phase:3,pass,nolog,sanitizeRequestHeader:authorization,sanitiseResponseHeader:Set-Cookie""#;
    let l = logged(
        conf,
        &Exchange {
            uri: "/",
            headers: &[("Authorization", "Basic YWxhZGRpbg=="), ("Host", "h")],
            response_headers: &[("Set-Cookie", "sid=1"), ("Content-Type", "text/plain")],
            ..Default::default()
        },
    );
    assert_eq!(
        l.native,
        "POST / HTTP/1.1\n\
         Authorization: ******************\n\
         Host: h\n\
         HTTP/1.1 200\n\
         Set-Cookie: *****\n\
         Content-Type: text/plain"
    );
    assert!(l.json.contains(r#""Authorization":"******************""#), "{}", l.json);
    assert!(l.json.contains(r#""Set-Cookie":"*****""#), "{}", l.json);
}

/// The index line of a concurrent audit log has three request headers:
/// they are hidden too.
#[test]
fn the_index_line_hides_headers() {
    let ms = ModSecurity::new();
    let mut rules = new_rules();
    rules.load("SecAction \"id:1,phase:1,pass,nolog,sanitizeRequestHeader:User-Agent,sanitizeArg:q\"").unwrap();
    let rules = rules.build();
    let mut t = Transaction::with_id(&ms, &rules, "ID", None);
    t.process_uri(b"/?q=secret", b"GET", b"1.1");
    t.add_request_header(b"User-Agent", b"curl/8");
    t.add_request_header(b"Host", b"h");
    t.process_request_headers();
    let line = String::from_utf8(format::native_index_line(&t, "f", 1, "m")).unwrap();
    assert!(line.contains("\"GET /?q=****** HTTP/1.1\""), "{line}");
    assert!(line.contains("\"******\" ID"), "{line}");
    assert!(line.starts_with("h "), "{line}");
}

/// `sanitizeMatched` hides the variables the rule matched: an argument,
/// a header, a cookie (its value only, in the `Cookie` header; one with
/// an empty name too), and the value of a name it matched. A variable the audit log cannot hide is
/// written to the debug log.
#[test]
fn sanitize_matched() {
    let conf = r#"
        SecRule ARGS|REQUEST_HEADERS:X-Key|REQUEST_COOKIES "@rx secret" "id:1,phase:2,pass,nolog,sanitizeMatched"
        SecRule ARGS_NAMES "@streq token" "id:2,phase:2,pass,nolog,sanitiseMatched"
        SecRule REQUEST_URI "@contains secret" "id:3,phase:2,pass,nolog,sanitizeMatched"
    "#;
    let l = logged(
        conf,
        &Exchange {
            uri: "/secret?a=1&b=a-secret&token=t0k",
            headers: &[("X-Key", "my secret"), ("Cookie", " sid=secret1; theme=dark;s=secret; =secret2")],
            ..Default::default()
        },
    );
    assert_eq!(
        l.native,
        "POST /secret?a=1&b=********&token=*** HTTP/1.1\n\
         X-Key: *********\n\
         Cookie: sid=*******; theme=dark;s=******; =*******\n\
         HTTP/1.1 200"
    );
    assert!(
        l.debug.iter().any(|d| d.contains("sanitizeMatched: the audit log cannot hide REQUEST_URI")),
        "{:?}",
        l.debug
    );
}

/// `sanitizeMatchedBytes` hides what the operator matched, but its first
/// and last bytes when asked; all of the value when the operator does
/// not say what it matched, or when what it matched is not in the value
/// as it is written (a transformation changed it). It also hides what a
/// rule chained to it matched (the last byte kept: nothing is left of
/// `v`).
#[test]
fn sanitize_matched_bytes() {
    let conf = r#"
        SecRule ARGS:cc "@verifyCC \d{13,16}" "id:1,phase:2,pass,nolog,sanitizeMatchedBytes:2/4"
        SecRule ARGS:n "@rx \d+" "id:2,phase:2,pass,nolog,sanitiseMatchedBytes"
        SecRule ARGS:s "@streq abc" "id:3,phase:2,pass,nolog,sanitizeMatchedBytes:1/1"
        SecRule ARGS:u "@rx abc" "id:4,phase:2,pass,nolog,t:lowercase,sanitizeMatchedBytes"
        SecRule ARGS:c1 "@rx ." "id:5,phase:2,pass,nolog,chain,sanitizeMatchedBytes:0/1"
            SecRule ARGS:c2 "@pm pin" "t:none"
    "#;
    let l = logged(
        conf,
        &Exchange {
            uri: "/?cc=card+4111111111111111+ok&n=a12b345&s=abc&u=xABCx&c1=v&c2=a-pin-b",
            ..Default::default()
        },
    );
    assert!(
        l.native.starts_with("POST /?cc=card+41**********1111+ok&n=a**b345&s=***&u=*****&c1=v&c2=a-**n-b HTTP/1.1"),
        "{}",
        l.native
    );
}

/// The values of an argument are hidden in a multipart body at the place
/// the parser found them, and in a JSON body as written, with their
/// escapes (inside the quotes of a string).
#[test]
fn bodies() {
    let conf = r#"SecAction "id:1,phase:1,pass,nolog,sanitizeArg:secret,sanitizeArg:json.a.b,sanitizeArg:json.n""#;
    let multipart = b"--0000\r\n\
        Content-Disposition: form-data; name=\"x\"\r\n\r\n\
        secret\r\n\
        --0000\r\n\
        Content-Disposition: form-data; name=\"secret\"\r\n\r\n\
        line1\r\nline2\r\n\
        --0000--\r\n";
    let l = logged(
        conf,
        &Exchange {
            uri: "/",
            headers: &[("Content-Type", "multipart/form-data; boundary=0000")],
            body: multipart,
            ..Default::default()
        },
    );
    // (The lines of the entry, without their `\r`.) A value of another
    // argument, the same as the name hidden, is kept.
    assert!(l.native.contains("name=\"x\"\nsecret\n--0000\n"), "{}", l.native);
    assert!(l.native.contains("name=\"secret\"\n************\n--0000--"), "{}", l.native);

    let l = logged(
        &format!(
            "{conf}\nSecRule REQUEST_HEADERS:Content-Type \"@rx json\" \"id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\""
        ),
        &Exchange {
            uri: "/",
            headers: &[("Content-Type", "application/json")],
            body: br#"{"a":{"b":"x\"y","c":"x\"y"},"n":-1.5,"secret":1}"#,
            ..Default::default()
        },
    );
    assert!(l.native.contains(r#"{"a":{"b":"****","c":"x\"y"},"n":****,"secret":1}"#), "{}", l.native);
}

/// An argument of an XML body is hidden wherever its value is in the
/// body (the parser does not say where it found it).
#[cfg(all(feature = "libxml2", not(windows)))]
#[test]
fn xml_body() {
    let conf = r#"
        SecParseXmlIntoArgs On
        SecRule REQUEST_HEADERS:Content-Type "@rx xml" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML,sanitizeArg:xml.r.pin"
    "#;
    let l = logged(
        conf,
        &Exchange {
            uri: "/",
            headers: &[("Content-Type", "text/xml")],
            body: b"<r><pin>1234</pin><other>12345</other><x>abc</x></r>",
            ..Default::default()
        },
    );
    assert!(l.native.contains("<r><pin>****</pin><other>****5</other><x>abc</x></r>"), "{}", l.native);
}

/// A request that ends before its body phase (the body went past its
/// limit, and the connector stopped at the intervention) has a body the
/// rules were never given. It is logged as it is only when it could have
/// been: with access to the body, and no argument to hide. (It was logged
/// whole, with `SecRequestBodyAccess Off` and with the values `sanitizeArg`
/// names.)
#[test]
fn a_body_that_did_not_reach_its_phase() {
    let logged = |conf: &str, runs_phase_2: bool| {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.load(&format!("SecRuleEngine On\n{conf}\n")).unwrap();
        let rules = rules.build();
        let mut t = Transaction::with_id(&ms, &rules, "ID", None);
        t.process_uri(b"/", b"POST", b"1.1");
        t.add_request_header(FORM.0.as_bytes(), FORM.1.as_bytes());
        t.process_request_headers();
        t.append_request_body(b"password=secret&a=1");
        if runs_phase_2 {
            t.process_request_body();
        }
        t.process_logging();
        let native = String::from_utf8(format::native(&t, Parts::from_letters("ACIZ"), "X", "")).unwrap();
        let body = String::from_utf8(t.logged_request_body().into_owned()).unwrap();
        assert_eq!(native.contains("secret"), body.contains("secret"), "{native}");
        body
    };
    let hides = "SecAction \"id:1,phase:1,pass,nolog,sanitizeArg:password\"";
    assert_eq!(logged("SecRequestBodyAccess On", true), "password=secret&a=1");
    assert_eq!(logged("SecRequestBodyAccess On", false), "password=secret&a=1");
    assert_eq!(logged(&format!("SecRequestBodyAccess On\n{hides}"), true), "password=******&a=1");
    assert_eq!(logged(&format!("SecRequestBodyAccess On\n{hides}"), false), "");
    assert_eq!(logged("SecRequestBodyAccess Off", true), "");
    assert_eq!(logged("SecRequestBodyAccess Off", false), "");
    // The body is not kept without access, unless a rule asks for it.
    let asked = "SecRequestBodyAccess Off\nSecAction \"id:2,phase:1,pass,nolog,ctl:requestBodyAccess=On\"";
    assert_eq!(logged(asked, false), "password=secret&a=1");
}

/// A multipart value that is not where the parser says is hidden
/// wherever it is in the body.
#[test]
fn a_multipart_value_not_at_its_place_is_hidden_where_it_is() {
    let ms = ModSecurity::new();
    let mut rules = new_rules();
    rules.load("SecRequestBodyAccess On\nSecAction \"id:1,phase:1,pass,nolog,sanitizeArg:a\"").unwrap();
    let body = b"--0000\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue\r\n--0000--\r\n";
    let rules = rules.build();
    let mut t = Transaction::with_id(&ms, &rules, "ID", None);
    t.process_uri(b"/", b"POST", b"1.1");
    t.add_request_header(b"Content-Type", b"multipart/form-data; boundary=0000");
    t.process_request_headers();
    t.append_request_body(body);
    t.process_request_body();
    assert_eq!(t.logged_request_body().as_ref(), &body.replace_value());
    // As if the parser had reported another place.
    let Some(ParsedBody::Multipart { base }) = t.body.parsed else { panic!("{:?}", t.body.parsed) };
    t.body.parsed = Some(ParsedBody::Multipart { base: base + 3 });
    assert_eq!(t.logged_request_body().as_ref(), &body.replace_value());

    trait ReplaceValue {
        fn replace_value(&self) -> Vec<u8>;
    }
    impl ReplaceValue for [u8] {
        fn replace_value(&self) -> Vec<u8> {
            String::from_utf8_lossy(self).replace("\r\nvalue\r\n", "\r\n*****\r\n").into_bytes()
        }
    }
}

/// Without a `sanitize*` action, the audit log writes what was sent.
#[test]
fn nothing_hidden() {
    let l = logged(
        "SecRule ARGS \"@rx .\" \"id:1,phase:2,pass,nolog\"",
        &Exchange { uri: "/?a=1", headers: &[FORM], body: b"b=2", ..Default::default() },
    );
    assert_eq!(l.native, "POST /?a=1 HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\nb=2\nHTTP/1.1 200");
}

/// The cookies the audit log finds in a `Cookie` header are the ones the
/// engine reads (`REQUEST_COOKIES`), with their values where they are.
#[test]
fn cookies_as_the_engine_reads_them() {
    let pieces = ["", " ", "a=1", " b=2 ", "=3", "c", "d=", "e==4", "\tf=5\t", "a=6"];
    let ms = ModSecurity::new();
    let rules = crate::rules_set::RulesBuilder::new().build();
    let mut checked = 0;
    for &x in &pieces {
        for &y in &pieces {
            for &z in &pieces {
                for header in [format!("{x};{y};{z}"), format!("{x};{y}"), format!("{x}; {y};"), x.to_string()] {
                    let mut t = Transaction::new(&ms, &rules, None);
                    t.add_request_header(b"Cookie", header.as_bytes());
                    let mut l = Vec::new();
                    t.vars.request_cookies.resolve(&mut l);
                    let mut engine: Vec<(Vec<u8>, Vec<u8>)> =
                        l.iter().map(|v| (v.key().to_vec(), v.value().to_vec())).collect();
                    // The audit log has the header as `REQUEST_HEADERS`
                    // has it: without the blanks around its value.
                    let h = t.vars.request_headers.resolve_first(b"Cookie").unwrap();
                    let mut found: Vec<(Vec<u8>, Vec<u8>)> =
                        cookies(&h).map(|(n, v)| (h[n].to_vec(), h[v].to_vec())).collect();
                    engine.sort();
                    found.sort();
                    assert_eq!(found, engine, "{header:?}");
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 4000);
}

/// The arguments the audit log finds in a form are the ones the engine
/// reads (`ARGS`): hiding one of them hides the bytes of its values as
/// written, and nothing else.
#[test]
fn forms_as_the_engine_reads_them() {
    let pieces = ["", "a=1", "a", "=2", "%61=3", "b=%zz", "a=x=y", "+a=4", "c=%2526", "A=5"];
    let ms = ModSecurity::new();
    let rules = crate::rules_set::RulesBuilder::new().build();
    let mut checked = 0;
    for &x in &pieces {
        for &y in &pieces {
            for &z in &pieces {
                let form = format!("{x}&{y}&{z}");
                let mut t = Transaction::new(&ms, &rules, None);
                t.extract_arguments(super::super::arguments::ArgumentOrigin::Get, form.as_bytes(), 0);
                let mut l = Vec::new();
                t.vars.args.resolve(&mut l);
                for v in &l {
                    let mut sanitize = Sanitize::default();
                    sanitize.hide(Place::Argument, v.key(), Extent::Whole);
                    let mut logged = form.clone().into_bytes();
                    sanitize.apply_to_form(&mut logged, b'&');
                    // The values as written of the pairs with that name.
                    let mut expected = String::new();
                    for (i, pair) in form.split('&').enumerate() {
                        if i > 0 {
                            expected.push('&');
                        }
                        match pair.split_once('=') {
                            Some((n, value))
                                if {
                                    let mut n = n.as_bytes().to_vec();
                                    decode_form(&mut n);
                                    n.eq_ignore_ascii_case(v.key())
                                } =>
                            {
                                expected.push_str(&format!("{n}={}", "*".repeat(value.len())))
                            }
                            _ => expected.push_str(pair),
                        }
                    }
                    assert_eq!(String::from_utf8(logged).unwrap(), expected, "{form:?} {v:?}");
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 1000, "{checked}");
}

/// How much of a value an extent hides.
#[test]
fn extents() {
    let hidden = |extents: &[Extent], value: &str| {
        let mut s = Sanitize::default();
        for e in extents {
            s.hide(Place::Argument, b"a", e.clone());
        }
        let mut v = value.as_bytes().to_vec();
        let hid = s.apply(Place::Argument, b"A", &mut v);
        (hid, String::from_utf8(v).unwrap())
    };
    let bytes = |b: &str, keep_start, keep_end| Extent::Bytes { bytes: b.as_bytes().to_vec(), keep_start, keep_end };
    assert_eq!(hidden(&[Extent::Whole], "value"), (true, "*****".into()));
    assert_eq!(hidden(&[], "value"), (false, "value".into()));
    assert_eq!(hidden(&[Extent::Whole], ""), (false, "".into()));
    assert_eq!(hidden(&[bytes("123", 0, 0)], "a123b123"), (true, "a***b***".into()));
    assert_eq!(hidden(&[bytes("12345", 1, 2)], "x12345"), (true, "x1**45".into()));
    // What is kept can be all of it.
    assert_eq!(hidden(&[bytes("12", 1, 1)], "x12"), (true, "x12".into()));
    assert_eq!(hidden(&[bytes("123", 5, 5)], "123"), (true, "123".into()));
    // Not there: all of the value.
    assert_eq!(hidden(&[bytes("zz", 0, 0)], "value"), (true, "*****".into()));
    assert_eq!(hidden(&[bytes("", 0, 0)], "value"), (true, "*****".into()));
    // Two of them, found in the value before either is hidden.
    assert_eq!(hidden(&[bytes("abc", 0, 0), bytes("bcd", 0, 0)], "xabcdx"), (true, "x****x".into()));
    // `Whole` wins.
    assert_eq!(hidden(&[bytes("a", 0, 0), Extent::Whole], "abc"), (true, "***".into()));
}

/// The actions are read with their values: a name for the named ones,
/// nothing for `sanitizeMatched`, nothing or `start/end` for
/// `sanitizeMatchedBytes`; both spellings, in any case.
#[test]
fn parsing() {
    let loads = |actions: &str| {
        let mut rules = crate::rules_set::RulesBuilder::new();
        rules
            .load(&format!("SecAction \"id:1,phase:1,pass,{actions}\""))
            .map(|_| ())
            .map_err(|e| e.message().to_string())
    };
    for prefix in ["sanitise", "sanitize", "SANITIZE"] {
        for a in [
            "Arg:a",
            "Arg:'a b'",
            "RequestHeader:h",
            "ResponseHeader:h",
            "Matched",
            "MatchedBytes",
            "MatchedBytes:1/4",
            "MatchedBytes:'10/0'",
        ] {
            assert_eq!(loads(&format!("{prefix}{a}")), Ok(()), "{prefix}{a}");
        }
        for a in
            ["Arg", "Arg:", "Matched:x", "MatchedBytes:1", "MatchedBytes:a/b", "MatchedBytes:1/", "MatchedBytes:-1/2"]
        {
            let error = loads(&format!("{prefix}{a}")).unwrap_err();
            assert!(error.contains(&format!("Expecting an action, got: {prefix}{a}")), "{prefix}{a}: {error}");
        }
    }
}

/// The messages of the rules hide the hidden values wherever they show
/// them: in `msg`, `logdata`, a tag and the match, as the rules saw them
/// (after a transformation too), in the audit log (text and JSON), the
/// error log and the log of an intervention. A message the error log got
/// before the value was hidden is not changed; the audit log, written
/// last, hides it.
#[test]
fn messages() {
    use std::sync::{Arc, Mutex};
    let conf = r#"
        SecRuleEngine On
        SecRule ARGS:pin "@rx ." "id:1,phase:1,pass,log,msg:'early %{ARGS.pin}'"
        SecRule ARGS:Pin "@rx \d" "id:2,phase:1,pass,log,t:lowercase,t:removeWhitespace,sanitizeMatched,msg:'pin %{MATCHED_VAR}',logdata:'%{ARGS.pin} %{MATCHED_VAR}',tag:'t-%{ARGS.pin}'"
        SecRule REQUEST_HEADERS:X-Token "@rx ." "id:3,phase:1,deny,status:403,sanitizeRequestHeader:x-token,logdata:'%{REQUEST_HEADERS.x-token}'"
    "#;
    let ms_lines = Arc::new(Mutex::new(Vec::new()));
    let mut ms = ModSecurity::new();
    let sink = ms_lines.clone();
    ms.set_server_log_cb(
        ServerLogFormat::Text,
        Box::new(move |_, entry| {
            if let crate::instance::ServerLogEntry::Text(line) = entry {
                sink.lock().unwrap().push(line.to_string());
            }
        }),
    );
    let mut rules = new_rules();
    rules.load(conf).unwrap();
    let rules = rules.build();
    let mut t = Transaction::with_id(&ms, &rules, "ID", None);
    t.process_uri(b"/?pin=12+AB", b"GET", b"1.1");
    t.add_request_header(b"X-Token", b"tok-123");
    t.process_request_headers();
    let intervention = t.intervention().unwrap();
    t.process_logging();

    // (The message of the rule that denies is the intervention's log.)
    let errors = ms_lines.lock().unwrap().clone();
    assert_eq!(errors.len(), 2, "{errors:?}");
    // Before rule 2 hid the argument.
    assert!(errors[0].contains("[msg \"early 12 AB\"]"), "{}", errors[0]);
    for line in &errors[1..] {
        for value in ["12 AB", "12ab", "tok-123"] {
            assert!(!line.contains(value), "{value} in {line}");
        }
    }
    assert!(errors[1].contains("[msg \"pin ****\"]"), "{}", errors[1]);
    assert!(errors[1].contains("[data \"***** ****\"]"), "{}", errors[1]);
    assert!(errors[1].contains("[tag \"t-*****\"]"), "{}", errors[1]);
    assert!(errors[1].contains("against variable `ARGS:pin' (Value: `*****' )"), "{}", errors[1]);
    assert!(intervention.log.contains("[data \"*******\"]"), "{}", intervention.log);
    assert!(!intervention.log.contains("tok-123"), "{}", intervention.log);

    let parts = Parts::from_letters("ABHZ");
    let native = String::from_utf8(format::native(&t, parts, "X", "")).unwrap();
    let json = String::from_utf8(format::json(&t, parts)).unwrap();
    for log in [&native, &json] {
        for value in ["12 AB", "12+AB", "12ab", "tok-123"] {
            assert!(!log.contains(value), "{value} in {log}");
        }
    }
    assert!(native.contains("[msg \"early *****\"]"), "{native}");
    assert!(json.contains(r#""message":"pin ****""#), "{json}");
    assert!(json.contains(r#""data":"***** ****""#), "{json}");
    assert!(json.contains(r#""tags":["t-*****"]"#), "{json}");
}

/// A hidden value is hidden in the match message before the message cuts
/// it, escapes its quotes or writes its bytes as `\x..`: after that it is
/// not in there as the request had it.
#[test]
fn the_match_message_of_a_value_it_does_not_show_as_it_is() {
    let conf = r#"SecRule ARGS:pw "@rx ." "id:1,phase:2,pass,log,sanitizeArg:pw""#;
    let long = "k3y-".repeat(50);
    let cut = format!("{} (100 characters omitted)", "*".repeat(100));
    for (value, logged) in [(long.as_str(), cut.as_str()), ("se%22cret", "*******"), ("se%e9cret", "*******")] {
        let body = format!("pw={value}");
        let (native, json) = entries(conf, "application/x-www-form-urlencoded", body.as_bytes(), "AHZ");
        for log in [&native, &json] {
            assert!(log.contains(&format!("against variable `ARGS:pw' (Value: `{logged}' )")), "{log}");
        }
    }
}

/// The audit log entries of a POST of `body` with `parts`: native and
/// JSON.
fn entries(conf: &str, content_type: &str, body: &[u8], parts: &str) -> (String, String) {
    let ms = ModSecurity::new();
    let mut rules = new_rules();
    rules.load(&format!("SecRuleEngine On\n{conf}\n")).unwrap();
    let rules = rules.build();
    let mut t = Transaction::with_id(&ms, &rules, "ID", None);
    t.process_uri(b"/upload", b"POST", b"1.1");
    t.add_request_header(b"Content-Type", content_type.as_bytes());
    t.process_request_headers();
    t.append_request_body(body);
    t.process_request_body();
    t.process_logging();
    let parts = Parts::from_letters(parts);
    let native = String::from_utf8(format::native(&t, parts, "X", "")).unwrap();
    (native, String::from_utf8(format::json(&t, parts)).unwrap())
}

/// Part I of the audit log is the request body without the content of
/// uploaded files: the form fields of a multipart body as a URL-encoded
/// form, in the order of the body and with the hidden values hidden; any
/// other body as part C writes it. It replaces part C: with both, C has
/// the body and I stays a header. Parts J and K are a header. (Part I
/// was a header and nothing, so that the recommended `ABIJDEFHZ` logged
/// no request body; owasp-modsecurity/ModSecurity#3109, #2684.)
#[test]
fn part_i_is_the_request_body_without_the_files() {
    let multipart = "multipart/form-data; boundary=xyz";
    let body = b"--xyz\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nmy file & more=1\r\n\
        --xyz\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.bin\"\r\n\
        Content-Type: application/octet-stream\r\n\r\nFILE-CONTENT-0123456789\r\n\
        --xyz\r\nContent-Disposition: form-data; name=\"pass word\"\r\n\r\ns3cret\r\n\
        --xyz\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n\xc3\xa9_-.*~\r\n--xyz--\r\n";
    let access = "SecRequestBodyAccess On";
    let part = |native: &str, letter: &str| -> Option<String> {
        let (_, after) = native.split_once(&format!("--X-{letter}--\n"))?;
        Some(after.split("--X-").next().unwrap().to_string())
    };
    let json_body = |json: &str| -> Option<String> {
        let (_, after) = json.split_once("\"body\":\"")?;
        Some(after.split('"').next().unwrap().to_string())
    };

    let compact = "title=my+file+%26+more%3D1&pass+word=s3cret&b=%C3%A9_-.*%7E";
    let (native, json) = entries(access, multipart, body, "ABIJKZ");
    assert_eq!(part(&native, "I").as_deref(), Some(&*format!("{compact}\n\n")), "{native}");
    assert!(!native.contains("FILE-CONTENT") && !json.contains("FILE-CONTENT"), "{native}{json}");
    assert_eq!(json_body(&json).as_deref(), Some(compact), "{json}");
    // J and K: a header only.
    assert_eq!((part(&native, "J").as_deref(), part(&native, "K").as_deref()), (Some("\n"), Some("\n")), "{native}");

    // A hidden argument is hidden there too.
    let hide = format!("{access}\nSecAction \"id:1,phase:1,pass,nolog,sanitiseArg:'pass word'\"");
    let (native, json) = entries(&hide, multipart, body, "AIZ");
    let hidden = compact.replace("s3cret", "******");
    assert_eq!(part(&native, "I").as_deref(), Some(&*format!("{hidden}\n\n")), "{native}");
    assert_eq!(json_body(&json).as_deref(), Some(&*hidden), "{json}");

    // Another kind of body is written as it is.
    let form = "application/x-www-form-urlencoded";
    let (native, json) = entries(access, form, b"a=1&b=%20x", "AIZ");
    assert_eq!(part(&native, "I").as_deref(), Some("a=1&b=%20x\n\n"), "{native}");
    assert_eq!(json_body(&json).as_deref(), Some("a=1&b=%20x"), "{json}");
    let (native, _) = entries(access, "application/json", b"{\"a\": 1}", "AIZ");
    assert_eq!(part(&native, "I").as_deref(), Some("{\"a\": 1}\n\n"), "{native}");

    // With part C as well, C has the body (the files too) and I is a
    // header.
    let (native, json) = entries(access, multipart, body, "ACIZ");
    assert!(part(&native, "C").unwrap().contains("FILE-CONTENT-0123456789"), "{native}");
    assert_eq!(part(&native, "I").as_deref(), Some("\n"), "{native}");
    assert!(json.contains("FILE-CONTENT-0123456789"), "{json}");
    assert_eq!(json.matches("\"body\"").count(), 1, "{json}");

    // No body, or no access to it: a header.
    let (native, json) = entries(access, form, b"", "AIZ");
    assert_eq!((part(&native, "I").as_deref(), json_body(&json).as_deref()), (Some("\n"), Some("")), "{native}");
    let (native, json) = entries("SecRequestBodyAccess Off", multipart, body, "AIZ");
    assert_eq!((part(&native, "I").as_deref(), json_body(&json).as_deref()), (Some("\n"), Some("")), "{native}");
}
