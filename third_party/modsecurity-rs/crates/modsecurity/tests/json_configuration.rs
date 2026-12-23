//! A configuration written in JSON (`docs/json-configuration.md`), on
//! requests: a text is matched and logged as it is written, also the texts
//! SecLang cannot hold, and every directive does what it does in SecLang.

use std::path::PathBuf;

use modsecurity::{ModSecurity, Rules, RulesBuilder, Transaction};
use serde_json::{Value, json};

/// A `SecRule` with these parts.
fn sec_rule(parts: Value) -> Value {
    let mut rule = json!({"directive": "SecRule"});
    rule.as_object_mut().unwrap().extend(parts.as_object().unwrap().clone());
    rule
}

/// The rules of the directives of `directives`, after `SecRuleEngine On`.
fn rules(directives: Value) -> Rules {
    let mut list = vec![
        json!({"directive": "SecRuleEngine", "value": "On"}),
        json!({"directive": "SecResponseBodyAccess", "value": "On"}),
    ];
    list.extend(directives.as_array().unwrap().iter().cloned());
    let document = json!({"directives": list});
    let mut rules = RulesBuilder::new();
    rules.load_json(document.to_string().as_bytes(), "main.json").unwrap_or_else(|e| panic!("{document}: {e}"));
    rules.build()
}

/// The error of loading `document`.
fn refused(document: &str) -> String {
    let mut rules = RulesBuilder::new();
    rules.load_json(document.as_bytes(), "main.json").expect_err(document).to_string()
}

/// A request with the argument `x`, answered with `body`.
struct Exchange<'a> {
    x: &'a [u8],
    body: &'a [u8],
}

/// What the rules did: the status they answered with, and the messages
/// and the tags of the rules that matched.
#[derive(Debug, Default, PartialEq)]
struct Outcome {
    status: Option<u16>,
    messages: Vec<String>,
    tags: Vec<String>,
}

fn run(rules: &Rules, exchange: &Exchange<'_>) -> Outcome {
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_connection("203.0.113.5", 40000, "10.0.0.2", 443);
    let x: String = exchange.x.iter().map(|b| format!("%{b:02x}")).collect();
    t.process_uri(format!("/?x={x}").as_bytes(), b"GET", b"1.1");
    t.add_request_header(b"Host", b"example.com");
    t.process_request_headers();
    t.process_request_body();
    t.add_response_header(b"Content-Type", b"text/html");
    t.process_response_headers(200, "HTTP/1.1");
    t.append_response_body(exchange.body);
    t.process_response_body();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    Outcome {
        status: t.intervention().map(|it| it.status),
        messages: t.rule_messages().iter().map(|m| text(m.message())).collect(),
        tags: t.rule_messages().iter().flat_map(|m| m.tags().map(text).collect::<Vec<_>>()).collect(),
    }
}

/// The status a request whose `x` is `value` gets from `rules`.
fn status(rules: &Rules, value: &str) -> Option<u16> {
    run(rules, &Exchange { x: value.as_bytes(), body: b"" }).status
}

/// Whether a rule `ARGS:x @streq text` matches a request whose `x` is
/// `value`.
fn streq(text: &str, value: &[u8]) -> bool {
    let rule = sec_rule(json!({
        "variables": [{"name": "ARGS", "key": "x"}],
        "operator": {"name": "streq", "value": text},
        "actions": [{"name": "id", "value": 1}, {"name": "phase", "value": 1}, {"name": "deny"}],
    }));
    run(&rules(json!([rule])), &Exchange { x: value, body: b"" }).status == Some(403)
}

/// The texts SecLang cannot hold, or holds only when written with care: a
/// backslash at the end or before a quote, what looks like a macro, an
/// apostrophe, a line break. Each is matched as it is, and nothing else.
#[test]
fn every_text_is_matched_as_it_is() {
    let texts = [
        "this is a \"quote\"",
        "C:\\dir",
        "C:\\dir\\",
        "a\\\"b",
        "a\\\\b",
        "\\",
        "\"",
        "%{name}",
        "%{TX.x}",
        "%{name",
        "\\%{TX.x}",
        "100%",
        "it's here",
        " spaces around ",
        "a,b|c;d",
        "two\nlines\r\n",
        "tab\there",
        "nul\0here",
        "é ü 日本",
        "@contains x",
        "!@rx a",
    ];
    for text in texts {
        assert!(streq(text, text.as_bytes()), "{text:?} matches itself");
        for other in texts.iter().filter(|other| **other != text) {
            assert!(!streq(text, other.as_bytes()), "{text:?} does not match {other:?}");
        }
    }
    // What a converter to SecLang would have made of them.
    assert!(!streq("C:\\dir", b"C:\\\\dir"));
    assert!(!streq("this is a \"quote\"", b"this is a \\\"quote\\\""));
}

/// The messages, the tags and the other texts of the actions are logged
/// as they are written.
#[test]
fn the_texts_of_actions_are_as_written() {
    let rule = sec_rule(json!({
        "variables": [{"name": "ARGS", "key": "x"}],
        "operator": {"name": "streq", "value": "1"},
        "actions": [
            {"name": "id", "value": 1},
            {"name": "phase", "value": 1},
            {"name": "pass"},
            {"name": "msg", "value": "it's 100% \"here\", %{TX.x} and \\"},
            {"name": "tag", "value": "a,b"},
            {"name": "tag", "value": "it's"},
        ],
    }));
    let outcome = run(&rules(json!([rule])), &Exchange { x: b"1", body: b"" });
    assert_eq!(outcome.messages, ["it's 100% \"here\", %{TX.x} and \\"]);
    assert_eq!(outcome.tags, ["a,b", "it's"]);
}

/// A variable in a text is written as a variable, in a list with the
/// texts around it: its value takes its place when the rule runs.
#[test]
fn variables_in_a_text() {
    let rules = rules(json!([
        {"directive": "SecAction", "actions": [
            {"name": "id", "value": 1},
            {"name": "phase", "value": 1},
            {"name": "pass"},
            {"name": "nolog"},
            {"name": "setvar", "collection": "tx", "key": "expected", "value": ["<", {"name": "REQUEST_HEADERS", "key": "Host"}, ">"]},
        ]},
        sec_rule(json!({
            "variables": [{"name": "ARGS", "key": "x"}],
            "operator": {"name": "streq", "value": [{"name": "TX", "key": "expected"}]},
            "actions": [
                {"name": "id", "value": 2},
                {"name": "phase", "value": 1},
                {"name": "deny"},
                {"name": "msg", "value": ["x is ", {"name": "MATCHED_VAR"}, ", as %{TX.expected}"]},
            ],
        })),
    ]));
    let outcome = run(&rules, &Exchange { x: b"<example.com>", body: b"" });
    assert_eq!(outcome.status, Some(403));
    assert_eq!(outcome.messages, ["x is <example.com>, as %{TX.expected}"]);
    assert_eq!(run(&rules, &Exchange { x: b"example.com", body: b"" }), Outcome::default());
}

/// `setvar` with each of its operations, a chain of three rules, a negated
/// operator, transformations, a counted and an excluded variable.
#[test]
fn the_parts_of_a_rule() {
    let setvar = |key: &str, rest: Value| {
        let mut action = json!({"name": "setvar", "collection": "tx", "key": key});
        action.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
        action
    };
    let rules = rules(json!([
        {"directive": "SecAction", "actions": [
            {"name": "id", "value": 1},
            {"name": "phase", "value": 1},
            {"name": "pass"},
            {"name": "nolog"},
            setvar("one", json!({})),
            setvar("score", json!({"value": 5})),
            setvar("score", json!({"op": "add", "value": "10"})),
            setvar("score", json!({"op": "subtract", "value": [{"name": "TX", "key": "one"}]})),
            setvar("gone", json!({"op": "set", "value": "x"})),
            setvar("gone", json!({"op": "unset"})),
        ]},
        // TX:score is 14, TX:gone is not set, and `x` in lower case is
        // not `guest`.
        sec_rule(json!({
            "variables": [{"name": "TX", "key": "score"}],
            "operator": {"name": "eq", "value": 14},
            "actions": [{"name": "id", "value": 2}, {"name": "phase", "value": 1}, {"name": "deny"}, {"name": "status", "value": 418}],
            "chain": {
                "variables": [{"name": "TX", "key": "gone", "count": true}],
                "operator": {"name": "eq", "value": 0},
                "chain": {
                    "variables": [{"name": "ARGS"}, {"name": "ARGS", "key": "y", "exclude": true}],
                    "operator": {"name": "streq", "value": "guest", "negated": true},
                    "actions": [{"name": "t", "value": "none"}, {"name": "t", "value": "lowercase"}],
                },
            },
        })),
    ]));
    assert_eq!(status(&rules, "ADMIN"), Some(418));
    assert_eq!(status(&rules, "Guest"), None);
}

/// The directives other than rules: settings, the default actions,
/// markers, and the rules of another file updated and removed, also by a
/// text SecLang cannot hold.
#[test]
fn the_other_directives() {
    let deny = |id: u64, value: &str, more: Value| {
        let mut actions = vec![json!({"name": "id", "value": id}), json!({"name": "phase", "value": 1})];
        actions.extend(more.as_array().unwrap().iter().cloned());
        sec_rule(json!({
            "variables": [{"name": "ARGS"}],
            "operator": {"name": "streq", "value": value},
            "actions": actions,
        }))
    };
    let rules = rules(json!([
        // `block` is what the default actions say.
        {"directive": "SecDefaultAction", "actions": [
            {"name": "phase", "value": 1}, {"name": "log"}, {"name": "deny"}, {"name": "status", "value": 406},
        ]},
        deny(1, "blocked", json!([{"name": "block"}])),
        // Skipped: the rules up to the marker.
        {"directive": "SecAction", "actions": [
            {"name": "id", "value": 2}, {"name": "phase", "value": 1}, {"name": "pass"}, {"name": "nolog"},
            {"name": "skipAfter", "value": "END \"HERE\""},
        ]},
        deny(3, "skipped", json!([{"name": "deny"}])),
        {"directive": "SecMarker", "value": "END \"HERE\""},
        // Removed by its message, by its tag, by its id.
        deny(4, "by-msg", json!([{"name": "deny"}, {"name": "msg", "value": "a \"quoted\" message, with %{TX.x}"}])),
        deny(5, "by-tag", json!([{"name": "deny"}, {"name": "tag", "value": "it's a tag"}])),
        deny(6, "by-id", json!([{"name": "deny"}])),
        {"directive": "SecRuleRemoveByMsg", "value": "a \"quoted\" message, with %{TX.x}"},
        {"directive": "SecRuleRemoveByTag", "value": "it's a tag"},
        {"directive": "SecRuleRemoveById", "value": "6 100-200"},
        // Updated: an argument it no longer inspects, and its status.
        deny(7, "updated", json!([{"name": "deny"}])),
        {"directive": "SecRuleUpdateTargetById", "value": 7, "variables": [{"name": "ARGS", "key": "x", "exclude": true}]},
    ]));
    assert_eq!(status(&rules, "blocked"), Some(406));
    assert_eq!(status(&rules, "skipped"), None);
    assert_eq!(status(&rules, "by-msg"), None);
    assert_eq!(status(&rules, "by-tag"), None);
    assert_eq!(status(&rules, "by-id"), None);
    assert_eq!(status(&rules, "updated"), None);

    // A rule given another target and other actions: it inspects the
    // Host header too, and answers 402.
    let rules = self::rules(json!([
        deny(8, "example.com", json!([{"name": "deny"}])),
        {"directive": "SecRuleUpdateTargetById", "value": "8", "variables": [{"name": "REQUEST_HEADERS", "key": "Host"}]},
        {"directive": "SecRuleUpdateActionById", "value": 8, "actions": [{"name": "deny"}, {"name": "status", "value": 402}]},
    ]));
    assert_eq!(status(&rules, "anything"), Some(402));

    // A setting takes one of its words in any case, or its text; a number
    // may be a number.
    let mut builder = RulesBuilder::new();
    let settings = json!({"directives": [
        {"directive": "secruleengine", "value": "detectiononly"},
        {"directive": "SecRequestBodyLimit", "value": 1000},
        {"directive": "SecRequestBodyNoFilesLimit", "value": "2000"},
        {"directive": "SecArgumentSeparator", "value": ";"},
        {"directive": "SecResponseBodyMimeType", "value": "text/plain text/html"},
        {"directive": "SecResponseBodyMimeTypesClear"},
        {"directive": "SecWebAppId", "value": "the \"shop\""},
        deny(1, "a", json!([{"name": "deny"}])),
    ]});
    assert_eq!(builder.load_json(settings.to_string().as_bytes(), "settings.json").unwrap(), 1);
    // The engine only detects: a request that matches goes on.
    assert_eq!(status(&builder.build(), "a"), None);
}

/// What a document cannot be, with where: the line and the column of the
/// JSON error, or of the directive that is refused with the part of it.
#[test]
fn errors_say_where() {
    let at = |line, column, message: &str| {
        format!("Rules error. File: main.json. Line: {line}. Column: {column}. {message}")
    };
    // Every case that is not refused as expected.
    let mut wrong = Vec::new();
    let mut check = |document: &str, expected: String| {
        let error = refused(document);
        if error != expected {
            wrong.push(format!("{document}\n  {error}\n  {expected}"));
        }
    };
    let invalid = |message: &str| format!("Invalid JSON configuration: {message}");
    check("{\"directives\": [\n  {\"actions\": [}\n]}", at(2, 16, &invalid("expected value.")));
    check("{\"directives\": {}}", at(1, 15, &invalid("invalid type: map, expected a sequence.")));
    check("{\"rules\": []}", at(1, 8, &invalid("unknown field `rules`, expected `directives`.")));
    check("\u{feff}{}", at(1, 1, &invalid("expected value.")));
    check("{\"directives\": []} x", at(1, 20, &invalid("trailing characters.")));

    // In a directive: the position in the file, not in the directive.
    let second = |directive: &str| {
        format!("{{\"directives\": [\n  {{\"directive\": \"SecMarker\", \"value\": \"m\"}},\n  {directive}\n]}}")
    };
    check(
        &second("{\"operators\": 1}"),
        at(
            3,
            14,
            &invalid(
                "unknown field `operators`, expected one of `directive`, `value`, `variables`, `operator`, `actions`, `chain`.",
            ),
        ),
    );
    check(
        &second("{\"directive\": \"SecAction\", \"actions\": [\n {\"name\": \"msg\", \"value\": 1.5}]}"),
        at(
            4,
            29,
            &invalid(
                "invalid type: floating point `1.5`, expected a string, a whole number, or a list of strings and variables.",
            ),
        ),
    );
    check(
        &second("{\"directive\": \"SecAction\", \"actions\": [{\"name\": \"msg\", \"value\": [\"a\", 1]}]}"),
        at(3, 73, &invalid("invalid type: integer `1`, expected a string or a variable.")),
    );

    // What the directive says: which one it is, and its part.
    let mut in_directive = |directive: Value, message: &str| {
        check(&second(&directive.to_string()), at(3, 3, &format!("directives[1]: {message}")));
    };
    in_directive(json!({"value": "On"}), "a directive needs its name, `directive`");
    in_directive(json!({"directive": "SecRuleEngin", "value": "On"}), "Unknown directive: SecRuleEngin");
    in_directive(json!({"directive": "SecRuleEngine", "value": "Maybe"}), "Invalid value for SecRuleEngine: Maybe");
    in_directive(json!({"directive": "SecRuleEngine"}), "SecRuleEngine needs `value`");
    in_directive(json!({"directive": "SecRuleEngine", "value": "On", "actions": []}), "SecRuleEngine has no `actions`");
    in_directive(json!({"directive": "SecAuditLog", "value": ""}), "Invalid value for SecAuditLog: \"\"");
    in_directive(
        json!({"directive": "SecResponseBodyMimeTypesClear", "value": "x"}),
        "SecResponseBodyMimeTypesClear has no `value`",
    );
    in_directive(
        json!({"directive": "SecRequestBodyLimit", "value": "many"}),
        "Failed to parse SecRequestBodyLimit: Invalid number format (not numeric)",
    );
    in_directive(
        json!({"directive": "SecWebAppId", "value": [{"name": "TX", "key": "a"}]}),
        "this value cannot hold a variable",
    );
    in_directive(json!({"directive": "SecAction"}), "SecAction needs `actions`");
    in_directive(json!({"directive": "SecAction", "actions": [], "chain": {}}), "SecAction has no `chain`");
    in_directive(
        json!({"directive": "SecDefaultAction", "actions": [{"name": "log"}]}),
        "SecDefaultAction must specify a disruptive action.",
    );
    in_directive(
        json!({"directive": "SecRuleUpdateTargetById", "value": "x", "variables": [{"name": "ARGS"}]}),
        "SecRuleUpdateTargetById: failed to load:The input \"x\" does not seems to be a valid rule id..",
    );
    in_directive(
        json!({"directive": "SecRuleUpdateTargetByTag", "value": "t"}),
        "SecRuleUpdateTargetByTag needs `variables`",
    );
    in_directive(
        json!({"directive": "SecRuleUpdateActionById", "value": 1, "actions": [{"name": "id", "value": 2}]}),
        "SecRuleUpdateActionById: the action `id' of a rule cannot be updated.",
    );

    let with_operator = |operator: Value| sec_rule(json!({"variables": [{"name": "ARGS"}], "operator": operator}));
    in_directive(with_operator(json!({"name": "containz", "value": "x"})), "operator: Unknown operator: @containz");
    in_directive(with_operator(json!({"name": "@contains", "value": "x"})), "operator: Unknown operator: @@contains");
    in_directive(with_operator(json!({"name": "contains"})), "operator: The operator contains needs a parameter.");
    in_directive(
        with_operator(json!({"name": "detectSQLi", "value": "x"})),
        "operator: The operator @detectSQLi takes no parameter.",
    );
    in_directive(sec_rule(json!({"operator": {"name": "rx", "value": "a"}})), "SecRule needs `variables`");
    in_directive(sec_rule(json!({"variables": [{"name": "ARGS"}]})), "SecRule needs `operator`");
    in_directive(
        sec_rule(json!({"variables": [{"name": "ARGS"}], "operator": {"name": "rx", "value": "a"}, "value": 1})),
        "SecRule has no `value`",
    );
    let with_variable = |variable: Value| {
        sec_rule(json!({"variables": [{"name": "ARGS"}, variable], "operator": {"name": "rx", "value": "a"}}))
    };
    in_directive(with_variable(json!({"name": "ARGZ"})), "variables[1]: Expecting a variable, got: ARGZ");
    in_directive(with_variable(json!({"name": "ARGS:x"})), "variables[1]: Expecting a variable, got: ARGS:x");
    in_directive(
        with_variable(json!({"name": "ARGS", "key": "a", "regex": "a"})),
        "variables[1]: a variable has a key or a regex, not both",
    );
    in_directive(
        with_variable(json!({"name": "ARGS", "exclude": true, "count": true})),
        "variables[1]: a variable is excluded or counted, not both",
    );
    let with_action =
        |action: Value| json!({"directive": "SecAction", "actions": [{"name": "id", "value": 7}, action]});
    in_directive(with_action(json!({"name": "denny"})), "actions[1]: Expecting an action, got: denny");
    in_directive(with_action(json!({"name": "deny", "value": 1})), "actions[1]: Expecting an action, got: deny:1");
    in_directive(
        with_action(json!({"name": "status", "value": "abc"})),
        "actions[1]: Expecting an action, got: status:abc",
    );
    in_directive(with_action(json!({"name": "phase", "value": 7})), "actions[1]: Unknown phase: 7");
    in_directive(
        with_action(json!({"name": "status", "value": [{"name": "TX", "key": "s"}]})),
        "actions[1]: this value cannot hold a variable",
    );
    in_directive(
        with_action(json!({"name": "msg", "value": [{"name": "TX", "key": "s", "count": true}]})),
        "actions[1]: a variable in a text is not excluded or counted",
    );
    in_directive(
        with_action(json!({"name": "msg", "value": "m", "key": "k"})),
        "actions[1]: the action msg has no `key` and no `op`",
    );
    in_directive(
        with_action(json!({"name": "msg", "value": "m", "collection": "tx"})),
        "actions[1]: the action msg has no `collection`",
    );
    in_directive(with_action(json!({"name": "setvar", "key": "k"})), "actions[1]: setvar needs a `collection`");
    in_directive(with_action(json!({"name": "setvar", "collection": "tx"})), "actions[1]: setvar needs a `key`");
    in_directive(
        with_action(json!({"name": "setvar", "collection": "tx", "key": "k", "op": "add"})),
        "actions[1]: setvar with this `op` needs a `value`",
    );
    in_directive(
        with_action(json!({"name": "setvar", "collection": "tx", "key": "k", "op": "unset", "value": 1})),
        "actions[1]: setvar with the `op` unset has no `value`",
    );
    in_directive(with_action(json!({"name": "chain"})), "actions[1]: the rule that continues a rule is its `chain`");

    // In the rules of a chain: which one.
    let with_chain = |third: Value| {
        sec_rule(json!({
            "variables": [{"name": "ARGS"}],
            "operator": {"name": "rx", "value": "a"},
            "actions": [{"name": "id", "value": 7}],
            "chain": {"variables": [{"name": "ARGS"}], "operator": {"name": "rx", "value": "b"}, "chain": third},
        }))
    };
    in_directive(
        with_chain(json!({"actions": [{"name": "pass"}]})),
        "chain: chain: a rule of a chain needs `variables`",
    );
    in_directive(
        with_chain(json!({"variables": [{"name": "ARGS"}], "operator": {"name": "rx", "value": "("}})),
        "chain: chain: operator: Invalid regular expression: (",
    );
    in_directive(
        with_chain(
            json!({"directive": "SecRule", "variables": [{"name": "ARGS"}], "operator": {"name": "rx", "value": "c"}}),
        ),
        "chain: chain: a rule of a chain has no `directive`",
    );
    in_directive(
        with_chain(
            json!({"variables": [{"name": "ARGS"}], "operator": {"name": "rx", "value": "c"}, "actions": [{"name": "nosuch"}]}),
        ),
        "chain: chain: actions[0]: Expecting an action, got: nosuch",
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));

    // What adding a rule refuses is said as for a rule of SecLang.
    let disruptive = with_chain(
        json!({"variables": [{"name": "ARGS"}], "operator": {"name": "rx", "value": "c"}, "actions": [{"name": "deny"}]}),
    );
    assert_eq!(
        refused(&json!({"directives": [disruptive]}).to_string()),
        "Disruptive actions can only be specified by chain starter rules."
    );
    let no_id = sec_rule(json!({"variables": [{"name": "ARGS"}], "operator": {"name": "rx", "value": "a"}}));
    assert_eq!(
        refused(&format!("{{\"directives\": [\n\n{no_id}]}}")),
        "Rules must have an ID. File: main.json at line: 3"
    );
}

/// The examples of `docs/json-configuration.md` do what the document
/// says.
#[test]
fn the_examples_of_the_document() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/json-configuration.md");
    let text = std::fs::read_to_string(path).unwrap();
    let blocks: Vec<&str> = text.split("```json\n").skip(1).map(|rest| rest.split("```").next().unwrap()).collect();
    let [document, settings, chain, text_action] = blocks[..] else { panic!("{} examples", blocks.len()) };

    // The first document.
    let mut builder = RulesBuilder::new();
    assert_eq!(builder.load_json(document.as_bytes(), "document.json").unwrap(), 1);
    let rules = builder.build();
    let denied = run(&rules, &Exchange { x: b"1", body: b"<p>this is a \"quote\"</p>" });
    assert_eq!(denied.status, Some(403));
    assert_eq!(denied.messages, ["The response has a \"quote\""]);
    assert_eq!(run(&rules, &Exchange { x: b"1", body: b"<p>this is a quote</p>" }), Outcome::default());

    // The settings, one on each line: all but the ones that name a file.
    let mut listed = 0;
    for line in settings.lines() {
        let directive: Value = serde_json::from_str(line).unwrap();
        if !["SecAuditLog", "Include"].contains(&directive["directive"].as_str().unwrap()) {
            let document = json!({"directives": [directive]}).to_string();
            RulesBuilder::new()
                .load_json(document.as_bytes(), "settings.json")
                .unwrap_or_else(|e| panic!("{line}: {e}"));
            listed += 1;
        }
    }
    assert_eq!(listed, 5);

    // The chain.
    let chained = self::rules(json!([serde_json::from_str::<Value>(chain).unwrap()]));
    let denied = |method: &str, uri: &str, client: &str| {
        let ms = ModSecurity::new();
        let mut t = Transaction::new(&ms, &chained, None);
        t.process_connection(client, 40000, "10.0.0.2", 443);
        t.process_uri(uri.as_bytes(), method.as_bytes(), b"1.1");
        t.process_request_headers();
        t.process_request_body();
        t.intervention().is_some()
    };
    assert!(denied("POST", "/login", "203.0.113.5"));
    assert!(!denied("POST", "/login", "10.1.2.3"));
    assert!(!denied("GET", "/login", "203.0.113.5"));
    assert!(!denied("POST", "/search", "203.0.113.5"));

    // The action with variables in its text.
    let action: Value = serde_json::from_str(text_action).unwrap();
    let rule = json!({"directive": "SecAction", "actions": [
        {"name": "id", "value": 1}, {"name": "phase", "value": 1}, {"name": "pass"},
        {"name": "setvar", "collection": "tx", "key": "score", "value": 7}, action,
    ]});
    let outcome = run(&self::rules(json!([rule])), &Exchange { x: b"1", body: b"" });
    assert_eq!(outcome.messages, ["Score 7 for 203.0.113.5"]);
}

/// A directory of this test's own, removed when the test ends.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("modsec-json-configuration-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const DENY_ADMIN: &str = r#"{"directives": [
  {
    "directive": "SecRule",
    "variables": [{"name": "ARGS", "key": "x"}],
    "operator": {"name": "streq", "value": "admin"},
    "actions": [{"name": "id", "value": 20}, {"name": "phase", "value": 1}, {"name": "block"}, {"name": "tag", "value": "custom"}]
  }
]}"#;

/// A file named `*.json` is loaded as a configuration in JSON wherever a
/// file is loaded: by name, and by the `Include` of a configuration of
/// either kind, whose other directives apply to its rules as to any rule.
#[test]
fn json_and_seclang_files_include_each_other() {
    let dir = Dir::new("include");
    let json = dir.write("custom.JSON", DENY_ADMIN);
    let main = dir.write(
        "main.conf",
        "SecRuleEngine On\n\
         SecDefaultAction \"phase:1,log,deny,status:406\"\n\
         SecRule ARGS:x \"@streq first\" \"id:10,phase:1,pass,chain\"\n\
         Include custom.JSON\n\
         SecRule ARGS:x \"@streq other\" \"id:30,phase:1,deny,status:402\"\n",
    );
    let mut builder = RulesBuilder::new();
    assert_eq!(builder.load_file(&main).unwrap(), 3);
    let rules = builder.build();
    // `block` is the `deny` of `SecDefaultAction`. The rule of the file is
    // a rule of its own: not the rest of the chain before it.
    let outcome = run(&rules, &Exchange { x: b"admin", body: b"" });
    assert_eq!((outcome.status, outcome.tags), (Some(406), vec!["custom".to_string()]));
    assert_eq!(status(&rules, "other"), Some(402));

    // The rules of the file are removed as the others.
    let mut builder = RulesBuilder::new();
    builder.load_file(&main).unwrap();
    builder.load("SecRuleRemoveByTag custom\n").unwrap();
    assert_eq!(status(&builder.build(), "admin"), None);

    // A JSON document includes files of both kinds, from its directory.
    dir.write("more.conf", "SecRule ARGS:x \"@streq more\" \"id:40,phase:1,deny,status:409\"\n");
    let outer = dir.write(
        "outer.json",
        r#"{"directives": [
            {"directive": "SecRuleEngine", "value": "On"},
            {"directive": "Include", "value": "custom.JSON"},
            {"directive": "Include", "value": "more.conf"}
        ]}"#,
    );
    let mut builder = RulesBuilder::new();
    assert_eq!(builder.load_file(&outer).unwrap(), 2);
    let rules = builder.build();
    // (`block` without default actions lets the request go on.)
    assert_eq!(run(&rules, &Exchange { x: b"admin", body: b"" }).tags, ["custom"]);
    assert_eq!(status(&rules, "more"), Some(409));

    // The file alone. An id is used once, by a rule of either kind of file.
    let mut builder = RulesBuilder::new();
    assert_eq!(builder.load_file(&json).unwrap(), 1);
    let error = builder.load("SecRule ARGS \"@rx a\" \"id:20,phase:1,pass\"\n").unwrap_err().to_string();
    assert_eq!(error, "Rule id: 20 is duplicated");

    // An error has the name of its file and the place in it, also in a
    // file that another includes.
    let broken = dir.write(
        "broken.json",
        "{\"directives\": [\n  {\"directive\": \"SecAction\", \"actions\": [{\"name\": \"nosuch\"}]}\n]}",
    );
    let expected = format!(
        "Rules error. File: {}. Line: 2. Column: 3. directives[0]: actions[0]: Expecting an action, got: nosuch",
        broken.display()
    );
    for outer in [
        dir.write("outer.conf", "Include broken.json\n"),
        dir.write("outer2.json", r#"{"directives": [{"directive": "Include", "value": "broken.json"}]}"#),
    ] {
        assert_eq!(RulesBuilder::new().load_file(&outer).unwrap_err().to_string(), expected);
    }
    let missing = dir.write("missing.json", r#"{"directives": [{"directive": "Include", "value": "nosuch.conf"}]}"#);
    let error = RulesBuilder::new().load_file(&missing).unwrap_err().to_string();
    assert!(error.contains("Line: 1. Column: 17. directives[0]: nosuch.conf: Not able to open file."), "{error}");
}
