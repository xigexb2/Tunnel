//! The grammar, one form or quirk at a time: the syntax tree of each
//! input, inline (`common::render`, which also checks that reading the
//! input at once and statement by statement agree). The quirks are those
//! the comments of `src/seclang.pest` describe.

mod common;

use common::render;
use insta::assert_snapshot;

/// Blank lines, white space and comments: no statement.
#[test]
fn blank_lines_and_comments_only() {
    assert_snapshot!(render(b"\n  \t\n# a comment\n\r\n"), @"");
}

/// A directive cut short by the end of its line.
#[test]
fn an_error_at_the_end_of_a_line() {
    assert_snapshot!(render(b"SecAction \"id:1\"\nSecRule ARGS \n"), @r#"
        @0..16 Action
          @11..15 id "id:1"
        error @30: Unexpected end of line.
    "#);
}

/// A character where the grammar takes none.
#[test]
fn an_error_on_a_character() {
    assert_snapshot!(render(b"SecAction \"id:1\"\nSecRule ARGS \"@rx a\" \"id:2\" x\n"), @r#"
        @0..16 Action
          @11..15 id "id:1"
        error @45: Invalid input: x
    "#);
}

/// A backslash at the end of a line continues the directive (`cont`), also inside a quoted action list.
#[test]
fn line_continuation() {
    assert_snapshot!(render(b"SecRule ARGS \\\n    \"@rx a\" \\\n    \"id:1,\\\n    pass\"\n"), @r#"
        @0..50 Rule
          @8..12 target ARGS
          @19..26 operator @rx raw "@rx a" (quoted) param ["a"]
          @34..38 id "id:1"
          @45..49 pass "pass"
    "#);
}

/// A carriage return before the line feed is part of the line end, also at the end of a setting (`line_end`).
#[test]
fn crlf_line_ends() {
    assert_snapshot!(render(b"SecRuleEngine On\r\nSecAction \"id:1,pass\"\r\nSecFoo bar\r\r\n"), @r#"
        @0..16 Setting SecRuleEngine rest " On" word "On"
        @18..39 Action
          @29..33 id "id:1"
          @34..38 pass "pass"
        @41..51 Setting SecFoo rest " bar" unknown
    "#);
}

/// `# SecRule ... \` comments out the lines it continues on, up to the first line that does not end with a backslash (`comment`).
#[test]
fn a_commented_out_rule_comments_out_its_continuation_lines() {
    assert_snapshot!(render(b"# SecRule ARGS \"@rx a\" \\\n  \"id:1,\\\n  pass\"\nSecAction \"id:2\"\n"), @r#"
        @43..59 Action
          @54..58 id "id:2"
    "#);
}

/// The line feeds after the first line of a commented out rule are part of it (`comment_gap`): the next line is commented out too.
#[test]
fn a_commented_out_rule_with_blank_lines_after_it() {
    assert_snapshot!(render(b"#SecRule ARGS \"@rx a\" \\\n\n  \"id:1,pass\"\nSecAction \"id:2\"\n"), @r#"
        @39..55 Action
          @50..54 id "id:2"
    "#);
}

#[test]
fn a_commented_out_action() {
    assert_snapshot!(render(b"# SecAction \\\n  \"id:1,pass\"\nSecAction \"id:2\"\n"), @r#"
        @28..44 Action
          @39..43 id "id:2"
    "#);
}

/// A comment that is not a `SecRule` or `SecAction` ends at its line, backslash or not.
#[test]
fn another_comment_ends_at_its_line() {
    assert_snapshot!(render(b"# a note \\\nSecAction \"id:2\"\n"), @r#"
        @11..27 Action
          @22..26 id "id:2"
    "#);
}

/// After a rule without actions on its line, the next line may hold its actions (`rule_end`)...
#[test]
fn actions_on_the_next_line() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\n  \"id:1,pass\"\n"), @r#"
        @0..34 Rule
          @8..12 target ARGS
          @13..20 operator @rx raw "@rx a" (quoted) param ["a"]
          @24..28 id "id:1"
          @29..33 pass "pass"
    "#);
}

/// ... unless it is a directive or a comment.
#[test]
fn a_directive_or_comment_on_the_next_line_is_not_actions() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\nSecAction \"id:2\"\nSecRule ARGS \"@rx b\"\n# id:3\nSecRule ARGS \"@rx c\"\nInclude x.conf\n"), @r#"
        @0..20 Rule
          @8..12 target ARGS
          @13..20 operator @rx raw "@rx a" (quoted) param ["a"]
          (no actions)
        @21..37 Action
          @32..36 id "id:2"
        @38..58 Rule
          @46..50 target ARGS
          @51..58 operator @rx raw "@rx b" (quoted) param ["b"]
          (no actions)
        @66..86 Rule
          @74..78 target ARGS
          @79..86 operator @rx raw "@rx c" (quoted) param ["c"]
          (no actions)
        @87..101 Setting Include rest " x.conf" value "x.conf" (form 0)
    "#);
}

#[test]
fn actions_right_after_the_operator() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\"id:1\"\n"), @r#"
        @0..26 Rule
          @8..12 target ARGS
          @13..20 operator @rx raw "@rx a" (quoted) param ["a"]
          @21..25 id "id:1"
    "#);
}

/// No actions, and an empty action list, are told apart.
#[test]
fn a_rule_without_actions() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\"\nSecRule ARGS \"@rx b\" \"\"\nSecAction \"\"\n"), @r#"
        @0..20 Rule
          @8..12 target ARGS
          @13..20 operator @rx raw "@rx a" (quoted) param ["a"]
          (no actions)
        @21..44 Rule
          @29..33 target ARGS
          @34..41 operator @rx raw "@rx b" (quoted) param ["b"]
          (empty action list)
        @45..57 Action
          (empty action list)
    "#);
}

#[test]
fn keywords_in_any_case() {
    assert_snapshot!(render(b"secrule ARGS a \"id:1\"\nSECACTION \"id:2\"\nsecruleengine On\n"), @r#"
        @0..21 Rule
          @8..12 target ARGS
          @13..14 operator (no name) raw "a" param ["a"]
          @16..20 id "id:1"
        @22..38 Action
          @33..37 id "id:2"
        @39..55 Setting secruleengine rest " On" word "On"
    "#);
}

/// `SecRuleScript` takes a path, plain or quoted (`value`), with optional actions.
#[test]
fn sec_rule_script() {
    assert_snapshot!(render(b"SecRuleScript a.lua\nSecRuleScript \"b c.lua\" \"id:1\"\nSecRuleScript \"\'d e.lua\'\" \"id:2\"\n"), @r#"
        @0..19 Script "a.lua" @14..19
          (no actions)
        @20..50 Script "b c.lua" (quoted) @34..43
          @45..49 id "id:1"
        @51..83 Script "d e.lua" (quoted) @65..76
          @78..82 id "id:2"
    "#);
}

/// `SecRuleUpdateTargetBy{Id,Tag,Msg}`: the selector is a word, a quoted value or a word in single quotes (`update_value`).
/// A word in single quotes holds no white space: see `a_selector_in_single_quotes_is_one_word`.
#[test]
fn update_target() {
    assert_snapshot!(render(b"SecRuleUpdateTargetById 1 !ARGS:x\nSecRuleUpdateTargetByTag \'a\' ARGS\nSecRuleUpdateTargetByMsg \"a msg\" \"ARGS|!ARGS:y\"\nsecruleupdatetargetbyid 2-3 ARGS\n"), @r#"
        @0..33 UpdateTarget by Id "1" @24..25
          @26..33 target !ARGS key "x"
        @34..67 UpdateTarget by Tag "a" @59..62
          @63..67 target ARGS
        @68..115 UpdateTarget by Msg "a msg" (quoted) @93..100
          @102..106 target ARGS
          @107..114 target !ARGS key "y"
        @116..148 UpdateTarget by Id "2-3" @140..143
          @144..148 target ARGS
    "#);
}

#[test]
fn a_selector_in_single_quotes_is_one_word() {
    assert_snapshot!(render(b"SecRuleUpdateTargetByTag \'a b\' ARGS\n"), @r#"
        error @29: Invalid input: ' ARGS
    "#);
}

/// A longer keyword is a setting.
#[test]
fn update_by_needs_white_space_after_it() {
    assert_snapshot!(render(b"SecRuleUpdateTargetByIdx 1 ARGS\n"), @r#"
        @0..31 Setting SecRuleUpdateTargetByIdx rest " 1 ARGS" unknown
    "#);
}

#[test]
fn update_action() {
    assert_snapshot!(render(b"SecRuleUpdateActionById 1 \"t:none,pass\"\nSecRuleUpdateActionById 2:3 deny\n"), @r#"
        @0..39 UpdateAction "1" @24..25
          @27..33 t "t:none"
          @34..38 pass "pass"
        @40..72 UpdateAction "2:3" @64..67
          @68..72 deny "deny"
    "#);
}

/// Every other directive is a keyword and the rest of its line (`setting`).
#[test]
fn settings() {
    assert_snapshot!(render(b"SecRuleEngine On\nSecAuditLogParts ABIJDEFHZ\nSecResponseBodyMimeTypesClear\nInclude rules/*.conf\nSecMarker \"END\"\nSecUnknown  a \"b\" \\ c  \n"), @r#"
        @0..16 Setting SecRuleEngine rest " On" word "On"
        @17..43 Setting SecAuditLogParts rest " ABIJDEFHZ" value "ABIJDEFHZ" (form 0)
        @44..73 Setting SecResponseBodyMimeTypesClear rest "" word ""
        @74..94 Setting Include rest " rules/*.conf" value "rules/*.conf" (form 0)
        @95..110 Setting SecMarker rest " \"END\"" value "END" (form 0)
        @111..134 Setting SecUnknown rest "  a \"b\" \\ c  " unknown
    "#);
}

/// A directive with a grammar of its own that does not parse is an error where it stops (`structured`); a longer keyword is a setting.
#[test]
fn a_structured_directive_that_does_not_parse_is_not_a_setting() {
    assert_snapshot!(render(b"SecRuleFoo bar\nSecActionX y\nSecAction\n"), @r#"
        @0..14 Setting SecRuleFoo rest " bar" unknown
        @15..27 Setting SecActionX rest " y" unknown
        error @28: Invalid input: SecAction
    "#);
}

/// Variables: `|` or `,` between them, `!` and `&`, `:` or `.` before a selector, in quotes or not.
#[test]
fn variables() {
    assert_snapshot!(render(b"SecRule ARGS|!ARGS:a,&TX:b|TX.c x \"id:1\"\nSecRule \"REQUEST_HEADERS:User-Agent|ARGS\" x \"id:2\"\n"), @r#"
        @0..40 Rule
          @8..12 target ARGS
          @13..20 target !ARGS key "a"
          @21..26 target &TX key "b"
          @27..31 target TX key "c"
          @32..33 operator (no name) raw "x" param ["x"]
          @35..39 id "id:1"
        @41..91 Rule
          @50..76 target REQUEST_HEADERS key "User-Agent"
          @77..81 target ARGS
          @83..84 operator (no name) raw "x" param ["x"]
          @86..90 id "id:2"
    "#);
}

/// A key may hold an escaped quote; in single quotes it may hold spaces, `,` and `|` (`key_quoted`); a regular expression is between slashes, also in single quotes.
#[test]
fn selectors() {
    assert_snapshot!(render(b"SecRule ARGS:a\\\"b x \"id:1\"\nSecRule ARGS:\'a b,c|d\' x \"id:2\"\nSecRule ARGS:/^a/|ARGS:\'/^b/\' x \"id:3\"\n"), @r#"
        @0..26 Rule
          @8..17 target ARGS key "a\\\"b"
          @18..19 operator (no name) raw "x" param ["x"]
          @21..25 id "id:1"
        @27..58 Rule
          @35..49 target ARGS key "a b,c|d"
          @50..51 operator (no name) raw "x" param ["x"]
          @53..57 id "id:2"
        @59..97 Rule
          @67..76 target ARGS regex "^a"
          @77..88 target ARGS regex "^b"
          @89..90 operator (no name) raw "x" param ["x"]
          @92..96 id "id:3"
    "#);
}

/// Text in the form of a regular expression is not a key, also when it is not a valid one (`'/a b/'`).
#[test]
fn a_regular_expression_in_single_quotes_is_not_a_key() {
    assert_snapshot!(render(b"SecRule ARGS:\'/a b/\' x \"id:1\"\n"), @r#"
        error @23: Invalid input: "id:1"
    "#);
}

/// An operator is `@name` and a parameter, or a parameter alone (a regular expression); `!` negates it.
/// Unquoted, `@name` takes what follows the space as its parameter: `@detectSQLi "id:3"` has the parameter `"id:3"`, and no actions.
#[test]
fn operators() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a b\" \"id:1\"\nSecRule ARGS \"!@streq x\" \"id:2\"\nSecRule ARGS @detectSQLi \"id:3\"\nSecRule ARGS !@eq 1\nSecRule ARGS ^a$ \"id:4\"\nSecRule ARGS \"@unconditionalMatch \" \"id:5\"\nSecRule ARGS \"\" \"id:6\"\n"), @r#"
        @0..29 Rule
          @8..12 target ARGS
          @13..22 operator @rx raw "@rx a b" (quoted) param ["a b"]
          @24..28 id "id:1"
        @30..61 Rule
          @38..42 target ARGS
          @43..54 operator ! @streq raw "@streq x" (quoted) param ["x"]
          @56..60 id "id:2"
        @62..93 Rule
          @70..74 target ARGS
          @75..93 operator @detectSQLi raw "@detectSQLi \"id:3\"" param ["\"id:3\""]
          (no actions)
        @94..113 Rule
          @102..106 target ARGS
          @107..113 operator ! @eq raw "@eq 1" param ["1"]
          (no actions)
        @114..137 Rule
          @122..126 target ARGS
          @127..130 operator (no name) raw "^a$" param ["^a$"]
          @132..136 id "id:4"
        @138..180 Rule
          @146..150 target ARGS
          @151..173 operator @unconditionalMatch raw "@unconditionalMatch " (quoted) param []
          @175..179 id "id:5"
        @181..203 Rule
          @189..193 target ARGS
          @194..196 operator (no name) raw "" (quoted) param []
          @198..202 id "id:6"
    "#);
}

/// `@word` followed by something else than white space, a quote or the line end starts a parameter (`op_name`).
#[test]
fn an_at_word_not_followed_by_white_space_is_a_parameter() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx(a)\" \"id:1\"\nSecRule ARGS @rx(a) \"id:2\"\n"), @r#"
        @0..28 Rule
          @8..12 target ARGS
          @13..21 operator (no name) raw "@rx(a)" (quoted) param ["@rx(a)"]
          @23..27 id "id:1"
        @29..55 Rule
          @37..41 target ARGS
          @42..48 operator (no name) raw "@rx(a)" param ["@rx(a)"]
          @50..54 id "id:2"
    "#);
}

/// The texts between macros keep their escapes, backslash included; a `%` that does not start a macro is text.
#[test]
fn operator_parameter_escapes() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx a\\\"b\\\\c\\%{d} 100%\" \"id:1\"\nSecRule ARGS a\\ b \"id:2\"\n"), @r#"
        @0..43 Rule
          @8..12 target ARGS
          @13..36 operator @rx raw "@rx a\\\"b\\\\c\\%{d} 100%" (quoted) param ["a\\\"b\\\\c\\%{d} 100%"]
          @38..42 id "id:1"
        @44..68 Rule
          @52..56 target ARGS
          @57..61 operator (no name) raw "a\\ b" param ["a\\ b"]
          @63..67 id "id:2"
    "#);
}

/// `%{VAR}`, `%{VAR.key}`, `%{VAR:/re/}`, and a `%` right after a macro is part of it (`macro_ref`).
#[test]
fn macros() {
    assert_snapshot!(render(b"SecRule ARGS \"@streq %{TX.a}x%{MATCHED_VAR}%%{ARGS:/^b/}\" \"id:1\"\n"), @r#"
        @0..64 Rule
          @8..12 target ARGS
          @13..57 operator @streq raw "@streq %{TX.a}x%{MATCHED_VAR}%%{ARGS:/^b/}" (quoted) param [%{TX key "a"}@21..28 "x" %{MATCHED_VAR}@29..44 %{ARGS regex "^b"}@44..56]
          @59..63 id "id:1"
    "#);
}

/// As in libmodsecurity: a list missing its closing quote ends at the end of the line (`actions`).
#[test]
fn an_action_list_without_its_closing_quote_ends_at_the_line_end() {
    assert_snapshot!(render(b"SecAction \"id:1,pass\nSecAction \"id:2\"\n"), @r#"
        @0..20 Action
          @11..15 id "id:1"
          @16..20 pass "pass"
        @21..37 Action
          @32..36 id "id:2"
    "#);
}

/// White space and continuations around the commas; none before the closing quote.
#[test]
fn white_space_in_action_lists() {
    assert_snapshot!(render(b"SecAction \" id:1 , pass\"\nSecAction \"id:2,pass \"\n"), @r#"
        @0..24 Action
          @12..16 id "id:1"
          @19..23 pass "pass"
        error @46: Invalid input: "
    "#);
}

/// `setvar`: set, add, subtract, unset, in single quotes, with `.` or `:`, and a key with a single quote in it (`setvar`).
#[test]
fn setvar() {
    assert_snapshot!(render(b"SecAction \"id:1,setvar:tx.a=1,setvar:tx.b=+%{tx.c},setvar:tx.d=-1,setvar:!tx.e,setvar:\'tx.f=a b\',setvar:\'!tx.g\',setvar:tx.h\'i=1,setvar:TX:j,SETVAR:tx.k\"\n"), @r#"
        @0..152 Action
          @11..15 id "id:1"
          @16..29 setvar tx . ["a"] = ["1"]
          @30..50 setvar tx . ["b"] =+ [%{tx key "c"}@43..50]
          @51..65 setvar tx . ["d"] =- ["1"]
          @66..78 setvar !tx . ["e"]
          @79..96 setvar tx . ["f"] = ["a b"]
          @97..111 setvar !tx . ["g"]
          @112..127 setvar tx . ["h'i"] = ["1"]
          @128..139 setvar TX . ["j"]
          @140..151 setvar tx . ["k"]
    "#);
}

#[test]
fn initcol() {
    assert_snapshot!(render(b"SecAction \"id:1,initcol:ip=%{REMOTE_ADDR}_%{tx.ua_hash},INITCOL:global=global\"\n"), @r#"
        @0..78 Action
          @11..15 id "id:1"
          @16..55 initcol ip = [%{REMOTE_ADDR}@27..41 "_" %{tx key "ua_hash"}@42..55]
          @56..77 initcol global = ["global"]
    "#);
}

/// The actions whose value may hold macros, in single or double quotes or none (`macro_action`).
#[test]
fn actions_with_macros() {
    assert_snapshot!(render(b"SecAction \"id:1,msg:\'a %{TX.b} c\',MSG:x,logdata:\'%{MATCHED_VAR}\',tag:\'a,b\',setenv:x=%{tx.a},expirevar:tx.a=60,redirect:http://a/b,setuid:%{ARGS.u},setsid:s,setrsc:r\"\n"), @r#"
        @0..165 Action
          @11..15 id "id:1"
          @16..33 msg: ["a " %{TX key "b"}@23..30 " c"]
          @34..39 MSG: ["x"]
          @40..64 logdata: [%{MATCHED_VAR}@49..63]
          @65..74 tag: ["a,b"]
          @75..91 setenv: ["x=" %{tx key "a"}@84..91]
          @92..109 expirevar: ["tx.a=60"]
          @110..129 redirect: ["http://a/b"]
          @130..146 setuid: [%{ARGS key "u"}@137..146]
          @147..155 setsid: ["s"]
          @156..164 setrsc: ["r"]
    "#);
}

/// Every other action keeps its whole text, quotes included (`plain_action`).
#[test]
fn plain_actions_keep_their_text() {
    assert_snapshot!(render(b"SecAction \"id:1,phase:2,t:lowercase,severity:\'CRITICAL\',ctl:ruleRemoveTargetById=1;ARGS:x,deny,ver:\'OWASP_CRS/4\',chain\"\n"), @r#"
        @0..119 Action
          @11..15 id "id:1"
          @16..23 phase "phase:2"
          @24..35 t "t:lowercase"
          @36..55 severity "severity:'CRITICAL'"
          @56..89 ctl "ctl:ruleRemoveTargetById=1;ARGS:x"
          @90..94 deny "deny"
          @95..112 ver "ver:'OWASP_CRS/4'"
          @113..118 chain "chain"
    "#);
}

/// A byte of the file above 0x7f is one character of the text the grammar reads (Latin-1), and its
/// own byte in the tree; offsets are offsets in the bytes of the file.
#[test]
fn bytes_beyond_ascii() {
    assert_snapshot!(render(b"SecRule ARGS \"@rx \xe9\xff\" \"id:1,msg:\'\xe0\'\"\nSecAction \"id:2\"\n"), @r#"
        @0..36 Rule
          @8..12 target ARGS
          @13..21 operator @rx raw "@rx \xe9\xff" (quoted) param ["\xe9\xff"]
          @23..27 id "id:1"
          @28..35 msg: ["\xe0"]
        @37..53 Action
          @48..52 id "id:2"
    "#);
}

/// A setting's value is read in the form of its directive (`setting::SETTINGS`): a word, or a value in one of its forms (a path is ASCII; free text is any byte); or it is refused, which the engine reports when it applies the directive (it is not a syntax error).
#[test]
fn setting_values() {
    assert_snapshot!(render(b"SecRuleEngine Maybe\nSecRequestBodyLimit 12x\nSecArgumentSeparator \"&\"\nSecArgumentSeparator & ;\nSecUploadDir \"/tmp/\xe9 \xff\"\nSecMarker 'END'\nSecHashKey x\nSecRuleRemoveByMsg \"'caf\xc3\xa9 \xff'\"\n"), @r#"
        @0..19 Setting SecRuleEngine rest " Maybe" not a value "Maybe"
        @20..43 Setting SecRequestBodyLimit rest " 12x" trailing "x"
        @44..68 Setting SecArgumentSeparator rest " \"&\"" value "&" (form 1)
        @69..93 Setting SecArgumentSeparator rest " & ;" value "& ;" (form 0)
        @94..117 Setting SecUploadDir rest " \"/tmp/\xe9 \xff\"" not a value "\"/tmp/\xe9 \xff\""
        @118..133 Setting SecMarker rest " 'END'" value "END" (form 1)
        @134..146 Setting SecHashKey rest " x" trailing " x"
        @147..177 Setting SecRuleRemoveByMsg rest " \"'caf\xc3\xa9 \xff'\"" value "caf\xc3\xa9 \xff" (form 1)
    "#);
}
