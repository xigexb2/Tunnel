# C++ → Rust migration notes

Source: libmodsecurity v3.0.17 (`ModSecurity` repository, commit `1ebdc390`).
The library has followed the C++ one since (`UPSTREAM.md`) and says it is
3.0.18, the release it was last checked against.

## From C++ to Rust

`ARCHITECTURE.md` describes where the code is now. Names are snake_case
without the `m_` prefixes (`m_ruleId` is `rule_id`); the C API keeps the
C names. The C++ `RulesSet` is `RulesBuilder` (it loads and merges) and
`Rules` (what it builds, which a `Transaction` borrows with its
`ModSecurity`); `ms_dbg_a` is `ms_dbg!`. Not ported: the C++-only API (see
"Known gaps"), the `examples/` programs, the benchmark, fuzzer and
valgrind tooling under `test/`, and `tools/gen-html-entities.py` (the
table of `html_entity_decode.rs` was translated from its output).

## Intentional deviations from C++

Each entry says what the C++ library does (3.0.17, when the entry does
not name 3.0.18), what this engine does, why, and which tests check it.
The entries are grouped by area; the nginx connector's are in
`connectors/nginx/MIGRATION.md`. C++ behaviour that is kept because a
test of the original suites needs it is marked with a comment where the
code keeps it.

### Configuration and the SecLang parser

- **SecLang parser** (`crates/modsecurity-seclang/src/seclang.pest`, see
  `DESIGN.md`): every real configuration builds the same rules as
  with the C++ flex/bison parser, with these differences:
  - Syntax error messages and their line/column differ.
  - Junk that the flex scanner skipped (printing the bytes to stdout) or
    misread is rejected, e.g. `SecRule% ARGS ...`, `"@lt 3""`,
    `"@lt' 3"`, `!"@rx a"`, `SecRule ARGS "@rx" (a)"`; nothing is printed
    to stdout.
  - `setvar:tx.a=\%{x}` sets `TX:a` to `\%{x}` instead of making
    `a=\%{x}` the key.
- **Rule line numbers** (error log `[line "N"]`, the debug log's rule
  locations) are the line of the rule's keyword. The C++ scanner did not
  count the line feeds inside quoted texts (a multi-line `msg` or operator),
  between a rule's variables and its operator or between `SecAction` and its
  actions on the next line, after `SecRuleUpdateTargetBy*` (with the blank
  lines that follow), a blank line after a rule without actions, nor the
  blank lines after a commented out `SecRule ... \`, so the rules after
  those were reported too early (CRS: from 1 to 13 lines). The differential
  test compares line numbers out.
- **A directive or a comment right after a rule without actions** starts a
  new statement. The C++ scanner read the line after such a rule as its
  actions, so `SecRule ...` / `#...` there was a syntax error ("Expecting an
  action"); a blank line was needed. Actions on that line are still the
  rule's actions, as in C++.
- **A whole collection followed by text** is the collection followed by the
  text. The C++ grammar read the text as the collection's key: `SecRule TX
  "foo"` (a regular expression after `TX`, `IP`, `SESSION`, ...) failed to
  load, and in a macro `%{tx}x` was `TX:x` (the rest of the string as the
  key).
- **`%` that does not start a macro** is a plain character everywhere. The
  C++ scanner rejected it between single quotes and in an unquoted operator
  (`msg:'100%'` failed to load), and elsewhere took the next character with
  it, so `"@contains 5%" "id:1"` did not end at the operator's quote and
  `tag:a%,pass` swallowed the comma. `%{VAR}%` is still the variable (a `%`
  right after a macro belongs to it, as in C++; the regression tests use
  that form).
- **`phase:'request'`** is phase 2. The C++ scanner built an `allow` action
  from it (its `allow` rule also matches `phase:'request'` and comes
  first), so the rule ran in phase 1 and allowed the transaction. The
  quoted `phase:'phase'` (accepted as `allow` by C++) is an error.
- **Unknown operators** are a syntax error. The C++ scanner read an
  unknown `@name` (a typo such as `@containz`), and a parameter given to an
  operator that takes none (`@detectSQLi x`), as a regular expression of
  the whole text, so the rule silently matched `@containz ...` literally.
  A regular expression that starts with `@` followed by something else than
  a letter is still one.
- **`\"` in a double-quoted operator parameter** is a quote (upstream issue
  3750, PR 3753): `"@contains test()\"quote\""` matches `test()"quote"`. The
  C++ scanner kept the backslash, so the operator looked for `\"`. The
  parameters of `@rx`/`@rxGlobal` (and bare regular expressions) are kept
  as written, as they appear in the logs: PCRE already reads `\"` as `"`
  (except inside `\Q..\E`, which still sees the backslash). `\\` stays two
  backslashes. In CRS 4.8 this makes rule 955350 (`@contains <h1
  style=\"margin-bottom: 0\">webadmin.php</h1>`, a web shell's page) able to
  match. Action values are unchanged (the regression
  test `misc-escaped-quote-after-macro-expansion.json` pins the backslash
  there).
- **A key in single quotes is inside them.** *C++:* the quotes were part
  of the key: `ARGS:'foo'` inspected an argument named `'foo'` (with the
  quotes) and never `foo`, `REQUEST_HEADERS:'User-Agent'` matched
  nothing, and `!ARGS:'foo'`, `SecRuleUpdateTargetById 1 "!ARGS:'foo'"`
  and `ctl:ruleRemoveTargetById=1;ARGS:'foo'` excluded nothing, all
  without an error; a quoted key with a space did not load. A quoted
  regular expression (`ARGS:'/^a/'`) already lost its quotes. *Here:*
  `'...'` around the whole key quotes it, in rule targets, exclusions,
  counts, `SecRuleUpdateTarget*` and `ctl:ruleRemoveTarget*`, and the key
  may hold spaces, `,` and `|` (`ARGS:'a b'`). A quote inside a key is
  part of it (`ARGS:foo'bar`), as before; a key that starts with a quote
  and is not a quoted key is a load error (see GHSA-3qj7-7m5f-hp4v
  below), and an argument whose name has quotes is reached with a
  regular expression (`ARGS:/^'foo'$/`). No CRS rule or regression test writes a
  quoted key. *Why:* a quoted key looked like it worked and inspected
  nothing. Regression test:
  `parser::tests::a_key_in_single_quotes_is_inside_them`.
- **An action says why it refuses a value**: a value written the way the
  action takes it, and that the action then refuses, is reported with the
  action's message: `allow:foo` "Allow: if specified, the parameter must
  be: phase, request", `phase:foo` "Unknown phase: foo", `severity:foo`
  "Severity: The input "foo" is not a number.", `id:abc` "The input "abc"
  does not seems to be a valid rule id.". Before, these were "Expecting an
  action, got: ...", the message for an unknown action. A quote that is
  not closed is part of the value (`sanitizeArg:'ab` names `'ab`); before,
  and in C++, the quote and the last character were dropped (`a`).
- **Invalid regular expressions in selectors.** *C++:* a
  `COLLECTION:/regex/` selector, a `!COLLECTION:/regex/` exclusion or
  `SecAuditLogRelevantStatus` that PCRE2 rejects loads as a regex that
  never matches (`SecRule ARGS:/(/` inspects nothing). *Here:* the
  configuration is refused with "Invalid regular expression: <pattern>",
  as for `@rx`. *Why:* a rule that silently inspects nothing is a hidden
  detection gap. Regression test:
  `variables::tests::invalid_selector_regexes_refuse_the_configuration`.
- **A quoted SecComponentSignature or SecWebAppId is the text between its
  quotes.** *C++:* the value started two bytes after the first space
  (`strchr(text, ' ') + 2`), so `SecComponentSignature "OWASP_CRS/4.8.0"`
  was `OWASP_CRS/4.8.0"` and `SecWebAppId "my app"` was `my app"`. With
  two spaces SecWebAppId lost both quotes; after a tab the value started
  inside the text or was empty. *Here:* both quotes are delimiters, as for
  every other quoted directive. An unclosed quote is refused (`Invalid
  value for SecWebAppId: "abc`). The audit log's producer is
  `OWASP_CRS/4.8.0`. *Why:* the kept quote was an accident of where the
  scanner cut the token, and the web application id names the persistent
  collections. Regression test:
  `parser::tests::values_without_what_surrounds_them`.
- **White space around a directive's value is not part of it.** *C++:*
  SecMarker, the number directives, the plain paths of
  SecAuditLog/SecAuditLog2/SecDebugLog and the free text of
  SecHttpBlKey/SecGeoLookupDb/SecResponseBodyMimeType/SecStatusEngine kept
  everything after the first space or tab, and kept white space at their
  end. So `SecMarker  END` was the marker " END", which `skipAfter:END`
  did not reach; `SecDebugLogLevel  9` was level 255; `SecRequestBodyLimit
  12` was refused. Other values trimmed only spaces, so a tab after the
  separator was part of the value (`SecRuleUpdateTargetByTag \tfoo` was
  "\tfoo"). A value of spaces only was " ", and `Include /a.conf  ` looked
  for "/a.conf  ". *Here:* the white space before a value separates it and
  the white space after it is not part of it, for every directive, the
  SecRuleUpdate... selectors included. White space only is no value
  (`Invalid value for SecUploadDir: `). Trailing white space no longer
  turns `SecArgumentSeparator & ` into the ignored free-text form. *Why:*
  the kept white space was an accident of the scanner's token boundaries
  and changed what a marker, tag or path names. Regression tests:
  `parser::tests::values_without_what_surrounds_them`,
  `crates/modsecurity-seclang/tests/values.rs`.
- **CRLF line ends.** *C++:* a setting directive's value ran up to the
  line feed, so in a CRLF file it ended in "\r". `SecRuleRemoveByTag a`
  removed the rules tagged "a\r",
  SecWebAppId/SecAuditLogPrefix/SecHttpBlKey got a trailing CR,
  `SecRuleRemoveById 1 2` was refused and `SecArgumentSeparator ;` was
  ignored. *Here:* carriage returns before the line feed (or the end of
  the file) are part of the line end. A CR inside a line, or inside
  quotes, is still text: `"@streq 22\r\n2"` keeps it, and the regression
  test request-body-parser-multipart-crlf.json relies on that. *Why:* a
  configuration edited on Windows must build what it builds with LF line
  ends. Regression test: `parser::tests::crlf_line_ends`.
- **The `SecRequestBodyNoFilesLimit` error names the directive.** *C++:*
  a value that does not parse gave "Failed to parse
  SecRequestsBodyNoFilesLimit: ..." (an extra `s`). *Here:* "Failed to
  parse SecRequestBodyNoFilesLimit: ...". *Why:* the message names a
  directive that does not exist. Regression test:
  `parser::tests::setting_helpers`.
- **The column of a configuration error counts bytes** (2026-12-15).
  *Before:* the column in "Rules error. File: F. Line: L. Column: C."
  was counted in the text the grammar reads, where each byte of the file
  above 0x7f is two bytes: on a line with such bytes before the error,
  the column was too large by their number (`SecRule ARGS "@rx é"
  "id:2" x`, with `é` in UTF-8: column 32 for the `x`, the 30th byte).
  *Now:* the column is the position of the byte in its line, counted
  from 1. Lines are unchanged, and so is every column on an ASCII line.
  *Why:* the syntax tree's offsets are offsets in the file now, so that
  no reader can count them in the wrong text. Regression test:
  `parser::tests::the_column_of_an_error_counts_bytes`.
- **A syntax error quotes the configuration's text** (2026-12-15).
  *Before:* the text after "Invalid input:" in a syntax error had one
  character per byte of the file: `é` written in UTF-8 showed as `Ã©`,
  and the byte 0xff as `ÿ`. *Now:* it is the file's text as UTF-8, a byte
  that is not of a UTF-8 character shown as U+FFFD, as in every other
  message about the configuration (an unknown directive, an invalid
  value, an unknown operator). *Why:* the message is meant to show the
  configuration as it is written. Regression test:
  `parser::tests::a_syntax_error_quotes_the_text_of_the_file`.
- **`Include` of a file whose name a shell would split or refuse loads
  the file.** *C++, and here until 2026-12-13:* the name is looked for as
  a file, then expanded with `wordexp(3)`, and each word that opens is
  loaded. A name with a space (`Include "/etc/modsec/my rules.conf"`) or a
  parenthesis is found as a file, then expanded into words of which none
  is a file (or not expanded at all): nothing was loaded, and the
  configuration loaded without an error, with the rules of that file
  missing. *Here:* a name that is a file as it is written is that file;
  any other is expanded as before (`*.conf`, `$DIR/rules.conf`), and an
  expansion that names no file is the "Not able to open file" error.
  *Why:* a rule file that silently does not load is protection that
  silently is not there. Regression test:
  `parser::tests::include_of_a_name_with_a_space_or_a_parenthesis`.
- **A rules file that includes itself is an error of the load**
  (2026-12-14). *C++ and before:* `Include /etc/modsecurity/*.conf`
  written in `/etc/modsecurity/main.conf`, or two files that include
  each other, loaded without end until the stack of the process
  overflowed: nginx died at start or at a reload with no message.
  *Now:* the load fails with "Rules error. File: ... Line: ... <file>:
  the file includes itself". A file included twice, one after the
  other, is loaded twice as before. Regression test:
  `parser::tests::include_of_a_file_that_includes_itself`.
- **A rules file is whatever can be read** (2026-12-17). *C++ and before:*
  the file given to the engine (`modsecurity_rules_file`) had to be a
  regular file, an `Include`d one did not. *Now:* both are read the same
  way, so a pipe or `/dev/null` is a file of rules; and a file at a path
  that is not UTF-8 (the Rust API) that includes itself is found to do so.
  Regression test:
  `rules_set::tests::a_rules_file_that_is_not_a_regular_file`.
- **SecDefaultAction of merged configurations.** *C++:* merging appends
  the parent's default actions to the child's for each phase, so a child
  with `phase:2,deny` merged with a parent `phase:2,pass` runs both, and
  `block` uses the parent's `pass`; two loads into one rule set stack the
  same way. *Here:* a phase's default actions come from one configuration:
  the one merged into if it has some, the other otherwise. A second
  `SecDefaultAction` for a phase in a later load into the same rule set
  gets the error a second one gets within one load. *Why:* every other
  setting keeps the value already set; stacked lists make `block` do the
  opposite of what the location says. Regression tests:
  `rules_set::tests::merged_default_actions_come_from_one_configuration`,
  `rules_set::tests::default_actions_once_per_phase_across_loads`.
- **Entries of a `SecUnicodeMapFile` are `code:byte` in hexadecimal, or
  ignored.** *C++* splits an entry with `strtok` and reads each number
  with `strtol`: a sign, a `0x` prefix and text after the number are
  accepted, a map above `ff` or below 0 is stored (`0041:-42` maps to
  the byte 0xBE), a code out of range gives no entry (`-41:42`,
  `fffffffffffffffff:43`), `:42` is the code 42 without a map, an entry
  made only of colons crashes, and a NUL byte ends the file. *Here:* an
  entry is up to four hexadecimal digits, a colon and up to two, and any
  other is ignored. All 6,522 entries of the shipped `unicode.mapping`
  are of that form. Regression tests: `unicode_map::tests::entries` and
  `pages` (modsecurity-transformations),
  `rules_set::properties::tests::unicode_map_file`.
- **A target key that is not UTF-8 is a load error** (2026-12-17). *C++
  and before:* in a rules file that is not UTF-8 (`ARGS:caf\xe9` in
  Latin-1), each byte of the key or the regular expression of a target
  that is not of a UTF-8 character was replaced with U+FFFD, without a
  word: the rule loaded and never saw the key it names. *Now:* the
  configuration is refused, with `The key of ARGS:caf� is not UTF-8`;
  the same in `!ARGS:...`, `ARGS:/regex/` and a macro (`%{ARGS.key}`).
  *Why:* the owner chose an error over a rule that silently never
  matches; keys are text all through the engine. Regression test:
  `parser::tests::a_target_key_that_is_not_utf8_is_refused`.
- **The spaces before the code page of `SecUnicodeMapFile` are not
  part of the file name** (2026-12-17). *C++ and before:* the value was
  split at each space and the file name put back together without the
  last word, so `SecUnicodeMapFile unicode.mapping  20127` (two spaces)
  looked for `unicode.mapping ` and failed to load. *Now:* the code page
  is the last word, and the spaces before it end the file name. A space
  inside the file name is kept. *Why:* the grammar takes any number of
  spaces there. Regression test:
  `parser::settings::unicode_map_tests::code_page`.
- **A `SecUnicodeMapFile` that fails to load sets nothing**: the load
  reports its error as before. Before, and in C++, the rule set was left
  with the code page and a map of the four full stops only, which a
  caller that went on after the error would have used.

### Numbers and rule ids

- **Which rule ids are accepted.** *C++:* the `id` action reads its
  value as a floating point number (`std::stod`) and accepts it when that
  number prints back as the same text with 40 significant digits. Of the
  digit strings the grammar lets through, that refuses an id with leading
  zeros (`id:007`) and every integer a double cannot hold exactly
  (`id:9007199254740993`, and `id:9223372036854775807`, the largest 64 bit
  integer), and accepts larger ones that it can (`id:9223372036854775808`,
  `id:18446744073709551616`), which the 64 bit id of the rule then cannot
  hold. *Here:* the id is a decimal integer up to 18446744073709551615
  (an unsigned 64 bit integer); leading zeros are allowed (`id:007` is
  7). The C API reports ids as signed 64 bit integers
  (`msc_get_rules_messages_rule_ids`): an id above 9223372036854775807 is
  reported as that number there. *Why:* the owner does not
  want the accidents of the C++ code kept where its tests do not need
  them; the C++ suites and CRS only use plain integers. The C++ library
  was run on the eight ids of this entry and differs exactly as said.
  Regression test: `rule::property::tests::ids`.
- **Rule id 0 and no severity.** *C++:* id 0 means "no id": `id:0` is
  refused, chained rules and id-less SecActions have id 0, so
  `ctl:ruleRemoveById=0` (or a range from 0) makes chained rules count as
  matched, and a message without a severity reports 0 (EMERGENCY). *Here:*
  the id and the severity are optional; `id:0` is a valid id, removals and
  updates by id only hit rules with that id, and
  `RuleMessage::rule_id()`/`severity()` return `Option`. The logs and
  `msc_get_rules_messages_rule_ids` still write 0 for none. *Why:* 0 is a
  value, not an absence. Regression test:
  `rule::message::tests::no_id_and_no_severity_are_not_zero`.
- **The id of `SecRuleUpdateTargetById` and `SecRuleUpdateActionById`,
  and the code page of `SecUnicodeMapFile`.** *C++:* each is read with
  `std::stod`: the longest floating point prefix of the text, so
  `SecRuleUpdateTargetById 942100abc`, `9.421e5`, `942100.0` and `0xE6014`
  all name the rule 942100, and `SecUnicodeMapFile unicode.mapping 20127x`
  is the code page 20127. *Here:* a decimal integer, as the `id` action
  takes it (the code page: up to 4294967295); anything else is a
  configuration error. *Why:* approved by the owner; an id is an integer,
  and a typo in one is better reported than guessed. No test of the
  original ModSecurity depends on it. Regression tests:
  `rule::id::tests::written_ids`, `parser::tests::numbers_beyond_the_int_range`,
  `parser::settings::unicode_map_tests::code_page`.
- **An unknown phase is a configuration error.** *C++:* `phase:` takes a
  number or one of `request`, `response`, `logging`; any other word
  (`phase:reqeust`) is accepted without a message, and the rule is then
  in no phase: it never runs. A number is read as far as its digits go,
  and one beyond the `int` range crashes the library (the exception of
  `std::stoi` is not caught).
  *Here:* `phase:` takes exactly `0` to `5` or one of the three names
  (in any case); anything else is refused with "Unknown phase". *Why:* a
  typing mistake should not silently switch a rule off. Regression test:
  `rule::property::tests::phases`.
- **The numbers of `status`, `severity`, `accuracy`, `maturity` and
  `skip` are decimal digits.** *C++:* each is read with `std::stoi`: the
  longest numeric prefix, with an optional sign (`severity:2x` is 2,
  `skip:+3` is 3, `status:-1` is accepted), as an `int` (a number beyond
  it is refused: `skip:18446744073709551617` "is not a number"). *Here:* decimal
  digits only, and the value has to fit its type: `status` up to 65535,
  `severity`, `accuracy` and `maturity` up to 255. Regression tests: the
  tests of each action, and `parser::tests::numbers_beyond_the_int_range`.
- **`ctl:ruleRemoveById` and `ctl:ruleRemoveTargetById` take ids as
  rules have them.** *C++:* these two actions keep 32 bit ids, read as
  far as the digits go: `ctl:ruleRemoveById=12abc` is rule 12, and a
  rule with an id above 2147483647 cannot be removed, nor its targets,
  by a `ctl:` action. *Here:* an id is a decimal integer as in the `id`
  action, and the list of `ctl:ruleRemoveById` is read by the code that
  reads `SecRuleRemoveById`'s. Regression tests:
  `rule::id::tests::lists`, `parser::tests::numbers_beyond_the_int_range`.
- **`SecRuleRemoveById` reads ids and ranges as numbers.** *C++:*
  - the bounds of a range are compared as text, so `SecRuleRemoveById
    5-10` is refused ("Invalid range") and `10-5` is accepted (and
    removes nothing);
  - each id is read as far as its digits go (`12abc` is 12);
  - ids are kept as 32 bit integers and a rule's 64 bit id is narrowed
    to compare, so `SecRuleRemoveById 1` also removes rule 4294967297,
    and an id above 2147483647 cannot be named.
  *Here:* an id is a decimal integer, as in the `id` action; a range
  needs `first <= last`; a rule is removed by its own id only. A list
  with an invalid item is refused as a whole. The tests of the original
  ModSecurity pass. Regression tests:
  `rules_set::exceptions::tests::remove_by_id_reads_ids_and_ranges`,
  `rule::id::tests::lists`.
- **More numbers of a configuration read as digits.** *C++* reads these
  with C functions that stop at the first character that is not a digit
  and keep what they have:
  - `SecAuditLogFileMode` and `SecAuditLogDirMode` (`strtol`, base 8):
    `0789` was mode 7. *Here:* the value has to be an octal number, or
    the configuration is refused.
  - `@fuzzyHash <file> <threshold>` and the values of
    `@validateByteRange` (`std::stoi`): `10x` was 10. *Here:* decimal
    digits (white space around a value of `@validateByteRange` is still
    allowed, as in `37-102, 127-255`).
  - The numeric directives (`SecRequestBodyLimit`,
    `SecRequestBodyNoFilesLimit`, `SecResponseBodyLimit`,
    `SecPcreMatchLimit`, `SecUploadFileLimit`, `SecArgumentsLimit`,
    `SecRequestBodyJsonDepthLimit`): one rule for all, decimal digits
    that fit the limit, and "Value is too big." otherwise. *C++* reads
    the first five with `std::stoll`/`std::stoull` and the last two with
    `atoi`, which turned a number too large into the largest limit (in
    this engine until now) or into -1. The modes (`SecUploadFileMode`,
    `SecAuditLogFileMode`, `SecAuditLogDirMode`) are read by one function
    too: octal digits.
  Regression tests: `parser::tests::file_modes`, the tests of
  `validate_byte_range`.
- **`@eq` compares 64 bit integers.** *C++:* `@eq` reads both sides
  with `std::stoi` (the other comparisons, `@gt`, `@ge`, `@lt`, `@le`,
  use 64 bit numbers), and a number that does not fit an `int` counts as
  0. So `@eq 0` matches the value `99999999999`, and `@eq 3000000000`
  matches every value that is not a small number. *Here:* `@eq` reads
  numbers as the other comparisons do. Note for rules: a rule with `@eq
  0` no longer matches a value that is a number too large for an `int`.
  The tests of the original ModSecurity (`eq.json`) pass. Regression
  test: `compare::tests::numbers_beyond_the_int_range`.
- **`setvar` arithmetic is 64 bit.** *C++:* `setvar:tx.n=+5` and
  `=-5` read both numbers with `std::stoi` and compute in `int`. A value
  that does not fit an `int` counts as 0 (a counter at 3000000000 plus 1
  is 1), and a result beyond the range wraps around (2147483647 plus 1 is
  -2147483648). *Here:* 64 bit integers, and a result stops at the ends
  of that range. A value still counts as the integer it starts with
  (`5abc` is 5, text is 0). Regression test:
  `actions::set_var::tests::arithmetic_is_64_bit_on_the_integer_a_value_starts_with`.
- **Two sizes are whole numbers.** *C++* keeps them as `double` and
  prints them with six decimals:
  - `ARGS_COMBINED_SIZE` has the value `8.000000`. *Here:* `8`. A
    comparison such as `@gt 1000` gives the same result; what changes is
    the text when the variable is logged or copied (`setvar`, `logdata`).
  - the index line of a concurrent audit log (`SecAuditLogType
    Concurrent`) ends with the size of the entry as `247.000000`.
    *Here:* `247`, as in the index format of ModSecurity 2 that log
    collectors read.
  Regression tests:
  `transaction::arguments::tests::form_decoding_preserves_bytes_offsets_and_limit_logging`,
  `audit_log::tests::parallel_writer`.

### Operators

- **`@pm`, `@pmFromFile`, `@pmf`: the phrase matcher.** *C++:* its own
  Aho-Corasick matcher (ACMP, from ModSecurity v2), whose fail links only
  look one level up. It misses some matches (`@pm aaBa B bcbA ccc` does
  not match `AAAb`, which contains `B`); it can report a phrase that is
  not in the list, the text of the trie node it stopped on (`@pm abcd bc`
  on `abcx` reports `abc`); it cuts the reported phrase at a NUL byte;
  and it reads phrase bytes as C `char`, so bytes >= 0x80 never match
  where `char` is signed (x86) and do where it is not (ARM). *Here:* the
  `aho-corasick` crate: every occurrence is found, the phrase reported
  (`TX:0` with `capture`, the matched data of the logs) is the phrase of
  the list that matched, whole, and bytes that are not ASCII are compared
  as they are on every platform. As before: the first match is the one
  that ends first, matching is ASCII case insensitive, empty phrases are
  ignored. *Why:* a list that misses phrases it contains is a detection
  bug, and nothing can rely on which ones are missed; approved by the
  owner. The port of ACMP (which agreed with C++ `acmp_process_quick` on
  200k random cases) was compared with the crate before it was removed,
  on 24,000 generated phrase lists and 192,000 searches: the crate
  matches whenever ACMP does, never the other way round. For lists of
  words (34 letters and signs) 66 of 48,000 searches differ, all in the
  phrase reported; for lists made to collide (4 letters) 8,706 differ:
  8,240 in the phrase reported, 328 where ACMP only saw a later match,
  138 where it saw none. Until this change the crate was the opt-in
  `pm-aho-corasick` feature, which no longer exists. The C++ regression
  and unit suites pass, and on the differential test (CRS, 60 requests)
  the results are identical to C++. Regression test:
  `pm::tests::every_occurrence_and_the_whole_phrase` in
  `modsecurity-operators`.
- **`@ipMatch`, `@ipMatchFromFile`, `@ipMatchF` with overlapping networks.**
  *C++:* the networks are kept in a crit-bit tree inherited from
  ModSecurity v2. Its netmask arrays are reset whenever a netmask is added
  to a node, a prefix that exists with another netmask is ignored, and
  only the first netmask of a node is applied, so an address inside a
  listed network goes unmatched when overlapping networks are listed with
  it: `@ipMatch 10.0.49.87/16,10.0.42.94/18` does not match `10.0.70.67`.
  *Here:* the networks are kept in prefix tries (`prefix-trie`, `ipnet`),
  and an address matches whenever a listed network contains it. *Why:* an
  allow or block list that silently misses addresses is a security bug,
  and nothing can depend on which addresses the tree happens to miss.
  (Which entries a list accepts is the next item.) The port of the tree was compared with the tries before it was
  removed, on 24,000 generated lists and 288,000 lookups: identical for
  lists of addresses, of disjoint networks and of nested networks; for
  overlapping networks the only differences were 1,303 lookups that the
  tree missed and the tries match, each inside a listed network. (Earlier,
  against C++ v3.0.15 through the C API on 300 random lists: the tree port
  identical to C++, the tries 142 extra matches.) Until this change the
  tries were the opt-in `ipmatch-prefix-trie` feature, which no longer
  exists. Regression test: `ip_set::tests::overlapping_networks` and
  `matches_cidr_containment` in `modsecurity-operators`.
- **The entries of an `@ipMatch`, `@ipMatchFromFile` or `@ipMatchF` list.**
  *C++ (`TreeAddIP`):* the prefix length is read with `atoi` and 0 is
  refused, the entry is copied to a buffer of 32 bytes (IPv4) or 128
  (IPv6), and an IPv6 entry keeps its `/128` when the address is parsed.
  So `1.2.3.4/0` and `::1/128` are refused, `1.2.3.4/24abc`, `1.2.3.4/+8`
  and `1.2.3.4/24/5` are accepted as `/24`, `/8` and `/24`, and a longer
  entry is cut. *Here:* an entry is an address, or `address/length` with
  a length of decimal digits from 0 to 32 (IPv4) or 128 (IPv6), whatever
  its size. `/0` is every address of the family and `::1/128` is `::1`;
  a length with anything but digits is refused, and the rule does not
  load. *Why:* the owner does not want the accidents of the C code kept;
  the C++ regression and unit tests only list plain addresses and `/32`.
  Unchanged: the address syntax (that of `inet_pton`: no leading zeros,
  no short forms), a netmask written as an address is refused
  (`/255.0.0.0`), and an empty length is refused. Compared with the C++-compatible reader before it was
  removed, on 60,504 generated entries: 57,556 read the same, none read
  as another network; 586 newly accepted (`/0`, an explicit IPv6 `/128`,
  entries longer than the C buffers) and 2,267 newly refused (text after
  or before the digits of the length). Regression tests:
  `ip_set::tests::entry_parsing` and `everything` in
  `modsecurity-operators`.
- **Whitespace around `@ipMatch` entries.** *C++:* an entry is what is
  between two commas (and, in a file, the start of the line and a `#`),
  so `@ipMatch 1.2.3.4, 5.6.7.8`, a file line `127.0.0.1 # comment` and
  a file with CRLF line endings have an entry that is not an address,
  and the rule does not load. *Here:* the ASCII whitespace around an
  entry is not part of it, and those load. Whitespace inside an entry
  (`1.2.3.4 /8`) is still an error. *Why:* approved by the owner; it
  only makes lists load that did not. Regression test:
  `ip_set::tests::whitespace_around_entries`.
- **NUL bytes and `@ipMatch`.** *C++:* the list and the value are C
  strings, so both end at their first NUL byte: `@ipMatch 1.2.3.4`
  matches the value `1.2.3.4\0junk`, `!@ipMatch 10.0.0.0/8` (a list of
  allowed addresses) lets `10.0.0.1\0x` through, and what follows a NUL
  byte in a list is ignored. *Here:* an entry with a NUL byte is invalid
  (the rule does not load). Of a value with a NUL byte, as in 3.0.18
  (GHSA-xf4x-wc54-3v5x): a rule that is not negated looks up the part
  before the NUL byte, and a negated rule matches every value with one;
  both say so in the debug log at level 1. So a list of refused
  addresses matches `10.0.0.1\0x`, which an application that reads C
  strings takes as 10.0.0.1, and a list of allowed ones does not let it
  through. One exception, which upstream's test asks for: a rule that is
  not negated and relaxes (`@ipMatch 10.0.0.0/8` with
  `ctl:ruleRemoveById`) applies to `10.0.0.1\0x`, as in C++. *Why:*
  approved by the owner for the list; a value is an address or it is
  not. Regression tests: `ip_set::tests::nul_bytes`,
  `ip_match::tests::a_value_with_a_nul_byte`.
- **A list file that cannot be read is an error.** *C++* (and this
  engine until now): `@pmFromFile`, `@ipMatchFromFile` and `@fuzzyHash`
  open their file and use what could be read of it; a read that fails
  part way (or a directory given as the file) gives a shorter or empty
  list without a message, and the rule loads. *Here:* the rule does not
  load ("Failed to open file"). Regression test:
  `ip_set::tests::a_file_that_cannot_be_read`.
- **`@detectXSS`** uses the XSS detector of `crates/libinjection`, which
  is not libinjection's algorithm. It agrees with C++ on every unit and
  regression case and on the CRS differential corpus. libinjection's
  "parser error" result never occurs (only via the test hooks). Compared
  once (2026-12-15) with the C libinjection 4.0.3 on the 3,659 XSS
  samples of `crates/libinjection/testdata` and on 498,000 generated
  values, it differs in what follows, and in nothing else that was found.

  *Detected by libinjection and not here* (39 of the 2,965 attack
  samples, 11 of the 694 benign ones, 12,504 of the generated values).
  **These narrow detection; they were made with the detector, before the
  rule that such a change needs the owner's approval was applied to
  them. Awaiting that approval (asked 2026-12-15).**
  1. *A `style` attribute.* libinjection flags every one. Here, only one
     with a construct that ran script in some browser: `expression(`,
     `behavior:`, `behaviour:`, `binding:`, `@import`, `javascript:`,
     `vbscript:`, looked for after references, CSS escapes, comments and
     white space are undone. `<div style="color: red">` is not flagged;
     neither is CSS that only restyles the page (27 of the 39 samples).
  2. *A URL that starts like a scheme.* libinjection flags a URL
     attribute whose value starts with `java`, `vbscript`, `data` or
     `view-source`. Here the value is decoded as a browser decodes it,
     and the whole scheme and its `:` are required: `href="data-sheet.pdf"`
     and `href="javascript#alert(1)"` are not flagged.
  3. *An attribute that starts like an event handler.* libinjection
     flags `on` and a name that starts with a known event (`onloadx`).
     Here the name must be a known event. The list is libinjection's of
     2025 and more; an event a browser adds later, whose name starts
     with an older one, is found by libinjection and not here until the
     list has it.
  4. *A comment that starts like `<?xml`, `<?import`, `<!ENTITY` or
     `[if`.* Here the keyword must end there: `<!important>` and
     `<?xmlfoo` are not flagged.
  5. *An end tag.* libinjection reads `</script >` as a start tag and
     flags it. Here an end tag is never flagged.

  *Detected here and not by libinjection* (20 of the attack samples,
  1,266 of the generated values; these widen detection):
  - named character references in a scheme (`java&Tab;script&colon;`),
    and NULs and control characters inside one;
  - a form that submits to another origin (`action`, `formaction`), and
    an unclosed URL attribute that points to one and ends in `?`, `&` or
    `=` (dangling markup); a `\` counts as a `/` in both;
  - the `srcdoc` and `data` attributes, and event handlers that
    libinjection's list lacks;
  - **markup after what old browsers read their own way.** libinjection
    reads `<%` as a comment up to `%>`, `<![CDATA[` as a section up to
    `]]>`, `<!-->` as the start of a comment and a backtick as a quote,
    as IE did. Browsers of today do not, and run what follows:
    `<%<script>alert(1)</script>`, `"><!--><script>alert(1)</script>`
    and `"><![CDATA[><script>alert(1)</script>` were not detected, there
    or here. Here a value with one of these is now also read as the
    HTML standard says (`xss::tokenizer::Reading`).
- **`@detectSQLi`** follows libinjection 4.0.3: its tokenizer, folding,
  keywords and fingerprints. Compared once (2026-12-15) with the C
  library on the 24,170 samples of the corpora and on 997,634 generated
  values, the verdict and the fingerprint are the same except in what
  follows.

  *Detected by libinjection and not here* (4 of the samples, all of
  libinjection's own list of false positives; 241 of the generated
  values). **These narrow detection, and await the owner's approval as
  those of `@detectXSS` above.**
  1. *A number, something that folds away, and a comment at the end.*
     libinjection takes `1c` for an attack whenever folding removed
     something (to catch `1*1--`). Here it is not one when the number is
     followed by `,`, or by `-` or `/` and a letter:
     `1611-IioXXIG1ti8rspL2vbXFy--` (an identifier) and `1,1--` (a list)
     are not flagged, and neither are `-2,5 --` and `1001-true --x`.
     `1 --`, `1*1--` and `1-1--` are flagged as before.
  2. *`NOT` between two strings.* `x' NOT 'y` is `sos`, which is an
     attack when the input closes one string and opens another. Here it
     is not one when the operator is `NOT` alone, which no SQL takes
     between two values: `CHRISTMAS STOCKING "NOT" STUFFER`. `NOT LIKE`
     and every other operator are flagged as before.

  *Detected here and not by libinjection* (62 of the generated values;
  these widen detection):
  - *white space before a number and a comment* (` 1 --`): C looks for
    the byte after the number at the number's length, as if the number
    started the input;
  - *a number of 32 digits or more and a comment*: C cuts the length of
    a token at 31 bytes and looks there.

  A NUL inside a hexadecimal, binary or money literal is part of the
  literal here as in C (it was not until 2026-12-15, and
  `1 UNION SELECT 0x31<NUL>32--` was not detected).
- **`@detectSQLi` knows MySQL's newer charset introducers** (libinjection
  4.0.2, libinjection/libinjection#98). *C++:* its bundled libinjection
  lists `_UTF8` but not `_UTF8MB4`, `_UTF8MB3`, `_UCS2` (misspelled `_USC2`),
  `_UTF16`, `_UTF16LE`, `_UTF32`, `_GB18030` or `_CP1256`, so `_utf8mb4''`
  is a bare word and `' OR NOT _utf8mb4''#` is not detected. *Now:* the
  keyword table is libinjection 4.0.3's, these are types like `_UTF8`, and
  that input is detected (`s&sc`). An input with `_usc2`, no MySQL charset,
  is a bare word now. Checked by libinjection's tests 052 and 053
  (`crates/libinjection/testdata/sqli-suite`).
- **`@rxGlobal` finds each match once** (2026-12-14). *C++ and before:*
  after an empty match further on than where the search started, the
  search went on from where it had started and not from the match, so
  the same match was found from every offset before it: `(?=b)` on
  `aab` gave the match at 2 three times (three `TX.N`, three offsets in
  the log reference), and `$` on a value of n bytes was n searches of
  the whole value. *Now:* the search goes on where the match ends, as
  `pcre2demo` does. `@rx` is not affected (it takes the first match).
  Regression test: `modsecurity-native`,
  `regex::tests::global_matches_once`.
- **Invalid `@verifySSN`/`@verifyCPF`/`@verifySVNR` patterns, messages of
  `@verifyCC` and `@ipMatch`.** *C++:* the first three accept a regular
  expression that does not compile (it never matches); `@verifyCC` and
  `@ipMatch`/`@ipMatchFromFile` refuse a bad pattern or entry with an
  empty error message. *Here:* all three refuse the rule with "Invalid
  regular expression: <pattern>" (as `@rx`), `@verifyCC` gives the same
  message, and an invalid `@ipMatch` list fails with `IPmatch: could not
  add entry "<first invalid entry>" from: <its line>` (the wording of
  3.0.18, which one of its tests reads). *Why:* a rule that can never match
  is a configuration mistake, and an empty message does not say what is
  wrong. Regression tests: `verify_number::tests::invalid_pattern`,
  `verify_cc::tests::verify_cc`, `ip_match::tests::ip_match`.
- **`@verifySVNR` known bad numbers, NUL bytes in
  `@verifyCPF`/`@verifySVNR` candidates.** *C++:* `@verifySVNR` compares a
  candidate with only the first 10 of its 12 known bad numbers, so
  8888888888 and 9999999999 (valid check digit) match; both operators stop
  reading a candidate at its first NUL byte. *Here:* the whole table is
  checked, and a NUL byte is a byte like any other. *Why:* the table lists
  those numbers as invalid (the loop bound was the number length by
  mistake), and NUL does not end a value anywhere else in the engine.
  Regression tests: `verify_svnr::tests::known_bad_numbers`,
  `verify_svnr::tests::nul_byte_in_a_candidate`,
  `verify_cpf::tests::nul_byte_in_a_candidate`.
- **`@verifyCC` says where it matched.** *C++:* `@verifyCPF`, `@verifySSN`
  and `@verifySVNR` add the place of the number they matched to the
  reference of the rule message (`o<offset>,<length>`), `@verifyCC` does
  not. *Here:* `@verifyCC` adds it too. *Why:* nothing explains the
  difference, and `sanitizeMatchedBytes` reads what an operator matched
  from that place (a card number is its main use). Regression test:
  `verify_cc::tests::verify_cc` (modsecurity-operators).
- **`@verifyCC` searches with `SecPcreMatchLimit`.** *C++:* the search of
  `@verifyCC` (and of `@verifySSN`, `@verifyCPF`, `@verifySVNR`) ignored
  `SecPcreMatchLimit` and used PCRE2's default limit, and a search that
  failed was taken for no match, with nothing reported. *Here:* it has
  the limit, as `@rx`; a search that hits it, or fails otherwise, is
  reported as for `@rx` (`MSC_PCRE_ERROR`, `MSC_PCRE_LIMITS_EXCEEDED`,
  `TX:` too, a level-1 debug line) and the operator does not match.
  *Why:* the directive bounds the cost of every regular expression a
  request can make run; a configuration that sets it gets it. Regression
  tests: `operators::operator::tests::the_verify_operators_have_the_match_limit`,
  `candidates::tests::the_match_limit` (modsecurity-operators).
- **`@verifySSN`, `@verifyCPF` and `@verifySVNR` search as `@verifyCC`.**
  *C++:* they searched every suffix of the value as a value of its own,
  one search per byte, and verified each capture group of every match of
  each suffix: time quadratic in the value (seconds of CPU for an
  argument of a few hundred kilobytes), without `SecPcreMatchLimit`. An
  expression anchored at a line start (`^...$`) held at the start of each
  suffix, so it found a number in the middle of other text. *Here:* the
  expression is searched once through the value, from one candidate to
  the next, and the whole match is verified, as `@verifyCC` does and as
  ModSecurity v2 did; with `SecPcreMatchLimit` (reported as for `@rx`).
  An expression anchored with `^` finds a number at the start of a line
  (or of the value), not in the middle of other text. The capture groups
  of a match are verified too, the last one first, since the check
  against 3.0.19 (GHSA-g2cc-j69w-g935 below); before it only the whole
  match was. *Why:* approved by the owner (a detection change for
  anchored expressions); the time is linear. Regression tests:
  `verify_number::tests::searched_as_verify_cc_searches`,
  `verify_number::tests::a_long_value_is_searched_once`
  (modsecurity-operators),
  `operators::operator::tests::the_verify_operators_have_the_match_limit`.
- **`@validateUtf8Encoding` refuses code points above U+10FFFF.** *C++:*
  a four byte sequence with the lead byte F4 followed by 90 to BF (U+110000
  to U+13FFFF) was accepted as valid UTF-8; only lead bytes from F5 on
  were refused. *Here:* it matches, as a restricted character, like a
  surrogate. *Why:* RFC 3629 ends UTF-8 at U+10FFFF, and the operator's
  own "restricted character" check was meant to refuse these: what it
  accepts is now exactly valid UTF-8. Regression tests:
  `validate_utf8_encoding::tests::valid_is_rfc_3629` (compared with
  Rust's UTF-8 validation on every string of one and two bytes, three and
  four byte sequences over the edges of the ranges, and random strings),
  `validate_utf8_encoding::tests::detect`.
- **`@rbl` reads an address only when the value is exactly one.**
  *C++:* the value is read with `sscanf("%d.%d.%d.%d")`, so `" 1. 2.3.4xyz"`,
  `1.2.3.4:80`, `+1.-2.3.4` and `999.1.1.1` are all "addresses" (looked up
  reversed). *Here:* four numbers from 0 to 255 and nothing else
  (`Ipv4Addr`); any other value is looked up as a domain name, as C++ does
  for values `sscanf` rejects. *Why:* spaces, signs and numbers above 255
  only made lookups that cannot match. A value with a port or a list of
  addresses after the first one (`1.2.3.4, 5.6.7.8`) no longer looks up
  that first address; `REMOTE_ADDR`, the usual input, is always one
  address. Regression tests: `rbl::tests::only_a_whole_ipv4_address_is_an_address`,
  `rbl::tests::a_value_that_is_not_an_address_is_looked_up_as_a_domain`.
- **`@rbl`: refusals and foreign answers are not listings.** *C++:* any
  IPv4 address the list's DNS name resolves to is a match. Through a
  public or shared resolver, uribl.com answers `127.0.0.1` ("query
  refused") to every query, so `@rbl multi.uribl.com` matched every
  value; spamhaus.org's error codes (`127.255.255.252`/`254`/`255`) and
  a resolver that rewrites unknown names to its own address matched too;
  an httpbl.org answer outside 127 was logged as a bad response and then
  matched. *Here:* only answers in 127.0.0.0/8 (RFC 5782) are listings,
  and uribl.com's `127.0.0.1`/`127.0.0.255` and spamhaus.org's
  `127.255.255.x` are refusals; both are failed lookups (no match, and the
  debug log says why). uribl.com answers are named by their bits
  (`127.0.0.6` is "BLACK,GREY", not "WHITE"), and the octet read is the
  last one on every host (C++ read `s_addr >> 24`, the first octet on
  big-endian hosts). *Why:* false matches on every request. Regression
  tests: `rbl::tests::refusals_and_foreign_answers_are_not_listings`,
  `rbl::tests::listings_and_their_log_text`.
- **`@rbl` looks up IPv6 addresses.** *C++:* only an IPv4 address is
  reversed; an IPv6 address is taken for a domain and
  `2001:db8::1.zen.spamhaus.org` is queried, a name no list has. *Here:*
  an IPv6 address is queried by its 32 reversed nibbles under the list's
  name (RFC 5782, section 2.4); an IPv4-mapped address (`::ffff:1.2.3.4`)
  is queried as the IPv4 address; httpbl.org, which lists IPv4 only, is
  not queried for an IPv6 address (debug log, level 4). *Why:* a rule on
  `REMOTE_ADDR` never matched an IPv6 client (upstream #2210, #3131).
  Regression test:
  `rbl::tests::an_ipv6_address_is_looked_up_by_its_reversed_nibbles`,
  `httpbl_is_not_asked_for_an_ipv6_address` (modsecurity-operators).
- **`@rbl` in the debug log**: an httpbl.org listing is logged as "RBL
  lookup of ADDRESS succeeded (3 days since last activity, threat score
  20, Suspicious IP).", in the form of the other lists' lines, and a type
  the list does not define is "unknown type". Before, and in C++, the
  line had a literal `%s` (". %s: 3 days since last activity, threat
  score 20. Case: Suspicious IP", and an empty case for an unknown type).
  The line of a capture is "Added RBL match TX.0: ..." (before: "RXL").
  Test: `rbl::tests::listings_and_their_log_text`.
- **`@geoLookup` reads an address as an address.** *C++:* libmaxminddb
  parses the value with `getaddrinfo(AI_NUMERICHOST)`, which also accepts
  the forms of `inet_aton` (`1.2.3` is 1.2.0.3, `0x7f.1`, octal with a
  leading zero) and an IPv6 zone (`fe80::1%eth0`), and the debug log
  carries `gai_strerror`'s text for the rest. *Here:* the value is an IPv4
  address in dotted decimal or an IPv6 address; anything else is not
  looked up ("MaxMind: not an IP address: ..." at debug level 4). *Why:*
  the address a connector reports is in those forms, and reading `1.2.3`
  as an address served no rule. Regression test:
  `geo_lookup::tests::addresses`.
- **Each rule set has its own GeoIP database**: C++ keeps one database
  per process, set by the last `SecGeoLookupDb` loaded anywhere, so
  `@geoLookup` in one rule set used the database of another (and which one
  depended on load order), and `SecGeoLookupDb` with a file that cannot be
  opened was accepted once any configuration had opened one. The database is
  now a setting of the rule set, merged like the others (a rule set keeps its
  own and inherits a merged one's, e.g. an nginx location its parent's). A
  rule set without one, merged or its own, does not look up anything
  (`Database is not open. Use: SecGeoLookupDb directive.`), and a file that
  cannot be opened is an error unless the same configuration opened a
  database before it.
- **`@validateSchema`/`@validateDTD` read their file once.** *C++:* the
  schema or DTD file is read and parsed at every evaluation. *Here:* it is
  parsed by the first evaluation that can load it and kept (with
  SecXMLExternalEntity Off the load still fails at every evaluation, as
  before), so a file edited or removed later is not read again until the
  rules are reloaded. *Why:* parsing a schema per request is costly. Test:
  `transaction::body::tests::xml::tests::dtd_and_schema_are_parsed_once`.
- **`@validateSchema` in the debug log**: when no validation context can
  be made, the errors of loading the schema follow the line ("XML: Failed
  to create validation context. XML Error: ..."). Before, and in C++,
  they were written over its start (" XML Error: no rootte validation
  context."). Test:
  `validate_schema::tests::the_load_errors_follow_the_context_failure`.
- **libxml2 validation callbacks** use libxml2's structured error handler
  (C variadic callbacks cannot be written in stable Rust); messages and counts
  were checked to be the same.
- **XML schemas load when threads load their first ones at once.**
  *C++:* `xmlInitParser()` alone is called at start; libxml2 sets up the
  built-in types of XML schemas on the first schema it parses, and that
  is not thread safe. Two threads whose `@validateSchema` loads the first
  schemas of the process at the same moment could fail the load ("the
  given type is not a built-in type"; the operator then matches, as for a
  missing schema) or free memory twice (libxml2 2.14: a failed load in 30
  to 40% of processes with 8 threads, double frees in some). *Here:*
  `modsecurity_native::libxml2::init_parser` sets the types up, once per
  process, before any schema is parsed; `Schema::load` calls it too.
  nginx workers are single threaded and were not affected; multi-threaded
  embeddings (the tower middleware, the Rust API) were. *Why:* a crash
  and spurious matches. Regression test:
  `crates/modsecurity-native/tests/schema_threads.rs` (fails every run
  without the change).
- **@inspectFile with a .lua file that does not load.** *C++/before:* a
  `.lua` file that did not compile, or any `.lua` file in a build without
  Lua, was run as an external program. *Here:* the rule is refused with
  the load error ("Problems load script: ..." or "Lua support was not
  enabled."). *Why:* running a script file as a program is never what the
  rule means. Regression test:
  `operators::inspect_file::tests::a_lua_script_that_does_not_load_is_an_error`.

### Transformations

- **`t:normalisePathWin` treats every backslash as a separator.** *C++:*
  only the byte being read and the next one were converted from `\` to
  `/`. A backslash that the skipping of repeated separators or of a self
  reference reached was copied as it was, and then did not separate
  segments: `..\\\..\\\windows` gave `..\..\windows`, `/./\` gave `\`,
  and `\a\\\b\..\c` gave `/c` (the back reference removed `a\b` as one
  segment). *Here:* every backslash becomes `/` first, then the path is
  normalised as by `t:normalisePath`: `../../windows`, `/`, `/a/c`. Every
  path up to 12 bytes over `/`, `\`, `.` and a letter was compared: a
  third of them differ (7.2 million kept a backslash, 0.2 million lost a
  segment), and none keeps a backslash now. `t:normalisePath` is
  unchanged. *Why:* the transformation exists so that rules see one form
  of a Windows path. Regression test:
  `normalise_path::tests::every_backslash_is_a_separator_on_windows`.
- **`t:parityEven7bit` and `t:parityOdd7bit` give every byte the parity
  they name** (2026-12-15). *C++ and before:* the parity was counted on
  all eight bits of the input byte, the high bit included, and then the
  high bit was set or cleared by it; for a byte above 0x7f the result
  had the opposite parity (`t:parityEven7bit` left 0x80 as it is and made
  0x81 0x01, both with odd parity). *Now:* the seven low bits decide the
  high bit, so every byte comes out with the parity asked for; bytes up
  to 0x7f give what they gave (the upstream vectors only have those).
  *Why:* the name says so, and the result no longer depends on a bit the
  transformation then overwrites. Regression tests:
  `parity_7bit::tests::a_byte_with_the_high_bit_set_gets_the_parity_asked_for`
  and `every_byte_gets_the_parity_asked_for` of
  `modsecurity-transformations`.

### Variables, macros and TX

- **A single valued variable has the origin of its current value.** *C++:*
  every `AnchoredVariable::set` adds an origin and `unset` keeps them, so
  MATCHED_VAR and MATCHED_VAR_NAME collect one origin per match in the
  transaction, and a rule matching them reports all of them in `[ref]`
  (CRS 932240: `v259,1v259,1…`). *Here:* setting a variable replaces its
  value and origin, and unsetting clears both. ARGS_COMBINED_SIZE and
  FILES_COMBINED_SIZE still carry the origins of every argument or file.
  *Why:* memory grew with the number of matches, and the reference was
  wrong. Regression test:
  `variables::single::tests::matched_var_has_the_origin_of_its_value`.
- **The request line is at the start of the request** (2026-12-17). The
  origins of `REQUEST_LINE`, `REQUEST_PROTOCOL`, `PATH_INFO`,
  `REQUEST_FILENAME` and `REQUEST_BASENAME` are offsets in a request that
  starts with its request line, as those of `REQUEST_URI` and
  `QUERY_STRING` are. *C++ and before:* they were counted from what the
  transaction had so far, so a connector that gives the URI after a
  header, or twice, got some of the references of a match
  (`v<offset>,<length>`) further on. *Why:* one request line has one
  place. No rule sees an origin; nginx gives the URI once, first.
  Regression test:
  `transaction::request::tests::the_request_line_is_at_the_start`.
- **The origin of a cookie is where it is in the `Cookie` header**
  (2026-12-17). The origins of `REQUEST_COOKIES` and
  `REQUEST_COOKIES_NAMES` are the `v<offset>,<length>` of a match's
  reference. *C++ and before:* the header was read with a running count
  that added the length of a value even where there is none: the empty
  value of a cookie without `=` (`foo` in `foo; bar=1`) started one
  byte after its name, and every cookie after it one byte too far; a
  piece of whitespace only (`" ; a=b"`) put the cookies after it too
  far by the length of its whitespace. *Now:* the header is read once,
  by the function that also finds the cookie values the audit log hides
  (`sanitize*`), and each name and value is at its place in the header.
  Names and values are as before. *Why:* a reference that does not lead
  to the value, and two readings of the header that had to be kept in
  step. Regression test:
  `transaction::request::tests::cookies_are_found_where_they_are`.
- **`UNIQUE_ID` and `REQBODY_PROCESSOR_ERROR_MSG` have their own
  names** (2026-12-17). *C++ and before:* their values were named
  `UNIQUEID` and `PROCESSOR_ERROR_MSG`: in the logs (`against variable
  `UNIQUEID'`), in `MATCHED_VAR_NAME` and `MATCHED_VARS_NAMES`, and to
  Lua. *Now:* they are named as rules write them. *Why:* a name no rule
  can write; no test of the original suites depends on it. Regression
  tests: `variables::table::tests::seclang_and_lua_lookups_differ_as_in_cxx`,
  `variables::tests::factory_single_and_runtime_variables`.
- **The value of `WEBAPPID` is named `WEBAPPID`** (2026-12-17). *C++
  and before:* it was named with the part of the variable's name after
  a `:`, which is empty: the logs said `against variable `'`,
  `MATCHED_VAR_NAME` was empty, and `ctl:ruleRemoveTarget*` could not
  name it. *Now:* `WEBAPPID`. *Why:* an empty name says nothing, and a
  removal of the target did nothing. Regression test:
  `variables::tests::computed_variables`.
- **The value of `REMOTE_USER` is named `REMOTE_USER`** (2026-12-17).
  *C++ and before:* it was named `REQUEST_HEADERS:Authorization`, the
  header it is decoded from: the logs and `MATCHED_VAR_NAME` said so,
  `ctl:ruleRemoveTarget*=...;REMOTE_USER` and `!REMOTE_USER` in
  `SecRuleUpdateTarget*` did not remove it, and a removal of
  `REQUEST_HEADERS:Authorization` removed it too. *Now:* it is named
  `REMOTE_USER`, at the place of the header (its origin is the
  header's). *Why:* the name of another variable. Regression test:
  `variables::tests::remote_user`.
- **`DURATION` is elapsed time.** *C++:* the CPU time the whole process
  used since the transaction was created (`CLOCK_PROCESS_CPUTIME_ID`), in
  seconds with six decimals: it does not advance while a request waits and
  it counts the work of other requests. *Here:* the time since the
  transaction was created, on the monotonic clock, still in seconds with
  six decimals. *Why:* the variable is for telling slow transactions
  (upstream #3694). The unit stays (the reference manual says
  milliseconds) because the regression case `issue-1725.json` expects
  `0.[0-9]+`. Regression test:
  `variables::tests::duration_is_the_elapsed_time`.
- **The whole `TX` collection is visited in the order of its names.**
  *C++:* `TX`, `&TX` and `TX:/regex/` visit the variables in the reverse
  of the bucket order of a libstdc++ `std::unordered_multimap` with 1,000
  reserved buckets: an order that depends on the hash of each name.
  *Here:* in the order of the names, compared without case
  (`TX:alpha`, `TX:Beta`, `TX:score`). A variable keeps the spelling it
  was first set with, and `TX:name` is as before. *Why:* the order was an
  artifact of a hash table, and keeping it meant a table of 1,000 buckets
  for every transaction, in a container that reproduces libstdc++; names
  are unique in `TX`, so a map is enough. *What it changes:* which of
  several matching variables a rule sees first (the order of its
  `Target value` lines in the debug log, and the variable a message names
  when more than one matches). On the differential run the outputs and
  the audit logs are the same; the debug log has the same lines with the
  `TX:/regex/` targets of 1,294 lines in another order. Regression test:
  `modsecurity_collections::transaction::tests::visited_in_the_order_of_the_names`.
- **The request collections are visited in the order of the request.**
  *C++:* `ARGS`, `ARGS_GET`, `ARGS_POST`, `REQUEST_HEADERS`,
  `REQUEST_COOKIES`, `RESPONSE_HEADERS`, `FILES` and the other collections
  filled from the request are libstdc++ `std::unordered_multimap`s: a
  whole collection (`ARGS`, `ARGS:/regex/`, `&ARGS`, `ARGS_NAMES`) is
  visited in the reverse of its bucket order, which depends on the hash
  of each name and on how many names there are. *Here:* in the order the
  entries were added, which is the order of the request (the first
  argument first, the first header first). Under one name nothing
  changes: `ARGS:name` and `%{ARGS.name}` give the most recent value
  first, and a lookup of one header by name gives the most recent one,
  as before. *Why:* the order was an artifact of a hash table, and
  reproducing it took a 1,189-line copy of libstdc++'s table (bucket
  layout, prime rehash policy) plus a second index to keep it from being
  quadratic; the order of the request is what a rule author expects and
  what the audit log should show. No test of the upstream suites depends
  on the old order. *What it changes:* which of several matching values a
  rule sees first, and the order of the headers in parts B and F of the
  audit log (the order they were sent in). On the differential run the
  interventions and messages (`out.txt`) and the concurrent audit log are
  the same, the debug log has the same lines in another order, and the
  native and JSON audit logs differ in the place of one request header
  in 7 and 5 entries. Regression tests:
  `variables::multi::tests::resolutions_append_in_the_order_of_the_request`,
  `audit_log::tests::repeated_headers_are_one_key_of_the_json_entry`.
- **`setvar:tx.KEY=+N` (and `-N`) reads the key it writes.** *C++:* the
  key written was expanded with the rule (`%{rule.id}` and the other
  `RULE` macros give the rule's properties), the key read without it:
  `setvar:tx.%{rule.id}_hits=+1` in a `SecRule` read `tx._hits` and so
  stored 1 every time; and a key that expanded to nothing (`%{rule.id}`
  alone, `%{tx.missing}`) read every TX variable and started from the
  first one's value. *Here:* the value read is the one of the key
  written, as for the persistent collections. *Why:* counters named
  after the rule did not count, and an empty key added to an unrelated
  value. Regression test:
  `actions::set_var::tests::arithmetic_reads_the_key_it_writes`.
- **`%{rule.*}` expands in every string of a `SecRule`.** *C++:* the
  macros of `RULE` (`%{rule.id}`, `%{rule.msg}`, `%{rule.logdata}`,
  `%{rule.rev}`, `%{rule.severity}`) gave the rule's properties in
  `setvar` only; in `msg`, `logdata`, `tag`, the operator's parameter and
  the other actions (`initcol`, `setuid`, `redirect`, ...) they gave
  nothing. *Here:* they give the rule's properties wherever a rule's
  string is expanded (and in every kind of rule, see the next entry).
  Inside the expansion of `RULE:msg` or
  `RULE:logdata`, those two give nothing, so a `msg` that names its own
  `%{rule.msg}` is expanded once instead of without end. *Why:* approved
  by the owner; a message or tag naming its rule's id is a common need.
  Regression test:
  `variables::rule::tests::rule_macros_in_the_strings_of_a_rule`.
- **`%{rule.*}` in `SecAction` and `SecRuleScript` rules.** *C++:* the
  macros of `RULE` gave nothing in these rules, also in `setvar`:
  `RunTimeString::evaluate` casts the rule to `RuleWithOperator`, which a
  `SecAction` (`RuleUnconditional`) and a `SecRuleScript` (`RuleScript`)
  are not (owasp-modsecurity/ModSecurity#3733, open). *Here:* they give
  the rule's properties in any kind of rule. *Why:* approved by the
  owner; the cast is a leftover of a C++ refactoring, and `%{RULE.id}` in
  a `SecAction` is the rule's id. Regression tests:
  `run_time_string::tests::rule_macros_receive_every_kind_of_rule`,
  `variables::rule::tests::rule_macros_in_the_strings_of_a_rule`,
  `lua::tests::rule_macros_in_a_script_rule`.

### Persistent collections

- **The LMDB backend answers as the in-memory one does.** With
  persistent collections stored in LMDB, *C++* (and this engine until
  now):
  - a variable looked up by name (`IP:counter`) also gave every variable
    whose name begins with it (`IP:counter2`);
  - exclusions (`!IP:name`) were not applied;
  - a variable selected by regular expression was reported without the
    collection (`1.2.3.4::app::name` where the in-memory backend reports
    `IP:1.2.3.4::app::name`);
  - every lookup read the whole database.
  *Here:* a name selects that variable alone, exclusions apply, the
  collection is part of the reported name, and a lookup reads the key or
  the compartment it asks for. Names ignore case in every backend (see
  "Persistent collections: names ignore case, records do not, in every
  backend"). Regression test:
  `backend::contract` in `modsecurity-collections`, the same assertions
  for both backends.
- **Persistent collections: names ignore case, records do not, in every
  backend.** *C++:* the in-memory backend compared whole keys ignoring
  case, the record included (`setsid` with `AbC` and with `abc` was one
  session); LMDB compared keys exactly (`setvar:ip.Score` then `IP:score`
  found nothing). *Here:* the name of a variable ignores case
  (`setvar:ip.Score` is `IP:score`), as in ModSecurity v2, and the record
  (`initcol`, `setsid`, `setuid`, `setrsc`) and the `SecWebAppId` do not,
  in every backend: names are stored in lower case, and keys are compared
  exactly. A value an existing LMDB or redb file holds under a name with
  capitals is no longer found (it expires or is swept). *Why:* approved by
  the owner; one rule for every backend, and session ids are case
  sensitive. Regression test:
  `variables::persistent::tests::names_ignore_case_records_do_not`.
- **Each persistent collection has keys of its own in LMDB's and redb's
  file.** *C++:* the five collections shared the LMDB file's keys:
  `<record>::<SecWebAppId>::<name>`, without the collection, so `SESSION`
  with the id `1.2.3.4` and `IP` `1.2.3.4` were one record (a client that
  chooses its session id could change another address's counters).
  *Here:* the keys of the file start with the collection's name
  (`IP::1.2.3.4::app::score`); logs and rule messages name the variables
  as before. Records an existing file holds under the old keys are no
  longer found: they are swept once expired. A C++ libmodsecurity sharing
  the file does not find what this library stores, nor this library what
  it stores. *Why:* approved by the owner. Regression tests:
  `variables::persistent::tests::collections_do_not_share_records`,
  `backend::contract` (modsecurity-collections).
- **An exclusion from a persistent collection takes effect.** *C++:* an
  exclusion such as `IP:/^score/|!IP:score_x` or `IP|!IP:a` was compared
  with the stored key (`<record>::<SecWebAppId>::a`), which no excluded
  name is, so it excluded nothing. *Here:* it is compared with the name of
  the variable, as for `ARGS` or `TX`: `!IP:a` (and `!IP:/regex/`) leaves
  `a` out of `IP`, `IP:/regex/` and `IP:a`. A rule with such an exclusion
  no longer matches the variable it excludes. *Why:* approved by the
  owner (a detection change: the rule writer's exclusion is honoured).
  Regression test: `variables::persistent::tests::exclusions_name_variables`.
- **Regular expression keys of persistent collections (`IP:/regex/`,
  `GLOBAL:/regex/`, ...).** *C++:* the expression is prefixed with the
  compartment of the transaction (`10.0.0.1::app::` + expression),
  compiled for every evaluation, and searched in the full keys of every
  compartment of the collection. So the compartment is read as an
  expression (`10.0.0.1` also matches the keys of `1000001`), an
  expression anchored with `^` never matches, and each evaluation walks
  the keys of all clients. *Here:* the expression compiled when the rule
  is loaded is matched with the names of the keys of the transaction's
  own compartment. *Why:* one client's rule must not select another
  client's keys, and `^` should work. The tests of the original
  ModSecurity (`collection-regular_expression_selection.json`) pass.
  Regression test:
  `variables::persistent::tests::regex_keys_of_a_persistent_collection`.
- **`SecRule IP` and `&IP` see the variables of the record.** *C++:* a
  persistent collection without a key as a target (`IP`, `SESSION`,
  `USER`, `GLOBAL`, `RESOURCE`, and their counts `&IP`, ...) found
  nothing: its record (`initcol`, `setsid`, ...) was looked up as one key,
  `<record>::<SecWebAppId>::`, which no variable has. `&IP` was always 0.
  *Here:* the target is every live variable of the transaction's record,
  as `TX` is every variable of the transaction (and as in ModSecurity v2);
  the variables are named as `IP:/regex/` names them. *Why:* the targets
  are documented, and found nothing because of how the C++ code built the
  key; the change adds matches and removes none. Regression test:
  `variables::persistent::tests::every_variable_of_a_record`.
- **`setvar:!session.name` removes the variable.** *C++:* a variable of
  the `SESSION` collection is stored under the session key and the web
  application id, and deleted under the session key and the key of the
  `IP` collection: the deletion finds nothing and the variable stays.
  *Here:* it is deleted where it was stored, as for the other
  collections. Regression test:
  `variables::tests::persistent_collections_are_compartmentalised`.
- **Collection names in initcol and expirevar.** *C++:* `initcol` and
  `expirevar` accept only lowercase collection names (`expirevar:IP.x=60`
  does nothing, `initcol:IP=...` is refused), while targets, `setvar` and
  Lua accept any case. *Here:* every place reads the name ignoring case.
  *Why:* one name, one meaning. Regression tests:
  `variables::persistent::tests::collection_names_ignore_case`,
  `actions::expire_var::tests::collection_names_ignore_case`,
  `actions::init_col::tests::collection_names_ignore_case`.
- **`setvar:ip.x=+N` (and `-N`) is one step of the storage.** *C++:* the
  value of a persistent collection (`IP`, `SESSION`, `USER`, `GLOBAL`,
  `RESOURCE`) is read, and the sum stored in a second step; another
  transaction (thread or nginx worker) that read the same value in
  between stores the same sum, and one addition is lost. Under load
  most are: with 4 nginx workers, 16 parallel clients and a rule that
  denies an address above 100 hits, 394-396 of 400 requests passed (LMDB
  and redb alike), so a per-address limit did not limit. *Here:* the
  read and the write are one write transaction of LMDB or redb (one
  writer at a time, across processes) or one hold of the in-memory
  backend's lock (`Collection::update`); the same test lets exactly
  100 pass. An expired value still starts over at 0 and a live one keeps
  its expiry. `TX` belongs to one transaction and is unchanged; so are
  `=value` and removal. The debug line "Saving variable: ..." now comes
  after the value is stored, and is not written when the storage fails
  (the failure is). *Why:* counters in persistent collections exist to
  count across requests. Regression tests:
  `actions::set_var::tests::concurrent_additions_to_a_persistent_collection_are_all_counted`,
  `backend::contract::lmdb_processes_share`,
  `backend::contract::redb_processes_share`.
- **`initcol`, `setsid`, `setuid` and `setrsc` run before the `setvar`s
  of their rule, on every match of it.** *C++:* the `setvar`s of a rule
  run on every match of its operator and its other actions once the
  chain matched, so a `setvar` ran before the `initcol` of the same
  rule: `initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1` counted under the
  key selected before the rule, in the first such rule the empty one,
  where every client is the same client. *Here:* the four actions that
  name the record of a collection run first, wherever the rule has them
  (those of `SecDefaultAction`, the rule's own, then those of
  `SecRuleUpdateActionById`), then the `setvar`s; as in ModSecurity v2,
  where the actions of a rule run when it matches. *What it changes
  besides:* in a chain they run when their own rule matches and no
  longer when the whole chain did: the next rules of the chain read the
  record (`IP:flag`, `SESSIONID`), and a chain that does not match
  leaves the record named (and `SESSIONID`, `USERID`, `RESOURCE` set).
  With `multiMatch` they run at each match. In the debug log they are
  "Running [independent] (non-disruptive) action". *Why:* approved by
  the owner (2026-12-11); a counter per client written in one rule
  counted all clients together, without a word in a log. The CRS rules
  are not affected (the differential run is identical). Regression
  tests: `eval::actions::tests::a_setvar_writes_to_the_record_its_rule_names`,
  `a_chain_reads_the_record_its_first_rule_names`.
- **A storage failure of the persistent collections is in the server
  log.** *C++:* when the storage of `IP`, `SESSION`, `USER`, `GLOBAL` or
  `RESOURCE` failed (LMDB's file full or not writable, ...), the debug log
  said so at level 1 and the rules went on as if nothing were stored:
  counters stopped counting with nothing in the error log. *Here:* the
  failure is written to the debug log at level 1 ("Persistent collection:
  put failed (REASON)", with every backend) and also to the server log
  callback, when it takes text (`ModSecurity: Warning. The persistent
  collections cannot be used: put failed (...)`): the first one, then at
  most one a minute per engine instance, saying how many were not
  reported. The rules still go on without the storage (nothing stored,
  nothing found). An LMDB file whose database cannot be opened is not
  used. A Rust callback that takes rule messages
  (`ServerLogFormat::RuleMessage`) gets it as text (`ServerLogEntry::Text`),
  and the nginx connector writes it to the error log at `warn`. *Why:* a
  failing storage disables rate limiting and the other uses of the
  collections, and nobody looks at the debug log in production.
  Regression tests: `instance::tests`.
- **LMDB's file holds 1 GiB.** *C++:* the LMDB environment of the
  persistent collections was opened with LMDB's default map size, 10 MiB,
  which is also the largest the file can grow to: a few tens of thousands
  of records (one per client with `initcol:ip=%{REMOTE_ADDR}`) filled it,
  and then nothing more was stored. *Here:* the map is 1 GiB (256 MiB on
  32-bit platforms); the file is sparse, so only the pages written take
  disk space. The errors of LMDB are reported in its words
  (`MDB_MAP_FULL: Environment mapsize limit reached`, the reason the file
  could not be opened) instead of `code -30792`, and a record too long
  for the file says so. The file stays `MDB_DUPSORT`, as libmodsecurity
  opens it, which limits a record to 511 bytes (a value of about 470). *Why:* records are stored that were refused.
  Regression tests: `lmdb::tests::the_file_holds_more_than_lmdbs_default`
  (modsecurity-native), `backend::lmdb::tests` (modsecurity-collections).
- **`SecDataDir` is the directory of the persistent collections' file.**
  *C++:* `SecDataDir` was accepted and ignored: the LMDB file was
  `./modsec-shared-collections`, in the working directory, which under
  nginx is often `/`, where workers may not write (then nothing was
  stored). *Here:* the file (`modsec-shared-collections`, or
  `modsec-shared-collections.redb` with redb) is in the directory of
  `SecDataDir`, as in ModSecurity v2; without it, in the working
  directory as before. The directory must exist and be writable by the
  processes that serve requests; when it is not, the server log says so
  with the path and the reason. The file is opened once per process, by
  the first request that uses a collection, in the directory of the
  first rule set that a request was made with and that names one (a
  reloaded nginx starts new workers, which take the new value). *Why:*
  the directive is documented for this, and the recommended configuration
  sets it. Regression test:
  `instance::tests::the_collections_file_is_in_sec_data_dir`.
- **The LMDB collections file does not wait for the disk, and is good for
  one boot of the system (Linux).** *C++:* every commit to the persistent
  collections is flushed to the disk before it returns, in the thread
  that serves the request. Measured through nginx with a counter per
  client (`setvar:ip.hits=+1` and `expirevar`, two commits a request):
  277 requests a second at 58 ms each, where the same server does 33,000
  without the flush; every other request of the worker waits as well.
  *Here:* on Linux the file is opened `MDB_NOSYNC`: a commit is in the
  system's cache when it returns. A process that dies loses nothing. A
  system that dies (power, a kernel crash) may leave a file LMDB cannot
  use, and LMDB cannot tell: so the file `modsec-shared-collections-boot`
  beside it names the boot of the system it was written in
  (`/proc/sys/kernel/random/boot_id`), and the first process that opens
  the collections in another boot, or finds a file without that name,
  deletes the file and starts an empty one. (Reading the file to see
  whether it is good was tried and does not work: of five files made as
  a power failure leaves them, the newest header over data pages of
  which some are old, a scan of every record read two without an error,
  one with 5,002 records missing and one with 16 that were deleted, and
  LMDB aborted the process on the three others.) Elsewhere (no boot id)
  nothing changes: the commits are flushed and the file is kept. *What it
  changes:* the persistent collections survive a restart or reload of
  the server, and no longer a restart of the system; the file of an
  earlier version is deleted at the first use. *Why:* approved by the
  owner (2026-12-10); the records are counters and flags with an expiry,
  and a server that stops for milliseconds at every one of them is the
  greater harm. The redb backend is unchanged: it flushes every commit
  (144 requests a second in the same test), and its mode without a flush
  is not available to a file several processes write. Regression tests:
  `backend::lmdb::tests::the_file_is_of_one_boot`,
  `the_boot_has_an_id` (modsecurity-collections).
- **`SecCollectionTimeout`: a record of a persistent collection is gone
  when it has not been written for an hour.** *C++:* the directive is
  read and ignored, and a record stays until its `expirevar` or `unset`:
  with `initcol:ip=%{REMOTE_ADDR}` and a `setvar` that no `expirevar`
  follows, every client ever seen stays. The file of the stored
  collections fills (8 million records in its 1 GiB) and new clients are
  no longer counted; in memory the process grows without end. *Here:*
  `SecCollectionTimeout SECONDS`, as in ModSecurity v2: 3600 when not
  set, at most 2592000 (30 days), and a value beyond that is refused when
  the rules are loaded. Every write of a record (`setvar`, `expirevar`,
  Lua's `m.setvar`) gives it that long from then; reading it does not. A
  record is gone at the earlier of this time and the one `expirevar` gave
  it, and the sweeps delete it as they delete an expired one. The timeout
  is the one of the rule set of the transaction that writes. *Two
  differences from v2:* the timeout is per variable and not per
  collection (v2 keeps every variable of a client for as long as one of
  them is written; here `ip.blocked` set once is gone an hour later
  although `ip.hits` is still counted), because a variable is a record
  of its own in the storage; and `SecCollectionTimeout 0` is no timeout,
  the behavior until now (in v2 it is a collection that is not kept).
  *What it changes:* a flag meant to stay (`setvar:ip.blocked=1` without
  `expirevar`) lasts an hour after it was last set, unless the timeout
  says otherwise. A record written by an earlier version has no timeout
  until it is written again. The record format has a field more
  (`"__timeout_":`, between `"__expire_":` and `"__value_":`), which an
  earlier version reads as a value. *Why:* asked for by the owner
  (2026-12-10) after the stores were found to fill. Measured through
  nginx with LMDB, a counter for each of 31,000 new clients a second and
  no `expirevar`: the file stays at 23 MB with a timeout of 3 seconds,
  and reaches 173 MB in 45 seconds without one. Regression tests:
  `backend::collection_data::tests::a_record_times_out_after_its_last_write`,
  `backend::contract` (each backend),
  `collections::tests::writes_are_made_with_the_timeout_of_the_transaction`
  (modsecurity-collections), `parser::tests::collection_timeout`,
  `rules_set::properties::tests::merge_keeps_values_set_in_to`.

### Request and response bodies

- **Multipart: padding after the final boundary.** *C++:* a space or a tab
  between `--boundary--` and the line break (`--abc-- \r\n`) is "Invalid
  boundary", and at the end of a body without a line break "Final boundary
  missing": `REQBODY_ERROR` is 1. *Here:* spaces and tabs are accepted
  there. *Why:* RFC 2046 allows them (upstream #3782), and what follows the
  final boundary is still `MULTIPART_DATA_AFTER`. *Kept:* padding after a
  boundary between two parts (`--abc \r\n`), which the RFC allows too, is
  "Invalid boundary". Servers differ about it: Go and Python begin a part
  there, and Ruby's Rack goes on with the part before it, so that the
  content of a file for this engine would be a form field for the
  application. Regression tests:
  `transaction::body::tests::multipart::tests::padding_after_the_final_boundary`,
  `padding_after_another_boundary_is_refused`.
- **Multipart: the word `boundary` inside a boundary is not a second
  parameter.** *C++:* "Multiple boundary parameters in C-T" counts the
  word `boundary` whenever a `=` follows it anywhere later in the header,
  so `multipart/form-data;boundary=----geckoformboundary4a7;charset=UTF-8`
  (Firefox behind a gateway that adds a charset) is refused. *Here:* the
  word counts when a `=` comes right after it (white space allowed), in
  any case, wherever it is; that header is accepted. Still refused: two
  `boundary` parameters separated by `;`, `,` or a space, and
  `boundary=aBoundary=b`, `boundary=a; myboundary=b`. The unreachable
  check "Invalid boundary in C-T (content)" is removed. *Why:* a false
  positive on a common client (upstream #3610), without accepting a header
  in which a server could find a second boundary. Regression test:
  `transaction::body::tests::multipart::tests::the_word_boundary_in_a_boundary_is_not_a_second_parameter`,
  `two_boundary_parameters_are_refused`;
  `multipart::content_type::tests::helpers` (modsecurity-body).
- **Multipart: an invalid Content-Disposition is explained.** *C++ 3.0.17:*
  `Multipart: Invalid Content-Disposition header (-7): <header>`, a number
  only. *Here:* the reason in words between the number and the header,
  the text of 3.0.18, which its tests read: `... (-7): end of header
  after opening quote: <header>`, `... (-4): parameter has no value:
  <header>`; the number and the header stay because the regression cases
  expect them (`(-15)` to `(-18)`). *Why:* the number means nothing to
  who reads the log (upstream #3655). Regression test:
  `transaction::body::tests::multipart::tests::an_invalid_content_disposition_says_what_is_wrong`.
- **Multipart: a parameter of Content-Disposition given twice is refused
  also when the first one is empty** (2026-12-15). *C++ and before:* a
  second `name`, `filename` or `filename*` was found by looking whether
  the first had a value, so `filename=""; filename="x.php"` (and
  `name=""; name="a"`) was accepted, with the second value. A server
  that takes the first reads a form field there, whose content is an
  argument; this parser read a file, whose content is in no argument
  that a rule inspects. *Now:* the header is refused as any repeated
  parameter is: `MULTIPART_DUPLICATE_PART_HEADER` and
  `MULTIPART_STRICT_ERROR` are 1 and the body is in error
  (`REQBODY_ERROR`). One `filename=""` is still a form field (what a
  browser sends for a file input nothing was chosen for), and `filename`
  with `filename*` is still one of each. *Why:* two readings of one
  part. Regression test (crate `modsecurity-body`, `tests/multipart.rs`):
  `a_parameter_given_twice_is_refused_also_after_an_empty_one`.
- **The origin of a multipart variable is where its value is in the
  body** (2026-12-15). The origin is the `v<offset>,<length>` of a value
  in the reference of a match (audit log part H, the error log). *C++
  and before:* the parser counted positions as it read lines, and
  several counts were off:
  - `FILES_SIZES` and `FILES_COMBINED_SIZE` started one byte after the
    content of the file when the lines of the body end with CR LF;
  - `FILES_TMP_CONTENT` of a saved file of several lines pointed at its
    last line, and had offset 0 for a file that is not saved;
  - a `name` or `filename` without quotes started one byte early, and so
    did the charset and the language of `filename*`; a name with
    escaped characters started late;
  - every value after a line longer than 4,096 bytes was short by the
    line ends of that line;
  - `MULTIPART_PART_HEADERS` pointed after the start of the header line
    (three bytes in a CR LF body, more in a part with several headers);
  - after a carriage return that would be the last byte of the
    4096-byte buffer, which is held back and looked at again, the loop
    counter that gives the buffer's end in the body counted it twice, so
    the origins of `FILES_SIZES`, `FILES_TMP_CONTENT`,
    `FILES_COMBINED_SIZE` and of the `MULTIPART_NAME`,
    `MULTIPART_PART_HEADERS` and `MULTIPART_FILENAME` entries of later
    parts were one byte too far.

  *Now:* the parser reports where a value is in the body as a range, and
  the transaction adds where the body starts. The content of a part
  (`ARGS`, `ARGS_POST`, `FILES_SIZES`, `FILES_TMP_CONTENT`,
  `FILES_COMBINED_SIZE`) is the range from its first byte to its last; a
  name starts at its first character; a header line is the line, to the
  end of the last line folded into it. One count is kept as it was,
  because `offset-variable.json` of the regression suite expects it: the
  name of `filename*` starts at the quote before it and is as long as
  the decoded name. *Why:* a reference that does not lead to the value.
  No rule sees an origin, and the audit log sanitizer did not depend on
  these (it compares the bytes and searches). Regression tests (crate
  `modsecurity-body`, `tests/multipart.rs`):
  `an_origin_is_where_the_value_is`,
  `the_content_of_a_part_is_at_its_origin`.
- **`FILES_TMP_CONTENT` keeps the file's line breaks.** *C++:* the
  multipart parser holds back the line break at the end of each line of a
  part, in case the boundary follows, and adds it before the next data:
  it was written to the temporary file but not added to the variable, so
  `FILES_TMP_CONTENT` was the file without its line breaks (`line one`
  and `line two` gave `line oneline two`). *Here:* the variable is the
  file as it is saved. *Why:* rules see what was uploaded (a pattern
  anchored at a line, or spanning two, matches as in the file).
  Regression test:
  `transaction::body::tests::multipart::tests::files_tmp_content_is_the_file`.
- **`SecUploadFileLimit` counts files, and the last one allowed is kept
  whole.** *C++ (and v2):* the limit was checked for every piece of a
  file's data, against the number of files created so far, so the last
  file allowed (the N-th of `SecUploadFileLimit N`) stopped being written
  after its first line, and a request with exactly N files set the error
  (`REQBODY_ERROR`, `MULTIPART_STRICT_ERROR`), which the recommended
  configuration denies. *Here:* the limit is checked when a part needs a
  file: N files are written whole and nothing is wrong; the (N+1)-th is
  counted but not written, and sets the error, as before. A request with
  exactly N files of several lines is no longer blocked by the strict
  error. *Why:* approved by the owner (a detection change: it removes a
  false error). Regression test:
  `transaction::body::tests::multipart::tests::upload_file_limit`.
- **`MULTIPART_FILE_LIMIT_EXCEEDED` is 1 for a body with more files than
  `SecUploadFileLimit`** (2026-12-15). *C++ and before:* the variable
  exists and is never set; a body over the limit only showed in
  `MULTIPART_STRICT_ERROR` and in `REQBODY_ERROR_MSG`, and a rule on the
  variable (as the reference manual of v2 describes it) never matched.
  *Now:* it is `1` for such a body. For any other body it stays not set,
  where v2 has `0`: the regression suite of the original ModSecurity
  reads `FL %{MULTIPART_FILE_LIMIT_EXCEEDED}` as `FL ` and nothing
  (`request-body-parser-multipart.json`). *Why:* a documented variable
  that no body can set. Regression test:
  `transaction::body::tests::multipart::tests::upload_file_limit`.
- **`FILES_COMBINED_SIZE` is the sum of the file sizes, however large.**
  *C++* adds the sizes in an `int`: past 2 GB in total the variable
  wraps around and turns negative, so a rule such as
  `FILES_COMBINED_SIZE "@gt 1000000"` stops matching an upload that is
  very large. *Here:* the sum in a 64 bit integer. Regression test:
  `multipart::tests::combined_size_of_large_files`.
- **The temporary file of an upload that was cut short is deleted.**
  *C++* (and this engine until now): when the body ends inside a file
  part (no final boundary), that part's temporary file is not among the
  ones marked for deletion and stays in `SecUploadDir` for good; a client
  can fill the directory with them. *Here:* a temporary file is deleted
  when its transaction ends unless `SecUploadKeepFiles On` keeps it, and
  only the files of completed parts are kept. Regression test: the cases
  `an upload cut short` of `crates/modsecurity-body/tests/multipart.rs`.
- **An upload file that cannot be given its permissions is deleted.**
  *Before:* when `SecUploadFileMode` could not be applied to a file part's
  temporary file, the file was closed and counted as never created, so it
  was not deleted when the transaction ended: it stayed in `SecUploadDir`.
  *Here:* it is deleted like any other temporary file (it is still not
  written to). *Why:* a leftover upload holds request data nobody asked to
  keep. Regression test:
  `multipart::tmp_file::tests::a_file_that_cannot_be_made_leaves_nothing`.
- **`URLENCODED_ERROR` and argument names.** *C++:* the form decoder's
  invalid-escape counter is reset when the value is decoded after the
  name, so a bad escape only in the name (`a%zz=b`) does not set
  `URLENCODED_ERROR`. *Here:* the counts of the name and the value are
  added. *Why:* the name is part of the arguments, and the reset was an
  accident of the out parameter. Regression test:
  `transaction::arguments::tests::invalid_escape_in_an_argument_name`.
- **A JSON body is parsed on its own**: when a transaction processes a
  request body a second time (a second `msc_process_request_body`), the
  JSON processor starts from nothing. Before, and in C++, it kept the
  state of the first body: after `{"a":[1,2` (an error), the body `[3]`
  gave the argument `json.a.array_2.array_0`, now `json.array_0`; and
  "Parsing depth limit exceeded", once reported, was added to the error
  of every later body.
- **The JSON body processor's error is one line.** *C++:*
  `REQBODY_ERROR_MSG` is yajl's text with its trailing line feed ("JSON
  parsing error: parse error: trailing garbage\n", logged as `\x0a`), and
  "Parsing depth limit exceeded" follows the line feed. *Here:* the text
  has no line feed, and an added reason is a sentence after it
  ("...callback return value. Parsing depth limit exceeded"). *Why:* the `\x0a` in `logdata` reads as if it were
  part of the request; upstream #2278. Regression test:
  `transaction::body::tests::json::tests::the_error_message_is_one_line`.
- **The arguments of a JSON or XML body have a total size limit.**
  *C++ up to 3.0.18:* every argument of a JSON body (or an XML body with
  `SecParseXmlIntoArgs`) is named after its whole path, so a long key or
  element name over many values is copied into every name, and the names
  grow quadratically with the body: a 1 MB JSON body of one 512 KB key
  over an array of 262 141 numbers names its arguments with 137 GB.
  *Here:* the names and values of the arguments of one body have an
  allowance; the argument that does not fit is not added, parsing stops,
  and REQBODY_ERROR / REQBODY_PROCESSOR_ERROR are set (the arguments
  before it stay, as with `SecArgumentsLimit`). The allowance was this
  engine's own until libmodsecurity 3.0.19 fixed the same problem
  (1 MiB plus 64 times the body, for the names only, "... Argument names
  too long"); it is now the one of 3.0.19, which is smaller: see
  GHSA-96jg-6hw7-88gr under "The advisories of 3.0.19".
- **libxml2 documents left in a parser context are freed**: C++ leaked the
  document libxml2 builds for the entities of an internal DTD while parsing
  XML into ARGS (`SecParseXmlIntoArgs`), and the document of a request whose
  body never completed (found by the `body` fuzz target).
- **Rules that only detect see a body up to its limit.** *C++:* with
  `SecRequestBodyLimitAction Reject` (or `SecResponseBodyLimitAction
  Reject`) and the engine not `On`, a piece that crosses the limit is
  dropped whole, so DetectionOnly sees nothing of a body sent in one
  piece. *Here:* the piece is kept up to the limit, as with
  `ProcessPartial`; INBOUND_DATA_ERROR (OUTBOUND_DATA_ERROR) is 1; the
  return value is unchanged (1); `On` still rejects with 403. *Why:*
  DetectionOnly should show what `On` would block. Regression test:
  `transaction::tests::detection_only_sees_the_body_up_to_the_limit`.
- **The rules of phases 2 and 4 run without access to the body.** *C++:*
  with `SecRequestBodyAccess Off` (or `ctl:requestBodyAccess=Off`) phase 2
  returned before its rules, so a phase 2 rule on the URI or the headers
  never ran (owasp-modsecurity/ModSecurity#2465, published as a CRS
  bypass); the body was parsed anyway, and its arguments (`ARGS_POST`,
  `FILES`, the JSON and XML values) were given to the rules of phases 3
  to 5, and the audit log wrote it (part C). Phase 4 returned before its
  rules likewise when `SecResponseBodyAccess` was not `On` or the
  response's content type was not one of `SecResponseBodyMimeType`, so
  CRS's outbound anomaly evaluation (phase 4) did not run. *Here:* the
  rules of both phases always run, on everything but the body they cannot
  see. A request body without access is not kept nor parsed: no
  `ARGS_POST`, `FILES`, `XML`, ... in any phase, `REQBODY_ERROR` and
  `REQBODY_PROCESSOR_ERROR` are 0, and the audit log does not write it
  (as ModSecurity v2, which does not keep it, and as 3.0.18:
  GHSA-chwp-3pfw-qxhq, GHSA-2h3m-xwfc-8qw3). *Why:* `Off` is documented as "do not buffer or process the body", not "skip
  the phase"; approved by the owner, including that the body's arguments
  are no longer seen by the rules of phases 3 to 5. Regression test:
  `transaction::tests::the_rules_of_a_body_phase_run_without_the_body`.
- **Without `SecResponseBodyAccess On` the response body is not kept.**
  *C++:* the body is kept and written to the audit log (part E) whatever
  `SecResponseBodyAccess` says, unless its content type is not listed.
  *Here:* without access the body is not kept, not counted and not
  limited: `response_body()` is empty, there is no part E, the JSON
  `response.body` is empty, and `SecResponseBodyLimit` does not apply (no
  rejection, no `OUTBOUND_DATA_ERROR`), as in 3.0.18
  (GHSA-chwp-3pfw-qxhq). `SecResponseBodyMimeType` decides as before when
  there is access; a body of a type it does not list is not kept either,
  also when `SecResponseBodyMimeTypesClear` left no type listed. *Why:*
  part E is documented as present only when response bodies are
  intercepted, and the body cost memory for nothing; upstream #2425.
  Regression test:
  `transaction::response::tests::a_response_body_without_access_is_not_kept_nor_logged`.
- **The types listed after `SecResponseBodyMimeTypesClear` are
  inspected.** *C++:* a configuration that cleared the list and then set
  its own (`SecResponseBodyMimeTypesClear`, then `SecResponseBodyMimeType
  text/plain`) ended with no type at all: the merge into the rule set
  applied the clear after the types, and emptied the list of the
  configuration merged too. No response body was inspected, without an
  error. *Here:* a clear empties the list where it is written; the types
  after it are the list, and they replace the types of the configurations
  loaded before. A configuration whose last directive is the clear still
  ends with none, and types without a clear still add to the list.
  *Why:* the configuration asked for these types to be inspected.
  Regression test:
  `transaction::response::tests::the_types_listed_after_a_clear_are_inspected`.
- **The media type of a response is without the white space around
  it** (2026-12-14). *C++ and before:* `RESPONSE_CONTENT_TYPE` was the
  `Content-Type` header up to its first `;`, so `text/html ;
  charset=utf-8` was the type `text/html ` with its space: not a type
  `SecResponseBodyMimeType` lists, and the body of the response was not
  inspected. *Now:* the white space around the type is left out, in the
  variable and for the list. More is inspected, nothing less.
  Regression test:
  `transaction::response::tests::the_media_type_is_without_white_space`.

### Rules, actions and evaluation

- **`SecRuleEngine Off` skips the rules of phase 0 too.** *C++:*
  `msc_process_connection` runs the `phase:0` rules without looking at
  the engine's state, which every later phase does. With the engine off
  such a rule blocked nothing, but its match was written to the server's
  log, its other actions ran, and `ctl:ruleEngine=On` turned the engine on
  for the transaction. *Here:* no rule runs with the engine off. *Why:*
  `Off` says that the rules are not processed. *What a deployment can
  see:* a configuration that is `Off` and turns the engine on in phase 0,
  for some addresses say, no longer does, and what was denied then is let
  through: use `SecRuleEngine DetectionOnly` with the same rule (the
  others are then inspected and logged, and not blocked). Rules of phase 0
  can turn the engine off, or from `DetectionOnly` to `On`, as before.
  Approved by the owner. Regression test:
  `transaction::request::tests::the_engine_off_skips_phase_0`.
- **A `skipAfter` without its `SecMarker` ends with its phase.** *C++:*
  `skipAfter:NAME` with no `SecMarker NAME` anywhere in the rule set skips
  every later rule of every phase: one mistyped marker turns off the rest
  of the rule set without a message. *Here:* the skip ends at the end of
  the phase it started in (the debug log says so at level 4), and so does
  one whose marker is only before its rule or among the rules of a later
  phase (see GHSA-h297-22wh-624q below). The configuration still loads,
  because nginx loads a location's rules before merging those of the
  server, where the marker may be. *Why:* a missing marker is a mistake,
  and the smaller skip keeps the other phases inspected. Regression tests:
  `rules_set::tests::a_skip_after_without_its_marker_ends_with_the_phase`,
  `rules_set::tests::a_skip_after_does_not_reach_a_marker_of_a_later_phase`.
- **A `skip` ends with its phase.** *C++:* the rules `skip:N` had not
  skipped by the end of its phase were skipped at the start of the next
  one: a phase 1 `skip:5` with two rules after it also skipped the first
  three rules of phase 2, `deny` rules included. *Here:* the skip ends
  with its phase (the debug log says so at level 9), as the ModSecurity
  reference describes `skip` and as a `skipAfter` without its marker
  already ends. *Why:* rules of a phase cannot know how many rules follow
  them, and the next phase's rules were turned off by accident.
  Regression test: `rules_set::tests::a_skip_ends_with_its_phase`.
- **`multiMatch` inspects every value that differs.** *C++:* with
  `multiMatch`, the value after a transformation is inspected when the
  transformation reports that it changed the value. Some report wrongly:
  `t:normalisePath` turns `a/..` (and `/a/..`) into the empty value
  without reporting a change, so that value is never inspected, and
  `t:length` of `1` reports a change that is none. *Here:* the engine
  compares the value before and after each transformation itself.
  Regression test:
  `actions::multi_match::tests::every_value_that_differs_is_inspected`.
- **`block` and `xmlns` in capitals.** Action names ignore case, but
  *C++* recognises these two by their name in lower case afterwards. A
  `BLOCK` action was not treated as disruptive: it ran the disruptive
  action of `SecDefaultAction` even with `SecRuleEngine DetectionOnly`,
  so a request was denied in a mode that must only detect. An `XMLNS`
  action was ignored by `XML:/xpath` targets. *Here:* both are what they
  are however they are written. Regression test:
  `actions::block::tests::block_in_capitals_is_still_disruptive`.
- **`xmlns` takes any URI.** *C++:* the `xmlns` action accepts a namespace
  only when it starts with `http://`; `xmlns:p=urn:example:ns` and
  `xmlns:p=https://example.com/ns` are load errors. *Here:* any value with
  a URI scheme (RFC 3986), a `:` and something after it is accepted; a
  value without a scheme is refused with the same message ("XMLS: Missing
  xmlns href for prefix"), as the regression case `action-xmlns.json`
  expects. *Why:* a namespace name is any URI, and a rule could not select
  nodes of a document that declares such a namespace (upstream #2358).
  Regression test: `actions::xmlns::tests::any_uri_is_a_namespace`,
  `a_rule_with_a_urn_namespace_loads`,
  `transaction::body::tests::xml::tests::xpath_with_a_urn_namespace`.
- **`setenv` does not change the environment of the process.** *C++:*
  the `setenv` action calls `setenv(3)`: the variable is set for the
  whole process, so every later transaction sees it in `ENV` (one
  request's data in another's), and in a server with several threads the
  call races with every reader of the environment. *Here:* the variable
  belongs to the transaction: `ENV` shows it there, and a program run by
  `@inspectFile` in that transaction gets it in its environment. Not
  seen any more: by other transactions, by `os.getenv` in a Lua script,
  and by the server itself. Regression test:
  `actions::set_env::tests::setenv`.
- **A `setvar` of `SecDefaultAction` or `SecRuleUpdateActionById` runs on
  every match.** *C++:* the `setvar`s a rule got from `SecDefaultAction`
  or `SecRuleUpdateActionById` ran with its other actions, once, when its
  chain matched, while its own `setvar`s ran on each match (each variable
  that matched) and whether its chain then matched or not
  (owasp-modsecurity/ModSecurity#3765, #3707). *Here:* they run as the
  rule's own: on each match, the default ones before the rule's own and
  the updated ones after them. An anomaly score added by
  `SecDefaultAction` or `SecRuleUpdateActionById` counts every match, as
  in ModSecurity v2. *Why:* a `setvar` should count the same wherever it
  is written; the change adds to counts and removes none. Regression
  test: `actions::set_var::tests::default_and_update_setvars_count_every_match`.
- **The status code is put into an intervention's log, not replaced in
  it.** *C++:* the log of a disruptive rule message is a template with
  `%d` where the status goes, and `Transaction::intervention` replaces
  every `%d` of the line with the status, including those in
  `msg`/`logdata` and in request data that macros put there. *Here:* the
  line is kept in two parts and the status code goes between them when the
  intervention is handed out; any other `%d` stays as written.
  `RuleMessage::log` without a code writes `Access denied (phase N).` for
  a disruptive message. *Why:* a client could rewrite the log line by
  sending `%d`. Regression test:
  `rule::message::tests::log_properties_and_parts`.
- **A handed-out intervention leaves nothing behind.** *C++:*
  `intervention::reset` after `msc_intervention` resets status and
  `disruptive` but keeps `url` and `log`, so a `deny` in a later phase
  after a `redirect` was handed out carries the redirect's URL (and is
  answered as a redirect). *Here:* handing out clears the intervention,
  and a disruptive action replaces whatever was pending; a status set by
  `status` is still used by a later `deny`/`redirect`. *Why:* stale URL
  and log leaked into later interventions. Regression test:
  `intervention::tests::a_later_intervention_has_no_url_of_an_earlier_redirect`.
- **The log of an intervention is the line of the rule when its actions
  have all run.** *C++, and here until 2026-12-13:* the line is made when
  the disruptive action runs. The actions `SecRuleUpdateActionById` gives
  a rule run before the rule's own `msg`, `logdata` and `severity`, so for
  a rule that got its `deny` that way (the usual way to make a rule of a
  rule set block) the line the server writes had `[msg ""] [data ""]
  [severity "0"]`, while the audit log entry of the same match had the
  three. *Here:* the line is made at the end of the rule (of the chain),
  where the message is complete; a rule with `nolog` makes none. *Why:*
  the block line in the error log is what an operator reads first.
  Regression test:
  `intervention::tests::the_log_of_an_updated_disruptive_action_has_the_message`.

### Removing and updating rules

- **`SecRuleUpdateActionById` and `SecRuleUpdateTargetById`: several
  for one rule apply in the order of the configuration.** *C++:* they
  are kept in a hash table that puts a new entry in front of the others
  of the same rule, and merging rule sets (loading another file, a
  server or location block of a connector) walks that table and reverses
  them again. So the order in which a rule's added actions run, and in
  which its added targets are inspected, depends on how many times the
  configuration was merged. *Here:* always the order in which they are
  written. Regression test:
  `rules_set::exceptions::tests::updates_are_in_the_order_of_the_configuration`.
- **`SecRuleUpdateActionById` with an action that is not disruptive
  keeps the rule's disruptive action.** *C++:* any action the directive
  adds to a rule switches off the rule's own disruptive action (and its
  `block`): after `SecRuleUpdateActionById 942100 "tag:'reviewed'"`, rule
  942100 no longer denies anything. *Here:* the rule's disruptive action
  is replaced only when the directive brings a disruptive action (`pass`,
  `deny`, `redirect`, ...) or a `block`. *Why:* adding a tag or a
  `setvar` to a rule should not disarm it. This makes the engine block
  where C++ does not. Regression test:
  `rules_set::plan::tests::an_update_replaces_the_disruptive_action_only_with_another`.
- **`SecRuleUpdateActionById` replaces `msg`, `logdata` and `severity`.**
  *C++:* the directive's `msg`, `logdata` or `severity` runs before the
  rule's own, which overwrites it: the directive can add one, not change
  one. *Here:* the directive's action takes the place of the rule's own of
  the same kind (decided in the plan: `Link::own_actions`); with
  `multiMatch`, in every message of the rule, which also get the
  directive's tags. `RULE:msg`, `RULE:logdata`, `RULE:severity` and the
  `...ByMsg` directives still read the rule as written. *Why:* changing
  the severity or the message of a third-party rule is what the directive
  is for (upstream #2928). Regression test:
  `rules_set::plan::tests::an_update_replaces_msg_logdata_and_severity`.
- **Directives that select rules by tag or message match them as
  written.** `SecRuleRemoveByTag`, `SecRuleRemoveByMsg`,
  `SecRuleUpdateTargetByTag` and `SecRuleUpdateTargetByMsg` name a tag or
  a message. *C++:* for every transaction, each rule's tags and message
  are expanded (macros such as `%{tx.kind}` get their value of the
  moment) and compared with the name. *Here:* the comparison is made once
  for the rule set, with the tag or message as written, a macro expanding
  to nothing: `SecRuleRemoveByTag attack-sqli` no longer removes a rule
  tagged `%{tx.kind}-sqli` when `tx.kind` happens to be `attack`. *Why:*
  which rules a configuration removes or retargets is a property of the
  configuration (it is part of the rule plan, see `DESIGN.md`), not
  of a request. Tags and messages of CRS that these directives are used
  with have no macros. `ctl:ruleRemoveByTag` and
  `ctl:ruleRemoveTargetByTag`, which act during a transaction, still
  expand them. Regression test:
  `rules_set::plan::tests::tags_and_messages_are_matched_as_written`.
- **Target removal by name ignores case.** *C++:* `SecRule
  ARGS|!ARGS:password` ignores case, but `SecRuleUpdateTargetBy*
  "!ARGS:password"` and `ctl:ruleRemoveTargetById/ByTag=...;ARGS:password`
  compare exactly, so `?Password=x` escapes the exclusion. *Here:* all of
  them compare the collection and the key ignoring case. *Why:* approved
  by the owner; CRS exclusions gave false positives. Regression test:
  `rules_set::plan::tests::target_removals_ignore_case`.
- **`ctl:ruleRemoveTarget*` names a variable as a rule does**
  (2026-12-17). *C++ and before:* the target was compared, as written,
  with the name of each value, so a variable whose values have another
  name than the one written was never removed: `UNIQUE_ID` (its values
  are named `UNIQUEID`), `REQBODY_PROCESSOR_ERROR_MSG`
  (`PROCESSOR_ERROR_MSG`), and the aliases `STATUS_LINE` (`STATUS`) and
  `MULTIPART_SEMICOLON_MISSING` (`MULTIPART_MISSING_SEMICOLON`).
  `SecRuleUpdateTarget*` and `!VAR` in a rule already read the name as a
  rule target. *Now:* the variable of the target is looked up as a rule
  target is, and compared under the name its values have. *Why:* a
  removal the configuration asks for that did nothing. Regression test:
  `actions::ctl::tests::a_target_is_named_as_rules_name_it`.
- **A regex exclusion of `SecRuleUpdateTarget*` excludes its collection
  only.** *C++:* `SecRuleUpdateTargetById 1 "!ARGS:/^id$/"` ran the
  regular expression against the key of every value the rule inspected,
  whatever its collection: a cookie, a header or a `TX` variable named
  `id` was excluded too. A plain exclusion (`!ARGS:id`) already excluded
  `ARGS:id` only. *Here:* a value is excluded when it belongs to the
  collection of the exclusion, compared ignoring case, and the regex
  matches its key; the names are a collection of their own
  (`!ARGS_NAMES:/regex/` excludes them, `!ARGS:/regex/` does not, as in
  3.0.18, GHSA-q794-hcfq-9599). Other collections, `ARGS_GET` included,
  are not excluded, as with a plain exclusion. An exclusion that names a
  whole target of the rule removes it whatever the case
  (`SecRuleUpdateTargetById 2 "!IP:FOO"` removes `IP:foo`); a regular
  expression target or exclusion is the same only when written the same
  (`\d` is not `\D`). *Why:* the exclusion names one collection, and
  hiding the same names in the others hid values rules should see.
  Regression tests:
  `rules_set::plan::exclusion_tests::{a_regex_exclusion_excludes_its_collection_only, an_exclusion_of_a_whole_target}`.
- **`ctl:ruleRemoveById` removes what `SecRuleRemoveById` removes.**
  *C++:* the check was made when a `SecRule` was evaluated, and a removed
  rule counted as matched: a rule inside a chain whose id was removed made
  its chain match, so the first rule's `deny` ran although that rule had
  not matched; and `SecAction` and `SecRuleScript` rules could not be
  removed this way. *Here:* the removal is checked where the phase skips
  rules, as for `SecRuleRemoveById` and `ctl:ruleRemoveByTag`: any kind of
  rule is removed, a chain with its first rule, and the id of a rule
  inside a chain removes nothing (as with `SecRuleRemoveById`). The debug
  message is the same; a removed rule is not followed by "Matched vars
  cleaned.". *Why:* a removal must not make a rule block, and the
  directive and the action should name the same rules. Regression test:
  `rules_set::tests::ctl_rule_remove_by_id_removes_what_sec_rule_remove_by_id_removes`.

### Lua and `SecRuleScript`

- **Lua: transformation names.** *C++:* `m.getvar(name, transformations)`
  finds a transformation by the first name of a fixed list that the text
  *starts with*, case sensitively: `trimLeftX` is `trimLeft`, `LOWERCASE`
  is nothing, `cmd_line` and `compress_whitespace` are names, and a name
  that is none silently does nothing. *Here:* a name is a transformation's
  name as in a rule (`t:` without the `t:`), in any case; any other text
  changes nothing and is reported ("Lua: m.getvar(): unknown
  transformation: ..." at debug level 2). *Why:* one set of names for
  rules and scripts, and a misspelt name that silently skips a decoding
  step hides what the script inspects. Regression test:
  `lua::tests::transformation_names`.
- **Lua: `none` resets, `m.getvars` transforms.** *C++:* in
  `m.getvar(name, {"lowercase", "none", "trim"})` the `none` is skipped
  and both transformations run; `m.getvars` ignores a second argument.
  *Here:* `none` (in any case) drops the transformations named before it,
  as `t:none` in a rule; `m.getvars(name, transformations)` applies a name
  or a list of names to each value, and reports an unknown name in the
  debug log. *Why:* the script API should mean what the same list means in
  a rule (upstream #3737, #3740). Regression test:
  `lua::tests::none_resets_and_getvars_transforms`.
- **Lua**: an error raised by a bad `m.*` call in tail position lacks the
  `file:line:` prefix.
- **A matching `SecRuleScript` writes its message.** *C++:* a script rule
  that matched ran its actions but never wrote its message: a `log` rule
  with `msg` and `logdata` left nothing in the error log, the audit log's
  H part or `msc_get_rules_messages` (a `deny` still blocked, with the
  intervention's own log line). *Here:* it writes its message as a
  matching `SecRule` does. *Why:* a rule that logs should log, whichever
  directive it is written with. Regression test:
  `lua::tests::a_matching_script_rule_writes_its_message`.
- **A `SecRuleScript` is a rule of a chain, with an id of its own.**
  *C++:* a `SecRuleScript` was added as a rule of its own, whatever came
  before it (ModSecurity-nginx#213, owasp-modsecurity/ModSecurity#3108):
  after a rule with `chain` the script ran whatever that rule found, and
  that rule was left waiting for a continuation, so it never matched;
  `chain` on a script started nothing (the next `SecRule` continued the
  rule before the script); and its id was not checked. *Here:* it is
  added as a `SecRule` is: after a rule with `chain` it continues that
  chain (it runs only when the rules before it matched, and the chain
  matches when the script does), with `chain` it starts one, and it needs
  an id that no `SecRule` or `SecRuleScript` has (`SecAction` ids are
  still not checked). *Why:* chains are documented for `SecRuleScript`,
  as in ModSecurity v2; a rule set that relied on the old behaviour had a
  starter that never matched. Regression test:
  `lua::tests::a_script_in_a_chain`.
- **The `setvar`s of a `SecRuleScript` run when its script matches.**
  *C++:* a `SecRuleScript` ran its `setvar`s (and, with `multiMatch`, its
  `msg`, `logdata` and tags) before the script, whatever the script
  returned. *Here:* they run when the script matches, as a `SecRule`'s run
  when its operator matches (and as in ModSecurity v2). A script rule that
  adds to a score in `setvar` no longer adds to it for a request its
  script does not match. *Why:* approved by the owner (a detection
  change). Regression test:
  `lua::tests::the_setvars_of_a_script_run_when_it_matches`.

### Logs (audit, error, debug)

- **Action names in the debug log and in two parser errors**: an action is
  named as the reference manual spells it (`deny`, `skipAfter`,
  `multiMatch`, `sanitizeArg`, `ctl`), however the rule writes it. Before,
  and in C++, 21 actions were named as written (`DENY`, `Status`,
  `skipafter`) and the others by a fixed name, and `ctl` was `ctl` for
  three of its options and as written for the rest. The lines are "Running
  action: NAME" and its variants; the errors are "the action `NAME' of a
  rule cannot be updated" and "The action 'NAME' is not suitable to be part
  of the SecDefaultActions". A transformation is still named as written
  (`t:lowercase`). `ctl:forceRequestBodyVariable` is named `ctl` too.
- **Debug log text**: messages are `String`, so request bytes that are not
  valid UTF-8 appear as U+FFFD in the debug log (C++ writes the raw bytes).
  Error/audit logs and all matching are byte-exact.
- **Debug log wording: response body access and `redirect`.** *C++:*
  "Response body is disabled, returning... 1" (a 0/1/2 code for on/off/not
  set), and the redirect action is named "redirert". *Here:* "Response
  body is disabled (SecResponseBodyAccess Off), returning..." or "(no
  SecResponseBodyAccess)", and "redirect". *Why:* readable log; a typo.
  Regression tests: `transaction::tests::response_body_disabled`,
  `actions::disruptive::redirect::tests::redirect`.
- **`log` / `nolog` and `auditlog` / `noauditlog` are two switches.**
  *C++:* one flag of the rule message serves both logs: `log,noauditlog`
  writes nothing to the error log, `nolog,auditlog` writes to it, and a
  `deny,nolog,noauditlog` rule still hands out its "Access denied" line; a
  `SecAction` with `block` is logged whatever `nolog` says. *Here:* a
  message has a server log switch and an audit log switch (`log`: both on;
  `nolog`: both off; `auditlog` / `noauditlog`: the second only; in the
  order the actions run). It goes to the server log callback when the
  first is on, and is written in part H / `messages` and makes the
  transaction relevant when the second is on
  (`RuleMessage::server_logged`, `audit_logged`). A rule that interrupts
  with the first switch off hands out an intervention with an empty `log`,
  and the nginx connector writes no error log line for it. Kept as in C++,
  because the CRS regression suite for nginx depends on it
  (`nginx-overrides.yaml`, 980170-1 and -2): while no `log` or `nolog`
  ran, the server log follows the audit log's switch, so `noauditlog`
  alone logs nowhere. *Why:* the reference manual describes two switches;
  upstream #3180, #2698. Regression test:
  `rule::message::tests::the_server_log_and_the_audit_log_are_two_switches`.
- **A quote from the request cannot close a field of a log line.** *C++
  3.0.17:* the text log lines of a rule message (error log, part H of the
  native audit log, the server log) wrote request data as it came in
  `[msg "..."]` (the values of its macros), `[hostname "..."]`,
  `[uri "..."]` and the match message (``Value: `...'``, the variable's
  name), so a request whose URI was `/a"] [id "1` added an `[id "1"]` to
  the line (log forging, owasp-modsecurity/ModSecurity#3601,
  GHSA-9346-fcqm-h4vp). *Here,* in the format 3.0.18 chose for the same
  fix: `"` is written `\x22` and a backslash stays (a line without a
  quote is what it always was); all of `msg` is escaped, the rule's own
  quotes too; the match message is escaped where it is made, so the JSON
  audit log has the same text as the others (variable, value, and a
  parameter with its macros expanded, each cut to its length before it
  is escaped); and `[unique_id "..."]` is escaped, as a connector can
  take the id from the request. The Rust API's `RuleMessage::message` is
  the text as it came. The `sanitise*` actions hide values in each part
  of the match message rather than in the whole of it, so a short hidden
  value does not hide letters of the message's own words, and one that the
  message cuts or escapes (more than 100 bytes, a quote, a byte that is
  not ASCII) is hidden too. (Until 2026-12-17 the JSON audit log hid them
  in the whole message, and had the start of such a value in clear; and
  the quotes of `msg` were not escaped with part H encrypted.) Regression
  tests: `transaction::sanitize::tests::the_match_message_of_a_value_it_does_not_show_as_it_is`,
  `audit_log::encrypted_entry_tests::the_quotes_of_a_masked_message`.
  What is lost:
  `\x22` in a log does not say whether the request had a quote or the
  four characters. *Why:* a log line must say what the rule set wrote,
  not what the request wrote. Regression test:
  `rule::message::tests::a_quote_from_the_request_does_not_close_a_field`.
- **A rule message's reference is bounded, and the JSON audit log cuts it
  and `logdata`.** *C++:* the reference of a rule
  message (`[ref "..."]`, `reference`: where the match is, `o<offset>,<len>`,
  the variables' places and the transformations) grew with each match:
  `@validateByteRange` added `o<offset>,1` for each byte of a value outside
  its range, so a request of a megabyte of such bytes built a reference of
  megabytes for each rule, in memory and time, whatever was logged. The
  text logs showed its first 200 bytes; the JSON audit log wrote it whole,
  and `data` (`logdata`, which CRS fills with the matched value, e.g. the
  whole request body) whole too. *Here:* the message keeps the first 1024
  bytes of the reference (the size C++ #3756 bounds it at, see the changes
  of the C++ library after 3.0.17, below) and counts the length of the
  rest, without writing it; the text logs are as before (the first 200
  bytes and `(N characters omitted)`, with the same N). The JSON audit log
  writes the 1024 bytes of `reference` and the first 200 of `data`, each
  followed by how many more there were. `RuleMessage::reference` (Rust)
  has up to 1024 bytes, `RuleMessage::reference_len` the whole length.
  *Why:* a request must not
  be able to make each alert as large as itself (log storage) nor make the
  engine build it (memory, time). Regression tests:
  `rule::message::tests::a_long_match_makes_a_short_message`,
  `rule::message::tests::the_reference_is_cut_as_the_logs_cut_it`.
- **The `sanitise*` actions hide values in the audit log.** *C++:*
  `sanitiseArg`, `sanitiseMatched`, `sanitiseMatchedBytes`,
  `sanitiseRequestHeader` and `sanitiseResponseHeader` were refused
  ("Action: SanitiseArg is not yet supported."): a rule set with one did
  not load. *Here:* they work as in ModSecurity v2, spelled `sanitise*` or
  `sanitize*`. The audit log writes `*` for each byte of a hidden value as
  it was sent: in the request line and the request headers (part B, the
  JSON format and the index line of a concurrent log), the request body
  (part C: URL-encoded, multipart and JSON bodies; in an XML body,
  wherever the value is) and the response headers (part F). Rules see
  every value. Where they differ from v2: an argument name is looked for
  when the entry is written, so a rule of phase 1 also hides an argument
  of the body (v2: only the arguments parsed so far); `sanitiseMatched`
  hides every variable the rule and its chain matched (v2: the last one),
  also `ARGS_GET`, `ARGS_POST` and cookies (the cookie's value in the
  `Cookie` header); `sanitiseMatchedBytes:start/end` takes any numbers
  (v2: one digit each), hides what any operator that says where it
  matched found, and hides the whole value when that is not in the value
  as it was sent (after a transformation). *Why:* requested by the owner.
  Regression tests: `transaction::sanitize::tests`.
- **The rule messages hide what the `sanitise*` actions hide.** *v2:* the
  messages of the audit log (part H) and of the error log kept the hidden
  values: a `logdata:'%{MATCHED_VAR}'` showed the value `sanitiseMatched`
  hid. *Here:* the messages the logs write (part H, `messages` of the
  JSON format, the error log, the log of an intervention) write `*` for
  each byte of a hidden value in `msg`, `logdata`, the tags and the match:
  the values of the hidden variables, and what the rules that hid what
  they matched saw, after their transformations. A message the error log
  got before the value was hidden (from an earlier rule) is not changed.
  The messages a Rust embedder reads (`RuleMessage::message`, ...) are as
  the rules wrote them. A short hidden value hides each of its
  occurrences in a message. *Why:* approved by the owner; a value hidden
  in the request should not be in the message next to it. Regression
  test: `transaction::sanitize::tests::messages`.
- **Audit log part I has the compact request body.** *C++:* part I is a
  header and nothing (and nothing in JSON), so `SecAuditLogParts
  ABIJDEFHZ` logs no request body. *Here:* part I is the request body
  without the content of uploaded files: a multipart body as a URL-encoded
  form of its fields (in body order, sanitized values hidden), any other
  body as part C writes it; in JSON it is `request.body`. With both C and
  I, C has the body and I stays a header. Parts D, G, J and K stay a
  header. *Why:* the reference manual's "compact request body"; upstream
  #3109, #2684. Regression test:
  `transaction::sanitize::tests::part_i_is_the_request_body_without_the_files`.
- **A repeated header is one key of the JSON audit log.** *C++:* each
  header line is a key, so a repeated header gives duplicate keys in
  `headers`. *Here:* one key per name (compared without case, written as
  its first occurrence), the values joined by `, ` in the order they came
  (RFC 9110, section 5.3); `Set-Cookie` occurring more than once is a JSON
  array of its values. The native format is unchanged. *Why:* objects with
  duplicate keys are refused or truncated by most JSON parsers; upstream
  #2777, #3368, ModSecurity-nginx#230. Regression test:
  `audit_log::tests::repeated_headers_are_one_key_of_the_json_entry`.
- **The JSON audit log's `time_stamp` is in UTC, in ISO 8601.** *C++:*
  local time without the zone (`Tue Dec  8 10:15:30 2026`, `strftime`'s
  `%c`), which a reader cannot place in time without knowing the server's
  zone. *Here:* the same key, the same second in UTC
  (`"time_stamp":"2026-12-08T08:15:30Z"`, RFC 3339). The native format is
  unchanged. *Why:* log pipelines read ISO 8601 without a custom parser;
  upstream #2340. A reader of the old form must change; the key stays, so
  one that only looks for it does not. The test `auditlog.json` of the
  original ModSecurity fixed the old form (a regular expression of `%c`);
  its expected entry now has the ISO form, with the owner's approval.
  Regression tests: `audit_log::tests::json_entry_has_the_time_in_utc_iso8601`,
  `utils::system::tests::iso8601_utc_is_utc`.
- **The JSON audit log entry is UTF-8** (2026-12-14). *C++ and
  before:* the URI, the response headers, the response body and the
  message of a rule (`msg` with a macro) were written with the bytes
  they have; one byte that is not UTF-8 in the URI and the entry was not
  JSON to a parser that checks (a log shipper drops it): a client could
  keep its request out of what reads the log. The request headers and
  body were already written with `\xHH`. *Now:* the writer of the entry
  writes every byte that is not of a UTF-8 character as the text
  `\xHH`; what is UTF-8 is written as before (a response body in UTF-8
  stays readable). Regression tests:
  `audit_log::tests::the_json_entry_is_valid_utf8`, and
  `utils::json_writer::tests::gen_writes_utf8`.
- **The body of a request that ended before its body phase is logged
  only when it could have been** (2026-12-14). A request whose body goes
  past `SecRequestBodyLimit` with `Reject` is refused while its body is
  read: the connector stops there, and the request body phase never
  runs. *C++ and before:* the audit log (parts C and I) had what was
  read of the body as it was, also with `SecRequestBodyAccess Off`, and
  with the values `sanitizeArg` names in clear, since they are found in
  the parsed body. *Now:* that body is logged when the rules would have
  been given it and no argument is to be hidden; otherwise parts C and I
  are empty. Regression test:
  `transaction::sanitize::tests::a_body_that_did_not_reach_its_phase`.
- **Time formatting** (audit/error log timestamps,
  parallel audit log and upload directory names) always uses the C locale's
  formats and English names. C++'s `strftime` follows the process `LC_TIME`
  locale, so the output only differs if the embedding application calls
  `setlocale` (nginx does not). The local zone is read from `TZ` or
  `/etc/localtime` as with libc; the output was checked to be identical to
  glibc's across 1970–2040 in several zones.
- **A generated transaction id has eighteen random digits after its
  point, not six.** *C++, and here until 2026-12-13:* the id of a
  transaction that is given none (`UNIQUE_ID`; the nginx connector gives
  one only with `modsecurity_transaction_id`) is the time in seconds and
  a random number below 100 with six decimals: a hundred million ids a
  second. At a thousand requests a second two transactions have the same
  id about every three minutes; the concurrent audit log names an entry's
  file after the id and appends, so the two wrote to one file, and their
  lines in every log are told apart by nothing. *Here:*
  `<seconds><0-99>.<18 digits>`. Still digits and one point; twelve
  characters longer. *Why:* the id is what the logs of a transaction are
  joined by. Regression test:
  `transaction::tests::generated_ids_do_not_collide`.
- **A transaction id that is not plain is not put in a file name as it
  is** (2026-12-14). The id can come from the client (nginx:
  `modsecurity_transaction_id "$http_x_request_id"`,
  `msc_new_transaction_with_id`). *C++ and before:* the entry file of a
  Concurrent audit log and the files of uploads are named
  `<time>-<id>`; with a `/` or a NUL in the id, or an id of 250 bytes,
  the file could not be created: the request had no audit log entry and
  its upload was not saved. With an empty id every transaction of a
  second wrote to one file. *Now:* an id of letters, digits, `.`, `_`
  and `-` of at most 96 bytes is in the name as before; of any other,
  the other bytes become `_` and the first 16 hex digits of its SHA-256
  follow (`a/b` is `a_b-<hash>`). The id in the entry, in the index line
  and in `UNIQUE_ID` is unchanged. Regression tests:
  `audit_log::tests::parallel_writer_with_any_transaction_id`,
  `transaction::tests::an_id_in_a_file_name`.
- **An audit log keeps its file after a merge that changes it**: when a
  later configuration merged into a rule set changed `SecAuditLog` (or
  `SecAuditLog2`), C++ released the new file with the previous writer (its
  destructor read the paths after the merge): the new log was closed, so
  nothing was audited, and the old file stayed open. Each writer now
  releases the files it opened.
- **A file that cannot be used: the error says why.** C++ and, until
  2026-12-17, this engine left the reason out of "Failed to open file"
  (a log, an `@ipMatchFromFile` list), "failed to write" (a log) and
  "Failed to open the unicode map file", "Failed to open the file" (rules)
  and a multipart file that could not be written. It follows the name: "Failed to open file: FILE:
  Permission denied". *Why:* whoever reads it needs it.
- **A parallel audit log opens the index it writes**: with both
  `SecAuditLog` and `SecAuditLog2`, the index lines go to `SecAuditLog2`,
  and C++ opens `SecAuditLog` as well: an empty file nothing is written
  to, or a configuration refused because it cannot be opened. It is not
  opened (nor created) any more. *Why:* a file that is not used need not
  be there. Regression test: `audit_log::tests::parallel_writer`.
- **A `SecAuditLogStorageDir` with a NUL byte is a configuration error**:
  "Not able to create directory: DIR: REASON.", as for any directory that
  cannot be created. Before, and in C++, the configuration was accepted
  and the audit log had no writer (every entry then logged "Internal
  error, audit log writer is null").
- **A parallel audit log entry that cannot be written has no index line**:
  when writing the entry's file fails (a full disk), the debug log says
  "Cannot save the audit log: Not able to write: FILE. REASON" (level 1)
  and nothing is added to the index. Before, and in C++, the failure was
  ignored and the index named a file that was empty or cut short.
- **A log file follows its path.** *C++:* the audit log and the debug log
  are opened once; after a rotation that renames the file (logrotate
  without `copytruncate`) the entries keep going to the renamed file until
  the server is reloaded, and to a file nobody can see once it is removed.
  *Here:* before a write, the path is compared with the open file (device
  and inode); when it names another file or none, the path is opened again
  (created if needed) and the write goes there. When it cannot be opened
  (an nginx worker without the right to create the file), the write goes to
  the old file as before. *Why:* a rotation otherwise loses the audit log
  silently, and the disk fills with a file that has no name. *What it
  costs:* two `stat` calls per log write. Regression test:
  `utils::shared_files::tests::shared_while_a_handle_lives`.
- **An audit log that cannot be written is reported.** *C++:* a failed
  write (a full disk, an HTTPS log server that does not answer) is only in
  the debug log, at level 1. *Here:* it is also a warning in the server log
  (`ModSecurity: Warning. The audit log cannot be written: ...`), the first
  time and then at most once a minute with the number of failures in
  between, as for the persistent collections. The request is served as
  before. Regression test:
  `instance::tests::an_audit_log_that_fails_is_in_the_server_log`.
- **A failed remote load and a failed HTTPS audit upload are reported.**
  `RulesBuilder::load_remote` (`msc_rules_add_remote`, nginx's
  `modsecurity_rules_remote`) puts the reason in its error: "URL - Failed
  to download: REASON", the text of `SecRemoteRules`; the error could be
  empty before, as in C++. An audit log entry that the HTTPS writer could
  not send writes "Cannot save the audit log: REASON" to the debug log
  (level 1), as a file that cannot be written does, and no longer
  "Request was relevant to be saved"; before, and in C++, nothing said so.
- **An HTTPS request has a time limit** (2026-12-14): 5 seconds for the
  post of an audit log entry (`SecAuditLogType HTTPS`), 60 seconds for a
  download made when the rules load (`SecRemoteRules`, a remote
  `@pmFromFile` or `@ipMatchFromFile` list), each from the connection to
  the last byte of the answer. Before, and in C++, there was none: an
  audit log server that accepted a connection and never answered held
  the thread that served the request (an nginx worker) for good. An
  entry that is not sent in time is reported as one that could not be
  sent. Test: `utils::https_client::tests::a_server_that_never_answers`.

### The engine, the C API and the Rust API

- **C++ undefined behaviour / crashes** were given defined behaviour instead
  of being reproduced: reads past buffers in the scanner, `unique_id` and the
  LMDB prefix compare; operators called without a transaction; a leaked XML
  parser context and file descriptor. The scanner's process-global state that
  leaks between separate parses after a failed `SecRuleUpdateTarget*` is not
  reproduced.
- **NUL bytes elsewhere.** *C++:* many values pass through a C string
  and so end at their first NUL byte. *Here:* in the places below a NUL
  byte is a byte like another. *Why:* approved by the owner; what follows
  a NUL byte should not be hidden from a rule or a log. No test of the
  original ModSecurity depends on any of them.
  - *Audit log* (native: the request line, request and response header
    names and values; JSON: header names): written whole. C++ logs
    `X: before` for the header `X: before\0after`. Regression test:
    `audit_log::tests::nul_byte_in_a_header`.
  - *Multipart, the Content-Type header:* a NUL byte is a character of
    the header, so `boundary=XyZ\0abc` is refused ("Invalid boundary in
    C-T (characters)"); C++ parses the body with the boundary `XyZ`.
  - *Multipart, a line of the body:* a line is a boundary line only if
    it is one whole; `--XyZ\0junk` is not the boundary `XyZ` (in C++
    the line ends at the NUL byte), and a line that starts with `--`
    then has a NUL byte counts for `MULTIPART_UNMATCHED_BOUNDARY`.
    (A NUL byte in a part header was and is an error.) Regression test:
    the cases `nul bytes` and `header: nul byte` of
    `crates/modsecurity-body/tests/multipart.rs`. On 60,000 mutated
    bodies the parser gives the same result as before for all 45,909
    without a NUL byte, and differs for 1,941 of the 14,091 with one.
  - *Regular expressions:* a pattern with a NUL byte is compiled whole
    (C++: up to it). Regression test:
    `regex::tests::nul_byte_in_a_pattern`.
  - *`@geoLookup` and `@rbl`:* a value with a NUL byte is not an address
    or a host name (C++ looks up what precedes it).
  - *Read or sent whole:* a `SecUnicodeMapFile`, the rules downloaded
    by `SecRemoteRules`, the audit log entry posted by the HTTPS writer,
    and the names looked up in an LMDB collection.
  - *Kept:* the values handed to C libraries and the system as C
    strings stop at a NUL byte (libxml2, ssdeep, the C API, the nginx
    connector). `t:base64Decode` did too until the check of 3.0.19
    (GHSA-6g2j-2436-v8x8 below), and so did the argument of
    `@inspectFile` (GHSA-vfrh-2w66-6rp2 below).
- **Nothing is written to standard output or standard error** by the
  library (apart from `msc_rules_dump`, whose purpose it is). *C++*
  prints in three situations, and the Rust engine did too:
  - `SecRuleUpdateActionById` with an action that makes the rule what it
    is (`id`, `phase`, `chain`, `rev`, `ver`, `maturity`, `accuracy`):
    "General failure" on standard output, and the action is ignored.
    *Here:* the configuration is refused, with an error that names the
    action.
  - A rule message when no server log callback is set: written to
    standard error. *Here:* there is no server log without a callback;
    the message is still in the audit log and in the transaction's rule
    messages.
  - A transformation among the actions of a rule built in code:
    "General failure". *Here:* it is one of the rule's transformations.
  Regression test:
  `rules_set::exceptions::tests::update_action_by_id_refuses_what_makes_the_rule`.
- **A panic does not take the process down.** *C++:* an exception escaping
  the C API is undefined; in the Rust port a panic unwinding out of an
  `extern "C"` function aborted the nginx worker or the C caller's
  process. *Here:* the nginx connector answers the request with 500
  (configuration callbacks fail) and logs "ModSecurity: internal error in
  <handler>: <message>"; every `msc_*` function returns its error value
  (NULL, -1 with an error string, or 0), and a transaction a call panicked
  on fails closed: later calls on it do nothing and `msc_intervention`
  reports a disruptive 500. *Why:* one bad request must not kill a worker
  and every request it serves, nor let the request through unchecked.
  Regression tests: `modsecurity-capi`
  `tests::a_panic_gives_the_error_value`,
  `transaction::tests::a_transaction_that_panicked_fails_closed`.
- `xmlCleanupParser()` is not called when a `ModSecurity` instance is
  dropped (unsafe with several instances).
- **`msc_rules_dump`** prints the seven phases; C++ prints an eighth,
  always empty list ("Phase: 7 (0 rules)").
- **Ports and status codes from a C caller.** The C API takes them as
  `int`. A value that is not a port (negative, above 65535) is recorded
  as port 0, and one that is not a status code as status 0; C++ keeps
  the number as given (`REMOTE_PORT` could be `-1`). The `H` part of the
  native audit log wrote the placeholder `%d` for a status of -1; it
  writes the number.
- **`msc_set_log_cb(msc, NULL)` removes the callback.** *Before:* a null
  callback was ignored and the one set before kept receiving the rule
  messages; libmodsecurity stores the null callback, which stops them.
  *Here:* as in libmodsecurity (the C API's signatures are unchanged; the
  Rust API has `ModSecurity::remove_server_log_cb`). *Why:* the C API
  behaves as the library it replaces. Regression test (modsecurity-capi):
  `modsecurity::tests::a_null_log_callback_removes_the_callback`.
- **`ModSecurity::process_content_offset` is removed.** The C++ class
  has `processContentOffset`, which renders the "ref" of a rule message
  as JSON. It is not part of the C API, nothing in the engine or the
  connector calls it, and its output is not usable: the last variable or
  operator entry is never rendered, an operator entry makes it fail (it
  reads the whole entry as a number), and the JSON it writes closes
  containers it did not open. The Rust port reproduced all of that. It is
  gone; `RuleMessage::reference` documents the format.
- **The Rust inspection API does not ask for response bodies of types
  that are not listed.** *Before (Rust API only, no C++ counterpart):*
  `inspection::ResponseBody::is_inspected` looked at
  `SecResponseBodyAccess` and the rule engine only, so the tower
  middleware read a response body of a type `SecResponseBodyMimeType`
  does not list, up to the body limit, before sending it, and the
  transaction then dropped it. *Here:* such a body is not wanted, and
  the middleware streams it through. The rules see the same bodies as
  before. *Why:* reading a body nobody inspects only holds the response
  back. Regression test:
  `inspection::tests::a_response_type_that_is_not_listed_is_not_wanted`.

### Changes of the C++ library after 3.0.17 that are here too

The C++ library's `v3/master` got 37 commits between 3.0.17 and
`ce17afcd` (2026-12-10). Its regression tests of that day are the ones in
`test/test-cases` now, and 29 of them failed here. What they needed:

- **Multipart: a part header the parser refuses ends the parsing, and
  the body is in error** (C++ #3650). *Before (and C++ 3.0.17, where the
  function returned `false` to a caller that tested for a negative
  number):* the mistake was written in the debug log and the parsing went
  on, taking the next lines as header lines; `REQBODY_ERROR` was set only
  because the final boundary was then never found, with the message
  "Final boundary missing", and some bodies were not in error at all (a
  repeated header, `filename ="a"` next to a `filename*=`). *Now:* for
  each of these, `REQBODY_ERROR` and `MULTIPART_INVALID_PART` are 1,
  `REQBODY_ERROR_MSG` says what was wrong with the header, and nothing
  after the header is parsed: a NUL byte in a header line, a line without
  a colon or without a name, an invalid character in a name, a folded
  line with no header before it, a header value over 4096 bytes, a header
  line over 4096 bytes, a part without Content-Disposition, an invalid
  Content-Disposition, one without `name`, and a repeated header
  ("Multipart: Duplicate part header: NAME.", which was flagged in
  `MULTIPART_DUPLICATE_PART_HEADER` and skipped). *Why:* a part the
  engine cannot read is one a rule cannot inspect, while the application
  behind may read it its own way. *What it changes for a deployment:* a
  request with such a part is refused by a rule on `REQBODY_ERROR` (rule
  200002 of `modsecurity.conf-recommended`) or on `MULTIPART_STRICT_ERROR`
  (200003); a client that sends a repeated part header was let through
  with a flag and is refused now. The CRS regression suite and the
  differential run are as before.
- **Multipart: `filename` or `filename*` with blanks before its `=` is
  refused whatever else the header has.** *Before:* "Invalid
  Content-Disposition header (filename)" was for a part with a file name
  whose header had neither `filename=` nor `filename*=` in it, so
  `filename ="a"; filename*=UTF-8''b`, `name="filename="; filename ="a"`
  and `filename =""` passed. *Now:* each of the two parameters is looked
  at where it is parsed.
- **Multipart: more mistakes of quoting set `MULTIPART_INVALID_QUOTING`:**
  a value that is an opening quote and nothing else, a quoted value that
  ends with a backslash, a double quote where the charset of `filename*`
  should be (`filename*="UTF-8''a"`), a quote in the name of `filename*`
  (`filename*=UTF-8''"a"`), and a quote right after a value
  (`name=a"b"`, `name="a" 'b'`; `name="a"b` was already one).
- **Multipart: a quoted value without its closing quote is error -10**
  (was -15, as in C++ 3.0.17; -15 stays the number of a second
  `filename`).
- **Multipart: the error of a step that failed is kept at the end of
  the body.** "Final boundary missing" and "No boundaries found in
  payload" replaced it in `REQBODY_ERROR_MSG`; they are still written in
  the debug log.
- **Multipart: the temporary file of a part the body ended in is named
  in the debug log** ("Marking temporary file for deletion"). It was
  deleted without a line; the C++ library left it on disk (#3632).
- **The reference of a rule message keeps 1024 bytes** (C++ #3756, which
  bounds it there at the same size; it was unbounded): see "A rule
  message's reference is bounded, and the JSON audit log cuts it and
  `logdata`".
- **An operator that found something in a value the rule does not match
  leaves nothing in the reference.** *Before (and C++ 3.0.17):* with
  `!@validateByteRange`, the `o<offset>,1` of the bytes outside the range
  in one value stayed in the reference of the next value that matched.
- **Lua: `m.setvar` with a value that is not a string or a number logs
  "m.setvar: Failed m.setvar arguments must be strings" and gives nil**
  (C++ #3732). *Before:* a Lua error ("bad argument #2"), which ended the
  script. **An unknown collection is logged**: "m.setvar: Unknown
  collection: NAME." (it was ignored without a line).

Regression tests: the upstream cases in
`test/test-cases/regression/request-body-parser-multipart.json`,
`request-body-parser-multipart-truncated.json`,
`variable-MULTIPART_STRICT_ERROR.json`, `operator-validate-byte-range.json`,
`operator-rxGlobal.json` and `collection-lua.json`;
`transaction::body::tests::multipart::tests::a_part_header_error_ends_the_parsing`,
`a_duplicate_part_header_in_any_case_is_refused`, `folded_part_headers`;
`tests/data/multipart.trace` (modsecurity-body), where each part with a
mistake is now a body of its own.

Looked at and not needed here: the insertion of each value at the front
of a list (#3749; values are appended here), the leak of the XML parser
context of `ARGS` (#3633; the context is freed when its owner is dropped),
the file descriptor and file left by a body cut short (#3632; the file is
closed and deleted with the part). libinjection 4.0.2 and 4.0.3: see
`UPSTREAM.md`.

### The advisories of 3.0.18 (2026-12-14)

libmodsecurity 3.0.18 fixes 18 security advisories (with mod_security2
2.9.16 and ModSecurity-nginx 1.0.5: 60). Its regression tests are the
ones in `test/test-cases` now; 90 of them failed here. Each advisory was
checked against this code: what was the same here and is fixed, and what
this code did not have. The connector's are in
`connectors/nginx/MIGRATION.md`.

- **GHSA-67wx-88wj-22fj, `@rxGlobal` and `\K`** (here too, in part).
  The repeated empty match was fixed here the same day (see "`@rxGlobal`
  finds each match once"). Left: a match that `\K` in a lookbehind ends
  where the search started, or that starts after its end
  (`(?<=(?&k))(?(DEFINE)(?<k>\Ka))` on `aaa`), was searched for again
  without end: a worker that never answers. *Now:* the search is the one
  of 3.0.18: every round moves on or tries once for a match that is not
  empty, and a match is reported once. **`@rx`:** a match that starts
  after its end was no match at all (the rule did not fire); it is an
  empty match where it ends, as in 3.0.18. Tests: the upstream cases of
  `operator-rxGlobal.json` and `operator-rx.json`;
  `regex::tests::global_matches_once`.

- **GHSA-367x-ppw2-2mrv, `t:normalisePath` and `t:normalisePathWin`**
  (here too). *Before, and C++ up to 3.0.17:* a segment that only ends
  in `..` was a back reference and took the segment before it:
  `/etc/passwd..` became `/etc`, `x;cat /etc/passwd #..` became `x;cat
  /etc`, `C:\windows\win.ini..` became `C:/windows`. The application
  gets the value as it was sent, so a rule on the normalised value (CRS
  930120, 932160) was passed by adding `..`. *Now:* the function of
  3.0.18: only a segment that is `..` is a back reference. With it: an
  absolute path that comes to its root is `/` (it was empty), and a
  relative path keeps every `..` it cannot follow (`../dir/../../secret`
  is `../../secret`). Tests: upstream's `transformation-normalise-path.json`
  (23 cases failed); `normalise_path::tests::a_name_that_ends_in_dots_is_a_name`,
  `a_normalised_path_has_names_only` (on 200,000 generated paths).

- **GHSA-xf4x-wc54-3v5x, `@ipMatch`, `@ipMatchFromFile` and `@ipMatchF`
  on a value with a NUL byte** (not the same here; changed to what
  3.0.18 does): see "NUL bytes and `@ipMatch`". Tests: upstream's
  `operator-ipMatch-nul.json` (6 cases failed),
  `operator-ipMatchFromFile.json` (1 failed) and
  `unit/operator-ipmatch-nul.json`;
  `ip_match::tests::a_value_with_a_nul_byte`.

- **GHSA-9346-fcqm-h4vp, a quote from the request in a field of a log
  line** (fixed here before in another format; the format is now the one
  of 3.0.18): see "A quote from the request cannot close a field of a log
  line". Tests: upstream's `issue-3601.json` (9 cases failed) and
  `misc-escaped-quote-after-macro-expansion.json`;
  `rule::message::tests::a_quote_from_the_request_does_not_close_a_field`.

- **GHSA-q794-hcfq-9599, a regex exclusion of `SecRuleUpdateTargetBy*`
  applies to any collection** (fixed here before; two things were left,
  which are as in 3.0.18 now): see "A regex exclusion of
  `SecRuleUpdateTarget*` excludes its collection only". Tests: upstream's
  `config-update-target-by-id.json` (2 cases failed);
  `rules_set::plan::exclusion_tests::{a_regex_exclusion_excludes_its_collection_only, an_exclusion_of_a_whole_target}`.
- **GHSA-36c5-qm92-2fc5, the key of a persistent collection in a
  `:/regex/` selector** (not here). C++ made one regular expression of
  the record's key and the selector, so a key such as `.*` (from
  `initcol:ip=%{ARGS.k}`) read the variables of other records. Here the
  record is found by its key as bytes and the selector's expression is
  run on the names of its variables alone. Tests: upstream's
  `collection-regular_expression_key_escape.json` (cases 1 to 4 passed
  as they were) and `collection-regular_expression_key_scope.json`. Its
  fifth case expects a selector that does not compile (`IP:/x(/`) to
  load and match nothing; this code refuses such a configuration on
  purpose ("Invalid regular expressions in selectors"), and the case in
  this repository expects the refusal: the one case that differs from
  upstream's file (`UPSTREAM.md`).

- **GHSA-chwp-3pfw-qxhq, bodies kept without access and without a
  limit** (here in part). Upstream's change is larger than the advisory:
  it takes the defaults of ModSecurity v2 for the body limits, and keeps
  a body only when a rule will be given it. All of it is here now, as 21
  of its tests ask.
  - *A limit that is not set.* *Before, and C++ up to 3.0.17:* no limit:
    with `SecResponseBodyAccess On` and no `SecResponseBodyLimit`, a
    response of any size was kept in memory; the same for a request
    without `SecRequestBodyLimit`. *Now:* 524288 bytes (512 KB) for a
    response and 134217728 (128 MB) for a request; `0` is no limit.
  - *A limit without an action.* *Before:* with no
    `SecRequestBodyLimitAction` (`SecResponseBodyLimitAction`) the piece
    that crossed the limit was dropped and nothing else happened. *Now:*
    `Reject`, as in v2: 403 with the engine `On`; with `DetectionOnly`
    the body is kept up to the limit.
  - *A body no rule is given.* *Before:* a request body was kept, and
    its limit applied, with the rule engine off for the transaction's
    rules or with `SecRequestBodyAccess Off`; a response body without
    access was counted, and its limit applied to the count (C++ kept it;
    here it was already not kept); after `SecResponseBodyMimeTypesClear`
    it was kept for the audit log. *Now:* with `SecRuleEngine Off`
    (`ctl:ruleEngine=Off`), without access to the request body
    (`SecRequestBodyAccess Off`, `ctl:requestBodyAccess=Off`), without
    `SecResponseBodyAccess On`, or with a response type that is not
    inspected, the body is not kept, not counted and not limited, and
    the debug log says which (`Not appending request body. Request body
    access is disabled.`). `REQBODY_ERROR` and `REQBODY_PROCESSOR_ERROR`
    are 0 without access, so `REQBODY_ERROR "!@eq 0"` has its answer.
  What a deployment can see: a configuration with `SecResponseBodyAccess
  On` and no `SecResponseBodyLimit` now refuses (403) a response over
  512 KB of an inspected type, unless it says `SecResponseBodyLimitAction
  ProcessPartial` (`modsecurity.conf-recommended` sets both). A request
  over `SecRequestBodyLimit` with `SecRequestBodyAccess Off` is no longer
  refused by the engine (the server's own limit still is). Tests:
  upstream's `config-body_limits.json` (19 cases failed),
  `config-secrequestbodyaccess.json` (1), `variable-INBOUND_DATA_ERROR.json`,
  `variable-OUTBOUND_DATA_ERROR.json`;
  `transaction::response::tests::{a_limit_that_is_not_set_is_the_default, a_response_body_without_access_is_not_kept_nor_logged, what_is_kept_and_what_is_inspected}`.
- **GHSA-2h3m-xwfc-8qw3, the rules of phase 4 did not run when the
  response body was not inspected** (fixed here before): see "The rules
  of phases 2 and 4 run without access to the body". Tests: upstream's
  `config-response_body_phase4.json`.

- **GHSA-vpmv-338m-22vx, an empty multipart boundary** (here too).
  *Before, and C++ up to 3.0.17:* `Content-Type: multipart/form-data;
  boundary=` (or `boundary=""`) was refused without a word: the body was
  not parsed, `REQBODY_ERROR` stayed 0, and rule 200002 of the
  recommended configuration let the request through with a body no rule
  had seen as arguments or files. *Now:* it is the error `Multipart:
  Invalid boundary in C-T (empty).`, as every other invalid boundary:
  `REQBODY_ERROR` and `MULTIPART_STRICT_ERROR` are 1. More is refused.
  Tests: upstream's `request-body-parser-multipart.json` (3 cases
  failed); `multipart::tests::an_empty_boundary_is_an_error`.
- **GHSA-7hxp-rxw5-4wmh, a refused Content-Disposition read again for
  every empty line after it** (not here), and what came with it. A
  header that is refused ends the parsing here, so it is read once
  (50,000 empty lines after one: one message). Upstream's tests of the
  fix read two things that were different here:
  - *The words of the error.* *Before:* `Multipart: Invalid
    Content-Disposition header (-4): <header> (a parameter name ends
    the header)`. *Now:* `... (-4): parameter has no value: <header>`,
    the text of 3.0.18. The numbers are the same.
  - *A second `name` in one header.* *Before:* `form-data; name="a";
    name="b"` was refused, with both names in `MULTIPART_NAME`. *Now:*
    refused, and `MULTIPART_NAME` has the first only.
  Tests: upstream's `request-body-parser-multipart-part-header-error.json`
  (2 cases failed), `variable-MULTIPART_FILENAME.json` (2),
  `variable-MULTIPART_STRICT_ERROR.json` (10);
  `multipart::tests::{a_refused_part_header_is_read_once, an_invalid_content_disposition_says_what_is_wrong}`.
- **`MULTIPART_UNMATCHED_BOUNDARY` is 0 for a body without a line that
  looks like a boundary** (upstream #2417, #3654; no advisory). *Before,
  and C++ up to 3.0.17:* the value was 2 as soon as the body had a
  second boundary line, so every valid body with one part had 2, and a
  rule with `!@eq 0` (the strict form of rule 200004) refused them all;
  1 was a line that looks like a boundary and is not one. *Now, as
  3.0.18:* 0 without such a line; 2 when such a line is in a part and a
  boundary of the body follows (most likely data, a PEM file); 1 when
  none follows, and when the line is before the first boundary,
  whatever follows. With `@eq 1`, the rule of the recommended
  configuration, a request is refused in the same cases as before
  except one: a line before the first boundary that is followed by
  boundaries had 2 and has 1 now (refused). With `!@eq 0` valid bodies
  are no longer refused. Tests: upstream's
  `variable-MULTIPART_UNMATCHED_BOUNDARY.json` (8 cases failed);
  `multipart::tests::unmatched_boundary`.
- **GHSA-vgfq-qpqm-wp66, `FILES_TMP_CONTENT` without the line breaks of
  the file** (not here). The variable is read from the temporary file,
  which has the bytes of the upload. Tests: upstream's
  `variable-FILES_TMP_CONTENT.json` passed as it was.
- **GHSA-w9w4-g8f2-6x2w, a body for a processor that is not built in.**
  Old: in a build without libxml2 (`--no-default-features`), a body that
  `ctl:requestBodyProcessor=XML` chose was read by its Content-Type
  instead: `application/xml` has no processor, so the body was not parsed,
  `REQBODY_ERROR` stayed 0 and no rule saw its content. New: the body is
  an error, as one that is not well-formed is: `REQBODY_ERROR` and
  `REQBODY_PROCESSOR_ERROR` are 1 and both messages are `XML parsing
  error: XML support was not enabled`; an empty body too, which libxml2
  refuses as a document. A body over `SecRequestBodyNoFilesLimit` keeps
  the error of the limit. The default build has libxml2 and is not
  changed. Tests: upstream's `request-body-parser-without-library.json`
  (five cases failed in the build without libxml2).
- **GHSA-j87m-vm3f-93p4, `@pm` and the links of its automaton** (not
  here). `@pm` is the `aho-corasick` crate, not the C code of ModSecurity
  v2 (`acmp.cc`), and bytes are compared as bytes. Tests: upstream's
  `operator-pm-rule-{fail-links,high-bytes,matched-phrase}.json` and
  the three unit files passed as they were.

- **The advisories without a failing test** (not here), each checked by
  reading this code or by a measurement:
  - *The libxml2 document of the XML-into-ARGS parser was not freed.*
    The wrapper in `modsecurity-native` frees `myDoc` with the context.
  - *`MATCHED_VAR` kept the origin of every earlier match* (quadratic),
    and *a lookup in a collection with 16,000 cookies was quadratic.*
    Measured in a release build with 1,000 to 16,000 cookies, arguments
    and headers (all matching one rule, with `MATCHED_VARS`, `capture`,
    `logdata`, `multiMatch`, 200 rules by name, 200 exclusions): the
    time of a request doubles when the number doubles, in every case
    (16,000 arguments that all match: 5 ms). Upstream's
    `offset-variable-replaced.json` passed as it was.
  - *`whoAmI()` built its string at request time without a lock.* The
    string is a `OnceLock` here.
  - *`GEO:REGION` from a NULL region name of a legacy GeoIP database.*
    The legacy GeoIP library is not supported; the cases are skipped.

- **What the check changed on CRS traffic** (`test/differential/run.sh`,
  453 requests against the C++ library 3.0.17, compared with the run
  before the check): no status and no intervention differs. 88 lines of
  the rule log differ, in the text only: in 83 a `"` of a rule's
  parameter is written `\x22` (`@rx` and the operators that expand
  macros show their parameter that way since 3.0.18), and in 5 a value
  with quotes is cut before its quotes are escaped, so more of it is
  shown. The audit logs have the same lines (the sizes and checksums of
  the concurrent format's index follow). 60 lines of the debug log say
  `Limit set to: 524288` where they said `0`.

### The advisories of 3.0.19 (2026-12-21)

libmodsecurity 3.0.19 fixes 45 security advisories. Its regression and
unit tests are the ones in `test/test-cases` now; 374 of the 1,736
regression tests and 87 unit tests failed here before the changes below.
Each entry says what was the same here and is fixed, or what this code
did not have. One file of 3.0.19 is not in:
`request-body-parser-multipart-arguments-limit.json` (see
GHSA-44gg-v9jw-j7ch below).

- **GHSA-wwwj-74pc-mqg6, `t:base64DecodeExt`** (here too). *Before,
  and C++ up to 3.0.18:* a `=` after the first digit of a group of four,
  or a value that ends with a lone digit and a `=` or a `9`, emptied the
  decoded value: `PHNjc=mlwdD4=` gave nothing, and a decoder that skips
  what is not a digit (PHP's `base64_decode`) reads `<script>` in it.
  *Now, as 3.0.19:* the digits of the value, of the standard and of the
  URL-safe alphabet, are decoded as one stream, and every other byte is
  skipped wherever it is, `=` too; one digit left at the end gives
  nothing, two give a byte, three give two. A well-formed value decodes
  as before. The file `base64DecodeExt.json` of
  `secrules-language-tests` expects the empty value for one such input;
  libmodsecurity no longer runs that file, and neither do the runners
  here. Tests: `unit/transformation-base64DecodeExt.json`,
  `regression/action-tnf-base64-decode-ext.json`,
  `base64_decode_ext::tests`, `base64::tests::forgiven_decode`.

- **GHSA-6g2j-2436-v8x8, `t:base64Decode`** (here too). *Before, and
  C++ up to 3.0.18:* the value was decoded up to its first NUL byte, and
  only when it was base64 as mbedtls reads it: with a byte outside the
  alphabet, without its padding or with one `=` too many it stayed
  encoded. `PHNjcmlwdD4` (no padding) and `PHNj.cmlwdD4=` reached the
  operator encoded, and PHP's `base64_decode` reads `<script>` in both;
  what followed a NUL byte was not decoded at all. *Now, as 3.0.19:* the
  digits of the whole value, of the standard alphabet, are decoded as
  one stream and every other byte is skipped (a NUL, `=`, `-` and `_`
  too); `t:base64DecodeExt` is the reading with the URL-safe digits.
  **A value that is not base64 is now decoded too** (`!!!!` gives the
  empty value, `attack` gives four bytes): a rule that relied on such a
  value passing through `t:base64Decode` unchanged no longer sees it,
  and needs `multiMatch` to inspect the value before and after. The file
  `base64Decode.json` of `secrules-language-tests` expects the old
  reading; libmodsecurity no longer runs it, and neither do the runners
  here. `REMOTE_USER` still reads the credentials of `Authorization:
  Basic` strictly. Tests: `unit/transformation-base64Decode.json`,
  `unit/transformation-hash-base64.json`,
  `regression/action-tnf-base64-decode.json`, `base64_decode::tests`.

- **GHSA-r2fc-q8vq-3p5r, `t:cssDecode`** (here too). *Before, and C++ up
  to 3.0.18:* only LF was a newline: a backslash before a CR, CR LF or FF
  kept the newline, and the white space that ends a hexadecimal escape
  took the CR of CR LF and left the LF. A browser reads `@\69<CR><LF>mport`
  and `aler\<FF>t` as `@import` and `alert`; the rule saw them split.
  *Now, as 3.0.19:* LF, CR, CR LF and FF are the newlines of CSS: after a
  backslash each decodes to nothing, and CR LF after an escape is one
  white space. Tests: `unit/transformation-css-decode.json`,
  `css_decode::tests::every_newline_of_css`.

- **GHSA-v36c-6mp3-f3p9, `t:removeComments`** (here too). *Before, and
  C++ up to 3.0.18:* the value was cut at its first `--` or `#`:
  `0 --<LF>UNION SELECT` became `0 `, and the database runs the second
  line, which no rule after the transformation saw. *Now, as 3.0.19:* a
  `--` or `#` comment ends at the line feed; the line feed and what
  follows it are kept (`a -- x<LF>b` gives `a <LF>b`). A CR does not end
  the comment. Tests: `unit/transformation-remove-comments.json`,
  `remove_comments::tests::a_double_dash_or_hash_comment_ends_at_the_line_feed`.

- **GHSA-rc8j-45h6-f49q, `t:sqlHexDecode`** (here too). *Before, and C++
  up to 3.0.18:* the digits of a `0x` literal were paired from the left
  and an odd last digit was kept as text, and a literal of one digit was
  not decoded: `0xa3c7363726970743e` gave bytes that mean nothing, where
  MySQL reads the literal with a leading zero, a line feed and
  `<script>`. *Now, as 3.0.19:* a literal with an odd number of digits
  has an implied leading zero (`0x93c` is `0x093c`, `0x9` is a tab).
  Tests: `unit/transformation-sql-hex-decode.json`,
  `regression/transformation-sqlhexdecode.json`,
  `sql_hex_decode::tests::an_odd_number_of_digits_has_a_leading_zero`.

- **GHSA-47mw-9m43-92jv, `t:utf8toUnicode`** (here too). *Before, and
  C++ up to 3.0.18:* after the `%uXXXX` of an overlong sequence or of a
  surrogate, the lead byte of the sequence was written too: the overlong
  `<script>` (`0xC0 0xBC` `script` `0xC0 0xBE`) became `%u003c`, a
  `0xC0`, `script`, `%u003e` and a `0xC0`, which a rule on
  `%u003cscript` does not match. A sequence beyond U+10FFFF was written
  as `%u110000` and above. *Now, as 3.0.19:* an overlong sequence and a
  surrogate are their `%uXXXX` and nothing more, and the bytes of a
  sequence beyond U+10FFFF are left as they are. Tests:
  `unit/transformation-utf8-to-unicode.json`,
  `regression/transformation-utf8-to-unicode.json`,
  `utf8_to_unicode::tests`.

- **GHSA-xxww-r6jm-qh9p, `t:htmlEntityDecode`** (here too). *Before, and
  C++ up to 3.0.18:* a named entity was decoded only when the whole run
  of letters and digits after the `&` was its name, so `&ltimg
  src=x onerror=alert(1)&gt` stayed encoded; a browser takes the longest
  name it knows and reads `<img ...>`. *Now, as 3.0.19:* the six names
  the specification also lists without their `;` (`&lt`, `&gt`, `&amp`,
  `&quot`, `&nbsp`, `&shy`) end where the name ends, before a letter or
  a digit too: `&ltimg` gives `<img`, `&amped;` gives `&ed;`. The longer
  names of the specification that start with one of them are not in the
  table and are decoded as the prefix (`&ltimes;` gives `<imes;`). The
  other names are still whole or not at all (`&colonx` stays). Tests:
  `unit/transformation-html-entity-decode.json`,
  `regression/transformation-html-entity-decode.json`,
  `regression/transformations.json`,
  `html_entity_decode::tests::the_entities_without_a_semicolon_end_at_their_name`.

- **GHSA-rgrg-m6jp-jjcg, the transformations that reported a rewritten
  value as unchanged** (not here). In C++, `t:compressWhitespace`,
  `t:cmdLine`, `t:utf8toUnicode` and `t:cssDecode` could change a value
  and say they had not, so `multiMatch` did not test that stage. This
  engine compares the value before and after a transformation
  ("`multiMatch` inspects every value that differs" above), so every stage that changed the value
  was already tested; the cases of 3.0.19 for it passed as they were.

- **GHSA-2939-fr28-hww6, blanks after the `!` of an operator** (here
  too, and wider). *C++ up to 3.0.18:* with exactly one blank or tab
  after the `!`, the rest was a regular expression that starts with the
  blank: `"! @pm bot crawler"` was a negated `@rx` on ` @pm bot
  crawler`, which matches nearly every value. *Here, before:* the same
  with any number of blanks. *Now, as 3.0.19:* the blanks after the `!`
  (and a line continuation) are skipped: `"! @pm a b"` is `"!@pm a b"`,
  and `"! ^a"` is a negated `@rx` on `^a`. A `!` with nothing after the
  blanks (`"! "`) and a second `!` after them (`"! !@rx a"`) are load
  errors. A rule written with such a blank changes what it matches: it
  now means what its author wrote. Tests:
  `regression/operator-negation-blank.json`,
  `parser::tests::blanks_after_the_negation`.

- **GHSA-3qj7-7m5f-hp4v, the key of a target is loaded as written or
  refused** (here in part). *C++ up to 3.0.18:* a key in quotes kept its
  quotes, so `!ARGS:'id'` excluded nothing; two quoted regular
  expressions in one list (`ARGS:'/^(a|b)$/'|X|ARGS:'/^c$/'`) were one
  expression from the first quote to the last; a regular expression with
  `=` (a lookaround) was a literal key. *Here, before:* a quoted key was
  already inside its quotes (see "A key in single quotes is inside
  them"), but a regular expression with `=` was a literal key
  (`ARGS:/(?<=_)token$/` inspected nothing), a quoted one with `=` did
  not load, a quoted one without its closing slash took the text up to
  the next `/'` of the list (`ARGS:'/a'|ARGS:'/b/'` was the expression
  `a'|ARGS:'/b`), and a quote that was not closed was part of the key
  (`ARGS:'id`, `ARGS:'id'x`: a key no request has). *Now, as 3.0.19:* a
  regular expression may hold `=`; a quoted one ends at the first quote;
  and a key that starts with a quote and is neither a quoted key nor a
  quoted regular expression fails the load with `Invalid collection key
  selector`, as do `'/'`, `'//'` and a quoted key that starts with `/`
  (`ARGS:'/a'`). A quoted key may still hold spaces, `,` and `|` here
  (3.0.19 refuses those). Tests:
  `regression/variable-key-selectors.json`,
  `parser::tests::a_key_in_single_quotes_is_inside_them`.

- **GHSA-2qcj-gv95-j6mv, SecArgumentSeparator with text after it** (here
  too). *Before, and C++ up to 3.0.18:* a separator followed by other
  text (`SecArgumentSeparator ; # comment`, `SecArgumentSeparator & ;`)
  was read as free text and ignored without a word, and the
  configuration ran with `&`; an unquoted or single-quoted comma was
  ignored the same way. (C++ also ignored a separator followed by a
  blank, a tab or a CR, which this engine already applied.) *Now, as
  3.0.19:* the value is the rest of the line without the blanks around
  it and without double or single quotes around it; one character is
  applied, a comma included, and anything else fails the load
  (`Argument separator should be set to a single character.`). Tests:
  `regression/config-sec_argument_separator.json`,
  `setting::tests::an_argument_separator`.

- **GHSA-h297-22wh-624q, skip and skipAfter end with their phase** (here
  in part). *C++ up to 3.0.18:* a `skipAfter` whose marker was not found
  in its phase, and what was left of a `skip`, went on in the next
  phases: every later rule was skipped. *Here, before:* a `skip` and a
  `skipAfter` without any marker of its name already ended with their
  phase, but a `skipAfter` whose marker was before its rule in the
  configuration went on into the next phase and skipped the rules up to
  the marker there (`SecRule ... "id:2,phase:2,deny"`, `SecMarker M`,
  `SecRule ... "id:1,phase:1,skipAfter:M"`: rule 2 was skipped). *Now,
  as 3.0.19:* every pending `skipAfter` ends with the phase of its rule,
  and the debug log says so at level 4 (`skipAfter: no SecMarker 'M'
  after the rule in its phase; the skip ends with that phase.`). 3.0.19
  also returns a warning from the load for a `skipAfter` that no
  `SecMarker` follows; this engine does not: its C API gives a message
  only with an error. Tests:
  `regression/action-skip-phase-scope.json`,
  `rules_set::tests::a_skip_after_does_not_reach_a_marker_of_a_later_phase`.

- **GHSA-wmv5-gp2j-p998, the messages of a multiMatch rule are bounded**
  (here too). *Before, and C++ up to 3.0.18:* a `multiMatch` rule kept
  one message in the transaction and wrote one line to the server log
  for every match, and the client chooses how many values match: one
  request with many arguments made a rule log thousands of times. *Now,
  as 3.0.19:* a rule keeps and logs at most 100 messages in a
  transaction, then one that says `Further matches of this rule are not
  logged (100 messages per rule).`, with the rule's tags that have no
  macro and nothing of a match. The rules of a chain count together. The
  other actions (`setvar`, scores) still run for every match, and rules
  without `multiMatch` are unchanged. The audit log has the same
  messages. Tests: `regression/action-multimatch-message-limit.json`,
  `rule::message::tests::the_messages_of_a_multi_match_rule_are_bounded`.

- **GHSA-925v-h679-9fj7, @inspectFile without a verdict is a match**
  (here too). *Before, and C++ up to 3.0.18:* the program of
  `@inspectFile` (the approver) rejected a value only when it exited
  with status 0 and printed more than one byte not starting with `1`. An
  approver that could not be started, timed out, was killed, exited with
  another status or printed nothing let the value through: under a
  `deny` rule, an outage of the approver (a virus scanner) allowed every
  upload. *Now, as 3.0.19:* the first byte printed is the verdict,
  whatever the exit status: `1` approves, anything else is a match. An
  approver that cannot be started or prints nothing (also only to
  standard error) has given no verdict, which is a match (debug log,
  level 4). An approver that is down now blocks uploads under a `deny`
  rule. Tests: `regression/operator-inspectFile-verdict.json`,
  `regression/issue-3489-inspectfile-posix.json`,
  `operators::inspect_file::tests::the_verdict_of_the_approver`,
  `no_verdict_is_a_match`.

- **GHSA-vfrh-2w66-6rp2, @inspectFile and a value with a NUL byte** (here
  too). *Before, and C++ up to 3.0.18:* the approver got the value as a
  program argument, which ends at its first NUL byte, and judged only
  the part before it. *Now, as 3.0.19:* a value with a NUL byte matches
  without running the approver (debug log, level 4). A Lua script gets
  the whole value, as before, and `FILES_TMPNAMES` (paths the engine
  makes) is not affected. Tests:
  `regression/operator-inspectFile-value.json`,
  `operators::inspect_file::tests::no_verdict_is_a_match`.

- **GHSA-g2cc-j69w-g935, the @verify operators search a value once**
  (mostly not here). *C++ up to 3.0.18:* `@verifyCC`, `@verifyCPF`,
  `@verifySSN` and `@verifySVNR` searched the value again from every
  byte (quadratic CPU), without `SecPcreMatchLimit`, and took a failed
  search for no match. *Here, before:* the search was already linear,
  with the limit and the report of `@rx` (see "`@verifySSN`,
  `@verifyCPF` and `@verifySVNR` search as `@verifyCC`"). Three things
  differed from what the tests of 3.0.19 expect, and are changed: (1) a
  negated rule (`!@verifyCC ...`) matched when the search failed; a
  failed search is now neither a match nor a mismatch, as in `@rx`; (2)
  `@verifyCPF`, `@verifySSN` and `@verifySVNR` verify the capture groups
  of a match too, the last one first (`x([0-9]{11})` finds the number in
  its group); (3) an expression with `\K`, `\G` or a backtracking verb
  (`(*COMMIT)`, `(*SKIP)`, `(*PRUNE)`, `(*THEN)`) is searched from every
  byte, as before the linear search, because a search of such an
  expression can pass over a start that a later search takes. A search
  of a `(*UTF)` expression starts at a character. Tests:
  `regression/operator-verify-pcre-limits.json`,
  `unit/operator-verify-rescan.json`, `candidates::tests`
  (modsecurity-operators).

- **GHSA-8xhq-p394-q6fp, Lua m.getvar() of a variable without a value is
  nil** (here too). *Before, and C++ up to 3.0.18:* `m.getvar()` returned
  no result (not nil) for a variable that is absent or empty, so
  `tonumber(m.getvar("REQUEST_HEADERS.X-Api-Version"))` raised a Lua
  error, the script ended, and its rule did not match: a rule that denies
  when a header is missing or too low let the request through. *Now, as
  3.0.19:* it returns one result, nil. Tests:
  `regression/misc-lua-getvar-no-value.json`,
  `lua::tests::strings_with_a_nul_byte_and_no_value`.

- **GHSA-6xv7-6fhc-jqxq, Lua strings with a NUL byte** (here too).
  *Before, and C++ up to 3.0.18:* `m.setvar()` stored its value up to
  the first NUL byte (a rule on the stored value saw only the part
  before it) and its name up to the first NUL byte; a script whose
  `main` returned a string that starts with a NUL byte did not match.
  *Now, as 3.0.19:* the value is stored whole, in TX and in the
  persistent collections; a name with a NUL byte is refused (debug log,
  level 8); the returned string is taken with its length, so one that
  starts with a NUL byte is a match. The text of `m.log` and the names
  given to `m.getvar` still end at a NUL byte, as in C++. Tests:
  `regression/collection-lua-setvar-literal.json`,
  `regression/engine-lua-return-value.json`,
  `lua::tests::strings_with_a_nul_byte_and_no_value`.

- **GHSA-rhq8-q449-6r57, a configuration loaded in pieces** (here too, in
  part). A server gives the engine a configuration in pieces: nginx one
  `modsecurity_rules` or `modsecurity_rules_file` of a context after the
  other, a C program one `msc_rules_add*()` after the other. *C++ up to
  3.0.18, and here before:* a setting an earlier piece had set stayed when
  a later piece set it again: `SecRuleEngine DetectionOnly` in the first
  file and `SecRuleEngine On` in the second left the engine in
  DetectionOnly, and nothing said so. (C++ also stacked the
  `SecDefaultAction` lists of the pieces; here a second one for a phase was
  already a load error, see "SecDefaultAction of merged configurations".)
  *Now, as 3.0.19:* a later piece replaces what an earlier one set, as a
  later line of one file does: `SecRuleEngine`, the limits and every other
  single-valued setting, and the file and level of the debug log. A piece
  that is refused changes nothing: before, a piece with a duplicated rule
  id left its settings and the rules of the phases before the duplicate
  in the rule set. That holds for `msc_rules_merge()` too: it appends all
  the rules or none (its settings are merged either way, as before).
  Merging stays as it was: the configuration merged into (a location)
  keeps what it sets, and takes the rest from the other (its server).
  Not taken from 3.0.19: on a merge it keeps an outer blocking
  `SecDefaultAction` when the inner one would turn it into `pass`; here
  the inner context's list is used, as documented above. Tests:
  `rules_set::tests::a_later_load_replaces_the_settings_of_an_earlier_one`,
  `rules_set::phases::tests::a_duplicated_id_appends_nothing`.

- **GHSA-gp35-rwgg-2p8w, the lock of a shared log file** (here in part).
  *C++ up to 3.0.18:* a record of the serial audit log, an index line of
  the concurrent one and a debug log line were written under an `fcntl`
  lock only. That lock belongs to the process, so two threads of one
  process wrote at the same time, and a wait for the lock that a signal
  interrupted was given up: in both cases a long record could be torn by
  another one. *Here, before:* the threads of a process were already kept
  apart by a mutex of the file, but an interrupted wait was given up as
  in C++. *Now, as 3.0.19:* the wait is started again. Test (the threads):
  `utils::shared_files::tests::records_of_two_threads_are_not_mixed`. The
  interrupted wait has no test: it needs a signal handler, which the
  engine crate cannot install (no `unsafe`).

- **GHSA-jc9j-wm7g-6mf3, the blanks around a request header value**
  (here too). *Before, and C++ up to 3.0.18:* the value of a request
  header was what the connector gave, with the spaces and tabs around it
  (nginx leaves out the spaces and keeps a tab). `Content-Type:
  <tab>application/x-www-form-urlencoded` is a form for the application
  and had no body processor here: the body was not parsed and `ARGS` was
  empty. *Now, as 3.0.19:* the spaces and tabs before and after the value
  are left out (RFC 9110, section 5.5) in `REQUEST_HEADERS`, and so in
  what is read from the header: the body processor of the
  `Content-Type` and the multipart boundary, `AUTH_TYPE`, `REMOTE_USER`,
  the cookies and `SERVER_NAME`; the audit log writes the header that
  way too. White space inside the value stays, and so do other
  characters around it (CR, LF, VT, FF). The origin of the value is
  where it starts after the blanks. **A rule that looked for a blank at
  the start or the end of a header value no longer finds one** (CRS
  920470 does not match a `Content-Type` for its leading tab), and
  `multipart/form-data; boundary=0000 ` (a space after the boundary) is
  parsed as a body with the boundary `0000`: it was refused with
  `MULTIPART_STRICT_ERROR` and `REQBODY_ERROR`. A cookie value before a
  `;` that ends the header keeps no space at its end (`a=1 ; `). Tests:
  `regression/request-header-value-whitespace.json`, the case "boundary
  whitespace in C-T - after value" of
  `regression/request-body-parser-multipart.json` (now upstream's),
  `transaction::request::tests::a_header_value_is_without_the_blanks_around_it`.

- **GHSA-3whg-22vv-595h, `SERVER_NAME`** (here too). *Before, and C++
  up to 3.0.18:* `SERVER_NAME` was the `Host` header up to its first
  `:`, as written. A server chooses the virtual host without regard to
  case and to a dot at the end of the name, so `Host: ADMIN.example.com`
  and `Host: admin.example.com.` reached the host that `SecRule
  SERVER_NAME "@streq admin.example.com"` is for, and the rule did not
  match; an IPv6 literal was cut at its first colon (`[2001`). *Now, as
  3.0.19:* the host without its port, in lower case (ASCII letters) and
  without the dots at its end; an IPv6 literal is whole, with its
  brackets and without the port after them. **A rule that compares
  `SERVER_NAME` with upper-case letters (a literal, or a regular
  expression that is not `(?i)`), or that expects the dot, no longer
  matches.** `REQUEST_HEADERS:Host` is the header as sent. Tests:
  `regression/variable-SERVER_NAME-normalised.json`,
  `transaction::request::tests::server_name_is_the_host_as_the_server_reads_it`.

- **GHSA-g6w5-g5v7-94m5, a cookie with an empty name** (here too).
  *Before, and C++ up to 3.0.18:* a piece of the `Cookie` header with
  nothing (or blanks) before its `=` was skipped with its value: `Cookie:
  lang=en; =${jndi:...}` gave one cookie, and no rule on
  `REQUEST_COOKIES` saw the second value, which the application
  receives. *Now, as 3.0.19:* the piece is a cookie with an empty name:
  `REQUEST_COOKIES` has its value and `REQUEST_COOKIES_NAMES` an empty
  name (the counts `&REQUEST_COOKIES` and `&REQUEST_COOKIES_NAMES` go up
  by one), and the audit log can hide its value like any other
  (`sanitizeMatched`). A piece with neither a name nor a `=` (`a=1; ;
  b=2`) is still nothing. More is inspected, nothing less. Tests:
  `regression/variable-REQUEST_COOKIES-empty-name.json`,
  `transaction::request::tests::a_cookie_with_an_empty_name_is_kept`.

- **GHSA-p9mv-4x95-hm55, a request target that is not in origin form**
  (here too). *Before, and C++ up to 3.0.18:* only `REQUEST_URI` left
  out the scheme and the host of `GET http://host/admin/users`, and it
  took the path from the first `/` after `://`, wherever that was;
  `REQUEST_FILENAME` and `PATH_INFO` were the whole target. So `SecRule
  REQUEST_FILENAME "@beginsWith /admin"` did not match
  `http://host/admin`, and `http://host?x=/index.php`, which asks for
  `/`, had the `REQUEST_URI` `/index.php`. *Now, as 3.0.19:*
  `REQUEST_URI`, `REQUEST_FILENAME`, `PATH_INFO` and `REQUEST_BASENAME`
  are of the origin form of the target (RFC 9112, section 3.2.1), found
  before it is decoded:
  - `scheme://authority/path?query` is its path and query; without a
    path it is `/`, or `*` for `OPTIONS` (`http://host?a=b` has the
    `REQUEST_URI` `/?a=b` and the `REQUEST_FILENAME` `/`);
  - `scheme:/path`, `scheme:?query` and `scheme:` are what follows the
    colon, as Apache httpd serves them (`http:/admin` is `/admin`);
    nothing stands for a path that is missing there;
  - every other target is as sent (`*`, `host:443`, `?a=b`, `http:admin`,
    `1http://host/x`): a target that is only a query has an empty
    `REQUEST_FILENAME`, which the new rule 200017 of
    `modsecurity.conf-recommended` refuses with a 400.

  `REQUEST_URI_RAW` and `REQUEST_LINE` are the target as sent, and
  `QUERY_STRING` and `ARGS_GET` are as before. The `[uri "…"]` of a log
  message is the path of the origin form. **A rule that looked for the
  scheme or the host in `REQUEST_FILENAME`, `PATH_INFO` or
  `REQUEST_URI` no longer finds them** and needs `REQUEST_URI_RAW` or
  `REQUEST_LINE`. nginx gives the engine the path and the query of an
  absolute form (its `unparsed_uri`), so behind it these variables do
  not change. Of `http://host?a=b` nginx keeps `?a=b`, a target without
  a path, which rule 200017 refuses though nginx serves `/?a=b`: the
  module of `connectors/nginx` gives the engine `/?a=b` (see its
  MIGRATION.md), as ModSecurity-nginx does from 1.0.6. Tests:
  `regression/request-target-forms.json`,
  `transaction::request::tests::the_origin_form_of_a_request_target`,
  `the_uri_variables_are_of_the_origin_form`.

- **GHSA-7fm7-grqq-f9x2, `FULL_REQUEST` and `FULL_REQUEST_LENGTH`**
  (here too). *Before, and C++ up to 3.0.18:* `FULL_REQUEST` was the
  request headers, two empty lines and the body: without the request
  line, so a rule on the whole request did not see the URI and its
  query string, and a limit on `FULL_REQUEST_LENGTH` did not count them
  (a query string of any size passed it). Without access to the request
  body (`SecRequestBodyAccess Off`, `ctl:requestBodyAccess=Off`) both
  were empty. *Now, as 3.0.19:* the layout of ModSecurity 2: the request
  line, an empty line, the headers (`name: value`, a line each), an
  empty line and the body; without access to the body, everything but
  the body. **`FULL_REQUEST_LENGTH` is larger for every request** (by
  the length of the request line and one byte), and a rule anchored at
  the start of `FULL_REQUEST` on a header, or on the two line feeds
  before the body, needs to follow the new layout. More is inspected,
  nothing less. Tests:
  `regression/variable-FULL_REQUEST-request-line.json`,
  `regression/variable-FULL_REQUEST_LENGTH.json` (688 is 701 now),
  `transaction::request::tests::full_request_starts_with_the_request_line`.

- **GHSA-44j9-r678-m47c, white space before the `;` of a response
  `Content-Type`** (not here). C++ up to 3.0.18 took the header up to
  its first `;` as the media type, so `text/html ; charset=UTF-8` was the
  type `text/html ` with its blank, which `SecResponseBodyMimeType` does
  not list, and the response body was not inspected. This engine has
  left out the white space around the media type since 2026-12-14, for
  `RESPONSE_CONTENT_TYPE` and for the list ("The media type of a
  response is without the white space around it" above), so such a
  response was already inspected; the 8 cases of
  `regression/variable-RESPONSE_CONTENT_TYPE-whitespace.json` passed as
  they were.

- **GHSA-4mh4-w2xj-wwww, GHSA-g946-5f24-9jg5, GHSA-2x73-pmqm-jpgv, a DTD
  internal subset in an XML body** (here too). *Before, and C++ up to
  3.0.18:* the internal subset of a document type declaration
  (`<!DOCTYPE r [...]>`) was read, and what it declares reached the
  application and not the rules. An attribute default (`<!ATTLIST user
  name CDATA "' OR 'a' LIKE '%">`) is in the document of a parser that
  applies it and was neither in `XML:/*` nor in `ARGS`; entities could
  hold the text and the markup of the elements a rule looks for; and
  nested entities cost memory and time to expand. *Now, as 3.0.19:* a
  body whose document type declaration has an internal subset, an empty
  one too, is a body error: REQBODY_ERROR and REQBODY_PROCESSOR_ERROR are
  1, with "XML parsing error: XML: DTD internal subset is not allowed.",
  in every mode of `SecParseXmlIntoArgs`. The parser stops at the
  declaration: nothing after it is in `XML` or in `ARGS`. A declaration
  without an internal subset is accepted (`<!DOCTYPE r>`, `<!DOCTYPE r
  SYSTEM "r.dtd">`); its external subset is not loaded, as before. **A
  request that was denied by a rule on `XML:/*` or `ARGS` is now denied
  only by a rule on REQBODY_ERROR** (rule 200002 of
  `modsecurity.conf-recommended`). The libxml2 parsers are also given
  their options whole now (no entity substitution, no external subset, no
  attribute defaults, nothing from the network), whatever another user of
  libxml2 in the process set as defaults. `SecXMLExternalEntity` is left
  with what it does for `@validateDTD` and `@validateSchema`: an entity
  of a body cannot be declared any more. Tests:
  `regression/request-body-parser-xml-internal-subset.json`,
  `regression/request-body-parser-xml-into-args.json`,
  `regression/config-xml_external_entity.json`,
  `xml::processor::tests::{an_internal_subset_is_refused,a_doctype_without_internal_subset_is_accepted}`
  (modsecurity-body), `transaction::body::tests::xml::tests::internal_subset`.

- **GHSA-hjm5-7qww-m57w, an entity that `SecParseXmlIntoArgs` cannot
  resolve** (here too). *Before, and C++ up to 3.0.18:* with
  `SecParseXmlIntoArgs On` or `OnlyArgs`, a reference to an entity that
  is not one of the five of XML was an error of the document only when
  nothing could declare the entity. With an external identifier in the
  document type declaration (`<!DOCTYPE r SYSTEM "r.dtd">`) libxml2
  takes the entity as one the external subset may declare and reads on
  without its text: `<a>at&e;tack</a>` gave `ARGS:xml.r.a` the value
  `attack` with no error, while an application that loads the subset
  reads the text of the entity between `at` and `tack`. *Now, as 3.0.19:* such a reference, in the text of an
  element or in the value of an attribute, is a body error once the
  document is read: REQBODY_ERROR and REQBODY_PROCESSOR_ERROR are 1 with
  "XML parsing error: XML: Unresolved entity reference 'e' in document
  for ARGS." (the first one of the body is named). The parser is not
  stopped, so the arguments of the whole document are there for the
  rules; a document that is not well formed is reported as that. A body
  such as XHTML with `&nbsp;` and its public identifier now sets
  REQBODY_ERROR with `SecParseXmlIntoArgs On` or `OnlyArgs`. With
  `SecParseXmlIntoArgs Off` nothing changes: the document for `XML` is
  built without the text of the entity and without an error. Tests:
  `regression/request-body-parser-xml-args-entities.json`, 4 cases of
  `regression/request-body-parser-xml-internal-subset.json`,
  `xml::processor::tests::{an_unresolved_entity_is_an_error_of_the_arguments,predefined_entities_and_character_references}`
  (modsecurity-body),
  `transaction::body::tests::xml::tests::unresolved_entity`.

- **GHSA-4678-fgqf-c58f, attributes and mixed content with
  `SecParseXmlIntoArgs`** (here too). *Before, and C++ up to 3.0.18:*
  only an element without a child element became an argument. The value
  of an attribute (`<user name="attack">`), a namespace declaration and
  the text an element has next to its child elements
  (`<name>attack<b/></name>`) were in no argument, and with `OnlyArgs`,
  which builds no document for `XML`, no rule saw them. *Now, as
  3.0.19:* each attribute is the argument `<path>.@<name>`
  (`<path>.@<prefix>:<name>` with a namespace prefix), each namespace
  declaration is `<path>.@xmlns` or `<path>.@xmlns:<prefix>` (a parser
  that does not know namespaces reads it as an attribute), and an element
  with child elements is an argument too when its own text is more than
  the white space between tags: the pieces around its children joined,
  after the arguments of the children (`<a>at<c>z</c>tack</a>` gives
  `xml.a.c` = `z`, then `xml.a` = `attack`). The value of an attribute
  is the one written, with its character references and the five
  entities of XML resolved once. **Such bodies give more arguments**,
  which count for `SecArgumentsLimit` and for the allowance below, and
  `ARGS_NAMES` has names with `.@` in them. Tests:
  `regression/request-body-parser-xml-args-attributes.json`,
  `xml::processor::tests::{attributes_are_arguments,namespace_declarations_are_arguments,text_next_to_child_elements_is_an_argument,elements_without_children_are_arguments,parsing_stops_when_an_argument_is_refused}`
  (modsecurity-body), `transaction::body::tests::xml::tests::parse_into_args`.

- **GHSA-96jg-6hw7-88gr, the bytes of the arguments of a JSON or XML
  body** (here too, with another limit). *Before:* this engine bounded
  the names of the arguments of a JSON or XML body since before 3.0.19,
  with an allowance of its own: 1 MiB plus 64 times the body, for the
  names only, and the error "... Argument names too long". (C++ up to
  3.0.18 had no bound: a small body with a long key over many values
  made arguments of hundreds of megabytes.) *Now, as 3.0.19:* the
  allowance is the one of libmodsecurity, for the names and the values
  together: 8 times the body, and 64 KiB for a body smaller than 8 KiB.
  The argument that does not fit is not added, parsing stops, and
  REQBODY_ERROR / REQBODY_PROCESSOR_ERROR are 1 with "JSON parsing error:
  Argument names and values exceed the limit of 65536 bytes for a 2606
  byte request body" (the text of the limit alone, without the "client
  cancelled parse" of the JSON parser before it) or "XML parsing error:
  XML: Argument names and values exceed ...". With
  `SecParseXmlIntoArgs`, attributes and namespace declarations count as
  the elements do. **The new allowance is smaller, so bodies that were
  accepted set REQBODY_ERROR now**: above 64 KiB of arguments, a document
  whose names and values are more than 8 times its size, such as a long
  array of short numbers several arrays deep (`{"instances":[[[[1,1,
  ...]]]]}` has names of about 25 times its body). A site with such
  bodies needs an exception for REQBODY_ERROR on them; there is no
  directive for the allowance. Tests:
  `regression/request-body-parser-argument-budget.json`,
  `budget::tests`, `json::tests::{total_size_of_arguments_is_bounded,the_allowance_is_exact}`,
  `xml::processor::tests::{total_size_of_arguments_is_bounded,the_allowance_is_exact}`
  (modsecurity-body),
  `transaction::body::tests::{json,xml}::tests::arguments_over_their_allowance`.

- **GHSA-x7fw-2fmw-2rgh, an XML body of another version than 1.0** (here
  too). *Before, and C++ up to 3.0.18:* libxml2 has the rules of XML 1.0
  only, and reads a document declared as 1.1 (or any 1.x) by them, with
  a warning nobody saw. XML 1.1 takes U+0085 and U+2028 as line ends,
  that is white space: an application that reads `'<U+0085>UNION<U+0085>SELECT`
  as XML 1.1 has the words apart, and the rules had them as one word.
  *Now, as 3.0.19:* a body whose XML declaration gives another version
  than `1.0` is a body error: REQBODY_ERROR and REQBODY_PROCESSOR_ERROR
  are 1 with "XML parsing error: XML: Unsupported XML version (only 1.0
  is accepted).". A body without an XML declaration is 1.0. **The
  document of such a body is dropped: `XML:/*` is empty**, where a rule
  on it saw the text read as 1.0 before, and `@validateDTD` /
  `@validateSchema` match with "XML document tree could not be found";
  with `SecParseXmlIntoArgs On` the body gives no arguments, with
  `OnlyArgs` they are there. A configuration must deny on REQBODY_ERROR
  (rule 200002 of `modsecurity.conf-recommended`). Tests:
  `regression/request-body-parser-xml-version.json`,
  `xml::processor::tests::only_version_1_0_is_accepted`
  (modsecurity-body),
  `transaction::body::tests::xml::tests::unsupported_version`.

- **GHSA-82g5-vc3j-xfr5, an XML body in an encoding that does not keep
  ASCII** (here too). *Before, and C++ up to 3.0.18:* libxml2 decodes a
  body in the encoding that its XML declaration names or its first bytes
  show, with every converter of iconv, and the rules saw the decoded
  text. In KOI-7 the small Latin letters are Cyrillic capitals, in
  ISO646-DE `[` is `Ä`, in Shift_JIS `\` is `¥`, and a body that starts
  in EBCDIC is read as EBCDIC: an application that reads the bytes as
  they are (UTF-8, or the charset of the Content-Type) gets another text
  than the rules. *Now, as 3.0.19:* such a body is a body error:
  REQBODY_ERROR and REQBODY_PROCESSOR_ERROR are 1 with "XML parsing
  error: XML: Unsupported character encoding.", with
  `SecParseXmlIntoArgs` Off, On and OnlyArgs. Accepted are the encodings
  in which every ASCII byte is its ASCII character and no other byte is
  (UTF-8, US-ASCII, ISO-8859-1 to -11 and -13 to -16, windows-1250 to
  -1258 and windows-874, KOI8-R, KOI8-U, TIS-620, EUC-JP, EUC-KR, EUC-CN,
  GB2312, by their usual names), and UTF-16 and UCS-4 for a body whose
  first bytes are in them (a byte order mark of UTF-16, or `<?` in
  UTF-16, or `<` in UCS-4). The first bytes of the body, the encoding its
  declaration names and the decoder libxml2 used must be of the same of
  these three kinds; a name libxml2 has no decoder for stays the parse
  error it was. **The document of a refused body is dropped: `XML:/*` is
  empty**, where a rule on it saw the decoded text before, and with
  `SecParseXmlIntoArgs On` the body gives no arguments. A configuration
  must deny on REQBODY_ERROR (rule 200002 of
  `modsecurity.conf-recommended`). Tests:
  `regression/request-body-parser-xml-encoding.json`,
  `xml::encoding::tests` and
  `xml::processor::tests::only_encodings_that_keep_ascii_are_accepted`
  (modsecurity-body),
  `transaction::body::tests::xml::tests::unsupported_encoding`.

- **GHSA-9rc3-6x6f-c8qw, an XML body that libxml2 cannot decode** (not
  here, with a guard added). *C++ up to 3.0.18:* the processor took
  libxml2's `wellFormed` as the answer; an older libxml2 that stops at
  bytes it cannot decode (an unpaired UTF-16 surrogate) reports the error
  and leaves `wellFormed` set, so the body was a well-formed document
  with nothing of the text after those bytes, and no body error. *Here:*
  the engine needs libxml2 2.14, and the 2.15.2 it is tested with clears
  `wellFormed` for such a body: "XML parsing error: XML: Failed to parse
  document." (3.0.19 says of 2.15 that it already failed closed). As
  3.0.19, a body is now well formed only when the last call of the
  parser reports no error as well, and the parser for `XML` has a
  document; no body of the tests reads otherwise for it. Tests:
  `xml::processor::tests::a_body_that_cannot_be_decoded_is_not_well_formed`
  (modsecurity-body).

- **GHSA-9cv2-877h-9hmm, a string that never ends after the JSON value**
  (not here). *C++ up to 3.0.18:* yajl ends the input with a space, which
  an open string after the complete top-level value (`{"a":1}"x`) takes
  as one more of its characters: no error, and no REQBODY_ERROR for a
  body that is not JSON. *Here:* the JSON reader does not read what
  follows the top-level value as JSON: any byte there that is not white
  space is "parse error: trailing garbage". Tests:
  `regression/request-body-parser-json-trailing-string.json` (its 8
  cases passed before), `json::reader::tests::tree_and_errors`
  (modsecurity-body).

- **GHSA-6vc5-6jv2-23c5, a multipart part with `filename*` and no
  `filename`** (here too). *Before, and C++ up to 3.0.18:* `filename*`
  alone made the part a file: `name="q"; filename*=utf-8''x.txt` put the
  content of the part in no argument, and a server that only knows
  `filename` (PHP, python-multipart; RFC 7578 does not allow `filename*`
  in `multipart/form-data`) reads that content as the value of the form
  field `q`, which no rule on `ARGS` had seen. *Now, as 3.0.19:* only a
  `filename` that is not empty makes a part a file. A part with
  `filename*` and without one (no `filename`, or `filename=""`; also an
  empty `filename*`) is a form field: its content is in `ARGS` and
  `ARGS_POST` and counts for `SecRequestBodyNoFilesLimit`, and
  `MULTIPART_INVALID_PART` and `MULTIPART_STRICT_ERROR` are 1 (rule
  200003 answers 400). `MULTIPART_FILENAME` still has the name of
  `filename*`; `FILES`, `FILES_NAMES`, `FILES_SIZES` and the other
  `FILES_*` variables no longer have an entry for such a part. Tests:
  `regression/request-body-parser-multipart-filename-star.json` (8 cases
  failed); `filename_star_alone_does_not_make_a_file` (crate
  `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-2c7f-4p3h-5444 and GHSA-qgrh-jpmm-4gjv, a multipart part with
  both `filename` and `filename*`** (here too). *Before, and C++ up to
  3.0.18:* the name of `filename*` took precedence and was the only one
  in `FILES` and `MULTIPART_FILENAME`: with `filename="shell.php";
  filename*=utf-8''safe.jpg` a rule on file names saw `safe.jpg`, and PHP
  saves `shell.php`. *Now, as 3.0.19:* both names are in `FILES` and
  `MULTIPART_FILENAME` (one entry when they are the same), and when the
  two parameters are not the same, also when one of them is empty,
  `TX:MSC_MULTIPART_FILENAME_MISMATCH` is 1: rule 200005 of
  `modsecurity.conf-recommended` (`TX:/^MSC_/ "!@streq 0"`) denies the
  request. It is not a `MULTIPART_*` flag and not a strict error. .NET's
  `HttpClient` writes a non-ASCII name as an RFC 2047 encoded-word in
  `filename` next to `filename*`, so its uploads set it; such a site adds
  `SecRuleUpdateTargetById 200005 "!TX:MSC_MULTIPART_FILENAME_MISMATCH"`
  (the comment of the recommended configuration says so). With the same
  change of 3.0.19, an empty `filename*` next to a `filename`, and a
  control character (below 0x20, or 0x7F) in either name, set
  `MULTIPART_INVALID_PART` and `MULTIPART_STRICT_ERROR`. Not as C++:
  the entries of a part are `filename*` then `filename` in both
  variables (C++ has `filename` first in `MULTIPART_FILENAME`), and the
  debug log says "filename and filename* differ in part" where the
  parser finds it and "Set TX.MSC_MULTIPART_FILENAME_MISMATCH to 1" where
  the transaction sets the variable. Tests:
  `regression/variable-MULTIPART_FILENAME.json` (14 cases failed),
  `regression/variable-FILES.json` (2);
  `both_file_names_of_a_part_are_reported`,
  `file_names_no_client_sends_are_invalid` (crate `modsecurity-body`,
  `tests/multipart.rs`),
  `transaction::body::tests::multipart::tests::file_names_that_differ_set_a_tx_variable`.

- **GHSA-3f8r-632r-7f7r, the charset of a multipart `filename*`** (here
  too). *Before, and C++ up to 3.0.18:* the charset of
  `filename*=charset'language'name` was kept in
  `MULTIPART_FILENAME_CHARSET` and not looked at: the name was
  percent-decoded and inspected as bytes, whatever the charset. With
  `filename*=utf-7''shell.+AHA-hp` or an EBCDIC name under `IBM037`, the
  rules saw bytes that are not the name the server gives the file, and
  the decision between field and file could differ too. *Now, as
  3.0.19:* the charset must be `utf-8`, `iso-8859-1` or `us-ascii`, in
  any case; under `iso-8859-1` the decoded name must not have the bytes
  0x80 to 0x9F (the Encoding Standard reads that label as windows-1252),
  and under `us-ascii` no byte from 0x80. Otherwise
  `MULTIPART_INVALID_PART` and `MULTIPART_STRICT_ERROR` are 1 (rule
  200003 answers 400). The name is not converted and is still reported.
  Tests: `regression/variable-MULTIPART_FILENAME_CHARSET.json` (15 cases
  failed); `multipart::content_disposition::tests::the_charsets_of_filename_star`,
  `the_charset_of_filename_star_is_checked` (crate `modsecurity-body`,
  `tests/multipart.rs`).

- **GHSA-9mcv-6mfg-5rh7, the language of a multipart `filename*`** (here
  too). *Before, and C++ up to 3.0.18:* the language of
  `filename*=charset'language'name` was everything up to the next single
  quote. In `filename*=UTF-8'; filename="shell.php"; x='notes.txt` the
  "language" is `; filename="shell.php"; x=`: this parser read one
  parameter, a `filename*` with the name `notes.txt`, and a server that
  does not know `filename*` reads `filename="shell.php"`. *Now, as
  3.0.19:* the language is a language tag (ASCII letters, digits and `-`)
  or nothing; with any other byte before its closing quote the header is
  refused with the error -17, whose text is now `filename*: invalid
  language or closing quote not found` (it was `closing quote of language
  not found`), `MULTIPART_INVALID_QUOTING` and `MULTIPART_INVALID_PART`
  are 1 and the body is in error (`REQBODY_ERROR`). Tests:
  `regression/variable-MULTIPART_STRICT_ERROR.json` (7 cases failed);
  `the_language_of_filename_star_is_a_language_tag` (crate
  `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-f2wv-xwh6-49f2, a multipart part that is a multipart body
  itself** (here too). *Before, and C++ up to 3.0.18:* the Content-Type
  of a part was not looked at. A part with `Content-Type:
  multipart/mixed; boundary=inner` and parts of its own was one form
  field or one file here; a server that unpacks nested multipart bodies
  saves the files inside it (`filename="shell.php"`), which no `FILES`
  rule had seen. *Now, as 3.0.19:* every part, field or file, whose
  Content-Type is a multipart media type sets `MULTIPART_INVALID_PART`
  and `MULTIPART_STRICT_ERROR` (rule 200003 answers 400). The media type
  is the word `multipart` in any case, followed by `/`, `;` or the end,
  after any leading bytes up to the space or from 0x80 (control
  characters and Unicode white space, which servers trim). The nested
  body is still not parsed: its content is the value of the field or the
  file, and its headers are in `MULTIPART_PART_HEADERS`. **A saved web
  page (`.mht`, `multipart/related`) uploaded as a file is refused too**;
  a site that takes such uploads needs an exception to rule 200003.
  Tests: `regression/request-body-parser-multipart-nested.json` (27 cases
  failed); `multipart::part::tests::multipart_media_types`,
  `a_part_that_is_a_multipart_body_is_invalid` (crate `modsecurity-body`,
  `tests/multipart.rs`).

- **GHSA-28fm-c3cp-5cjf, a multipart boundary without quotes** (here
  too). *Before, and C++ up to 3.0.18:* every character RFC 2046 allows
  in a boundary was accepted without quotes around it. With
  `boundary=ab,cd` or `boundary='abc'` this parser used the value as
  written, and a server that ends a parameter value at a comma, a blank
  or another separator, or that takes single quotes off, uses another
  boundary: it finds other parts in the body, form fields no rule had
  seen. *Now, as 3.0.19:* a boundary without quotes with any character
  other than a letter, a digit, `+`, `_`, `-` or `.` (that is a space,
  `'`, `(`, `)`, `,`, `/`, `:`, `=` or `?`) sets
  `MULTIPART_INVALID_QUOTING` and `MULTIPART_STRICT_ERROR` (rule 200003
  answers 400); the body is still parsed with the boundary as written.
  In quotes these characters are accepted as before. **Mail libraries
  that write a boundary such as `----=_Part_1_2.3` without quotes
  (JavaMail) are refused by rule 200003 now.** Tests:
  `regression/request-body-parser-multipart-unquoted-boundary.json` (12
  cases failed), two cases of
  `regression/request-body-parser-multipart.json` (their boundaries have
  a blank, so `IQ` is 1 in what they expect);
  `a_boundary_without_quotes_has_plain_characters_only` (crate
  `modsecurity-body`, `tests/multipart.rs`). One case of 3.0.19 in
  `request-body-parser-multipart.json` ("boundary whitespace in C-T -
  after value", `boundary=0000 ` with a blank at the end) is not brought
  in here: it expects the blank to be removed from the header value
  (GHSA-jc9j-wm7g-6mf3), and the case of 3.0.18 is kept in its place
  until then.

- **GHSA-7q3j-r64m-8gqp, a short multipart line that starts with `--`**
  (here too). *Before, and C++ up to 3.0.18:* a line was looked at as a
  boundary only when it was longer than three bytes, so `--` and a line
  feed (also `--x`, `-- `) inside a part was data and nothing was
  noted. A server that ends a part at any line of two dashes reads what
  follows as the headers of another part: a form field no rule had seen,
  with `MULTIPART_UNMATCHED_BOUNDARY` at 0. *Now, as 3.0.19:* every line
  that starts with `--` and is not this body's boundary counts for
  `MULTIPART_UNMATCHED_BOUNDARY`, however short: 2 when it is in a part
  and a boundary follows, 1 before the first boundary or when none
  follows. Such a line is still data and no strict error (an SQL dump has
  `--` lines, a mail signature starts with `-- `); the rule on
  `MULTIPART_UNMATCHED_BOUNDARY` decides (`@eq 1` in the recommended
  configuration lets a file with such lines through, `!@eq 0` does not).
  Tests: `regression/request-body-parser-multipart-short-boundary-line.json`
  (4 cases failed); `a_short_line_of_dashes_looks_like_a_boundary` (crate
  `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-2292-qq94-gv8r, the multipart boundary inside a line** (here
  too). *Before, and C++ up to 3.0.18:* `--` and the boundary inside a
  line were looked for in the first 4,096 bytes of the line only (the
  first piece the parser reads of it), and finding them set
  `MULTIPART_UNMATCHED_BOUNDARY` and nothing else. A file part with a
  line of 4,100 bytes that ends with `--boundary`, followed by the
  headers and the value of a form field, was one file here; a server
  that does not ask for a line break before a boundary reads the form
  field, which no rule had seen, and no variable said so. *Now, as
  3.0.19:* the body is searched whole, so a line of any length is, also
  where it is cut into pieces; `--` and the boundary inside a line (not
  at its start) set `MULTIPART_INVALID_PART` and `MULTIPART_STRICT_ERROR`
  (rule 200003 answers 400) and count for `MULTIPART_UNMATCHED_BOUNDARY`
  as before, in the data of a part, in a part header and before the
  first boundary. **A file that has `--` and the boundary of its own
  request in the middle of a line is refused now**; with the boundaries
  browsers write that does not happen by chance, with a boundary of one
  or two characters it does. A line that starts with `--` and the
  boundary is judged as a boundary line, as before. The search is one
  pass over the body (`memchr::memmem`, from one occurrence to the next)
  where each line had its own; the pieces after the first 4,096 bytes of
  a long line are searched now, which they were not. Tests:
  `regression/request-body-parser-multipart-boundary-in-line.json` (9
  cases failed); `the_boundary_inside_a_line_is_an_invalid_part` (crate
  `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-mm72-hhwm-8428, the syntax of the parameters of a
  Content-Disposition part header** (here too). Servers do not agree on
  where a parameter of the header starts and where its value ends, so a
  header written between two readings is one part for the rules and
  another for the application (a file read as a form field, a field with
  another name). *Before, and C++ up to 3.0.18:* blanks were accepted
  after the `=` of every parameter and before the `=` of `name`
  (`name = "a"`, `filename= "a.txt"`; only blanks before the `=` of
  `filename` and `filename*` refused the header); a value without quotes
  could have any token character; and after a value anything that was
  blanks, a `;` or both was accepted, at the end of the header too.
  *Now, as 3.0.19:*
  - Blanks before or after the `=` of `name`, `filename` or `filename*`
    refuse the header: `REQBODY_ERROR` is 1 and the message is
    `Multipart: Invalid Content-Disposition header (name).` or
    `(filename).`, the latter for `filename*` too. **A request that
    writes `name = "a"` is refused now.**
  - A value of `name` or `filename` without quotes that has `*`, `{` or
    `}` sets `MULTIPART_INVALID_QUOTING` (`'` did already; letters,
    digits and ``!#$%&+-.^_`|~`` need no quotes).
  - A value of `name` without quotes followed by a blank
    (`name=a ; filename="b"`) sets `MULTIPART_INVALID_QUOTING`: a parser
    that reads to the `;` has the name `a `.
  - The last value of `name` or `filename` followed by blanks, a `;` or
    both (`name="a";`, `filename="a.txt" `) sets
    `MULTIPART_INVALID_QUOTING`. (`; ` at the end refuses the header as
    before, for the parameter that is missing after it.)
  - A value of `filename` followed by another parameter and anything but
    `; ` between them (`filename="a.txt";name="a"`, a tab after the `;`,
    a blank before it) sets `MULTIPART_INVALID_QUOTING`. After the value
    of `name`, `;` with or without blanks is accepted as before.

  `MULTIPART_INVALID_QUOTING` makes `MULTIPART_STRICT_ERROR` 1 (rule
  200003 answers 400), and the parts are still read. No browser writes
  any of these; **a client that ends the header with `;`, or writes no
  blank after the `;` that follows a file name, is refused now** by that
  rule. Tests: `regression/request-body-parser-multipart-cd-param-syntax.json`
  (21 cases failed) and `request-body-parser-multipart-cd-param-after-filename.json`
  (8 cases failed); `blanks_around_the_equals_sign_of_a_parameter_refuse_the_header`,
  `a_value_without_quotes_has_plain_characters_only` and
  `what_follows_a_value_is_the_end_or_another_parameter` (crate
  `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-m5gx-rm2g-vhx4, an RFC 2047 encoded-word in the name of a
  multipart part** (here too). *Before, and C++ up to 3.0.18:* the name
  `"=?UTF-8?Q?id?="` in the Content-Disposition header of a part was the
  name of an argument like any other, and no flag was set. A server that
  decodes encoded-words in the header (RFC 2047 does not allow one in a
  quoted string; some do it all the same) has the argument `id`, and a
  rule on `ARGS:id` does not see its value. *Now, as 3.0.19:* an
  encoded-word in a value of `name` in quotes, double or single
  (`=?charset?Q?text?=` or `?B?`, the letter in either case, anywhere in
  the value) sets `MULTIPART_INVALID_QUOTING`, so
  `MULTIPART_STRICT_ERROR` is 1 (rule 200003 answers 400); the debug log
  has `Multipart: Warning: RFC 2047 encoded-word in a quoted
  Content-Disposition name: ...` at level 4. The name is not decoded:
  the argument keeps the name as written. A file name is not looked at
  (.NET writes one that is not ASCII as an encoded-word, in `filename`),
  and without quotes the value ends before the `=`, which refuses the
  header as before. **A form with a field whose name has an
  encoded-word in it is refused now** by that rule. Tests:
  `regression/request-body-parser-multipart-name-encoded-word.json` (11
  cases failed); `encoded_words` (crate `modsecurity-body`,
  `multipart/content_disposition.rs`) and
  `an_encoded_word_in_a_quoted_name_is_invalid_quoting` (`tests/multipart.rs`).

- **GHSA-qgf7-g997-9888, a backslash in the name of a multipart part**
  (here too). *Before, and C++ up to 3.0.18:* in a value of `name` in
  quotes a backslash before the quote or another backslash was an
  escape and any other one was kept (`"a\"b"` is `a"b`, `"i\d"` is
  `i\d`), and no flag was set. Servers do not agree: some unescape every
  backslash, some keep them all, some drop them, and some end the name
  at the escaped quote, so the argument of the application has another
  name than the one the rules see (`ARGS:i\d` here, `id` there). *Now,
  as 3.0.19:* a backslash in a value of `name` in quotes sets
  `MULTIPART_INVALID_QUOTING`, so `MULTIPART_STRICT_ERROR` is 1 (rule
  200003 answers 400); the debug log has `Multipart: Invalid quoting
  detected: backslash in a quoted name` at level 9. The name is read as
  before. A backslash in a file name is accepted as before (old
  browsers send a whole path, `C:\dir\file.txt`). **A form with a field
  whose name has a backslash or a double quote in it** (a browser
  writes the quote as `\"` or `%22`, by its version) **is refused now**
  by that rule when the backslash is written. Tests:
  `regression/request-body-parser-multipart-name-backslash.json` (4
  cases failed); `a_backslash_in_a_quoted_name_is_invalid_quoting`
  (crate `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-fh6q-524m-g494, a CR alone in a multipart part header** (here
  too). *Before, and C++ up to 3.0.18:* a part header line ends at its
  LF, and a CR inside it was a byte of the header value like any other:
  `Content-Disposition: form-data; name="a"<CR>X: ; filename="a.php"`
  was the form field `a`, with no flag set. A server that ends a header
  line at a CR alone reads two headers there, or a file. *Now, as
  3.0.19:* a CR in a part header line that is not the one of the CRLF
  that ends the line (in a value, in a folded line, before the CRLF:
  `<CR><CR><LF>`) sets `MULTIPART_INVALID_PART`, so
  `MULTIPART_STRICT_ERROR` is 1 (rule 200003 answers 400); the debug log
  has `Multipart: Warning: CR not followed by LF in a part header line.`
  at level 4. The part is read as before. Lines that end with CRLF or
  with LF alone are not concerned. No client writes such a header; a
  request that has one is refused now by that rule. Each header line is
  gone over once more, for the CR. Tests:
  `regression/variable-MULTIPART_INVALID_PART.json` (3 cases failed);
  `a_cr_alone_in_a_part_header_line_is_an_invalid_part` (crate
  `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-vf75-9r8x-6pq3, `FILES_TMPNAMES` is keyed by the name of the form
  field** (here too). *Before, and C++ up to 3.0.18:* each entry of
  `FILES_TMPNAMES` had the path of the temporary file as its key and as
  its value, where every other `FILES*` variable has the name of the
  part as its key. A selector or an exclusion by field name did nothing:
  `FILES_TMPNAMES:avatar` never matched, so a rule that inspects the
  upload of one field (`@inspectFile`) never ran, and
  `!FILES_TMPNAMES:avatar` or `ctl:ruleRemoveTargetById=1;FILES_TMPNAMES:avatar`
  excluded nothing. *Now, as 3.0.19:* the key is the name of the part
  (`FILES_TMPNAMES:avatar` is the temporary file of the field `avatar`,
  compared in any case, as `FILES_NAMES:avatar` is its name); the value
  is the path, as before, and the variable without a selector has every
  file, as before. Rule messages name the entry
  `FILES_TMPNAMES:avatar` where they had `FILES_TMPNAMES:/tmp/...`.
  **A selector by the path of the temporary file
  (`FILES_TMPNAMES:/^\/tmp\//`) matches no entry now**: no rule can know
  that path beforehand, and the path is the value. Tests:
  `regression/request-body-parser-multipart-files-tmpnames.json` (7
  cases failed); the tests of the saved files (crate `modsecurity`,
  `transaction/body/tests/multipart.rs`) and
  `an_origin_is_where_the_value_is` (crate `modsecurity-body`) read the
  entry by the name of the part.

- **GHSA-44gg-v9jw-j7ch, the form fields of a multipart body count
  against `SecArgumentsLimit`** (here too). *Before, and C++ up to
  3.0.18:* the multipart parser put each form field in `ARGS` and
  `ARGS_POST` itself, past the limit of arguments and past
  `ARGS_COMBINED_SIZE`: a multipart body gave as many arguments as it
  had fields, whatever `SecArgumentsLimit` says (a body of 1 MiB can
  have 20,000 of them, each for every rule on `ARGS` to go over), and
  `ARGS_COMBINED_SIZE` did not have them, so a rule that limits the size
  of the arguments (CRS 920390) did not see a multipart body. *Now, as
  3.0.19:* a form field is an argument like those of the query string
  and of a URL-encoded body:
  - `SecArgumentsLimit` counts it, with the arguments the request has
    already (those of the query string come first). **A field over the
    limit is in no `ARGS` and no `ARGS_POST`**; the fields after it are
    tried too, and the debug log has `Skipping request argument, over
    limit (N)` for each. Files are not arguments and take no place.
  - When a field was left out, the rules did not see it, so the body is
    in error: `REQBODY_ERROR` and `REQBODY_PROCESSOR_ERROR` are 1, and
    `REQBODY_ERROR_MSG` and `REQBODY_PROCESSOR_ERROR_MSG` are
    `SecArgumentsLimit exceeded` (the message of ModSecurity 2); rule
    200002 of `modsecurity.conf-recommended` answers 400. An error the
    body has already (of the parser, or of `SecRequestBodyNoFilesLimit`)
    keeps its message. The arguments of a query string or of a
    URL-encoded body over the limit set no error, as before; neither
    does a multipart body of files only when the query string is over
    the limit.
  - `ARGS_COMBINED_SIZE` has the name and the value of each form field
    (not the files). **A multipart form with large fields is refused
    now by a rule that limits that size.**

  Without `SecArgumentsLimit` nothing is left out. The origins of the
  entries of `ARGS` and `ARGS_POST` are the same as before. Upstream's
  test file for it, `request-body-parser-multipart-arguments-limit.json`,
  is not in the regression suite: one of its 16 cases reads
  `ARGS_COMBINED_SIZE` in the debug log as `22.000000`, where this
  engine has `22` (see "Two sizes are whole numbers" above); the other
  15 pass. Tests: `form_fields_count_against_the_arguments_limit` and
  `form_fields_count_in_the_combined_size_of_the_arguments` (crate
  `modsecurity`, `transaction/body/tests/multipart.rs`), which have
  the cases of that file.

- **GHSA-rhcj-369w-cjx7, the part names of `MULTIPART_PART_HEADERS` count
  against `SecRequestBodyNoFilesLimit`** (here too). Each entry of
  `MULTIPART_PART_HEADERS` is a header line of a part under the name of
  that part, so the variable has a copy of the name for every line,
  where the body has the name once. *Before, and C++ up to 3.0.18:*
  nothing counted the copies: a part with a name of 4,000 bytes and
  header lines of 4 bytes each made the variable a thousand times the
  size of what the body spent on it, a body of 1 MiB several hundred MiB
  of memory, under any `SecRequestBodyNoFilesLimit`. *Now, as 3.0.19:*
  the name is counted for each header line that is added.
  - With `SecRequestBodyNoFilesLimit`: in the size of the body without
    its files, next to the header lines and the form fields. From the
    line whose name takes the size over the limit, no header line is
    added (of that part and of the parts after it), and the body is over
    the limit: `REQBODY_ERROR` is 1 with `Request body excluding files
    is bigger than the maximum expected.`, and `INBOUND_DATA_ERROR` is 1,
    as for any body over it. **A form whose size is just under the limit
    is over it now**: each header line of a part counts the name of the
    part once more (a part of a form field has one header line, and a
    file two).
  - Without it: the names have a limit of their own, 1 MiB
    (`multipart::PART_HEADER_NAMES_LIMIT`); nothing else is limited, as
    before. Over it, no more header lines are added and the body is in
    error with the same message and variables.

  The debug log has `Multipart: MULTIPART_PART_HEADERS reached [the
  default ]SecRequestBodyNoFilesLimit (N), remaining part header lines
  are not stored.` at level 4. The parts themselves are read as before
  (form fields and files are all given); **the header lines that are not
  added are not seen by a rule on `MULTIPART_PART_HEADERS`**, in a body
  that is in error. The parser takes its settings as
  `multipart::Settings` (the uploads and the limit). Tests:
  `regression/variable-MULTIPART_PART_HEADERS-limit.json` (8 cases
  failed);
  `the_part_names_of_the_header_lines_count_in_the_body_without_files`
  and `the_part_names_of_the_header_lines_have_a_limit_of_their_own`
  (crate `modsecurity-body`, `tests/multipart.rs`).

- **GHSA-5xf6-vj93-f8mr, a parameter of Content-Disposition given again
  after an empty one** (not here). *C++ up to 3.0.18:* a second `name`,
  `filename` or `filename*` was found by looking whether the first one
  had a value, so `filename=""; filename="x.php"` was accepted with the
  second value: a file for the rules, and a form field for a server
  that takes the first. *Here:* refused since 2026-12-15 (see
  "Multipart: a parameter of Content-Disposition given twice is refused
  also when the first one is empty" above), with
  `MULTIPART_DUPLICATE_PART_HEADER`, `MULTIPART_STRICT_ERROR` and
  `REQBODY_ERROR`, which is what 3.0.19 does. Nothing changed. Tests:
  `regression/variable-MULTIPART_FILENAME-duplicate.json`, upstream's
  cases for it, which passed as they were;
  `a_parameter_given_twice_is_refused_also_after_an_empty_one` (crate
  `modsecurity-body`, `tests/multipart.rs`).

## Additions (not in C++)

Directives, variables, operators and transformations that the C++ library does not have.

- **A configuration written in JSON** (new, not in C++; 2026-12-22): a
  file whose name ends in `.json` (in any case) holds a configuration as a
  JSON document: the list of its directives, each with the parts its
  SecLang directive has. A text in it is a JSON string and is taken as it
  is: nothing in it is a quote, an escape or a macro. It is loaded
  wherever a configuration file is (`Include`, `msc_rules_add_file`, the
  nginx `modsecurity_rules_file`), and `RulesBuilder::load_json` loads a
  document from memory. C++ reads such a file as SecLang, as this engine
  did, so a SecLang configuration in a file named `*.json` must be
  renamed. The reason: a program that writes a configuration had to escape
  what a person typed, and SecLang cannot hold every text (`@streq
  C:\dir\` does not load, `@streq %{name}` loads and never matches). See
  `docs/json-configuration.md`. Tests:
  `crates/modsecurity/tests/json_configuration.rs`, and
  `parser::tests::json::json_builds_what_seclang_builds` (the directives
  of CRS and of the regression tests build the same from JSON).
- **`t:lua:script.lua`** (new, not in C++): a rule can name a Lua script as
  a transformation; `main(value)` returns the new value. C++ refuses the
  action ("Expecting an action"). See `docs/lua-transformation.md`.
- **`t:sha256`** (new, not in C++; 2026-12-15): the SHA-256 digest of the
  value, as its 32 bytes, as `t:md5` and `t:sha1` give theirs:
  `t:sha256,t:hexEncode` is the digest in hexadecimal. The name is read
  in any case. C++ refuses the action, so a rule file that uses it loads
  here only. Tests: `digest::tests::sha256_gives_the_bytes_of_the_digest`
  (crate `modsecurity-transformations`; the vectors of FIPS 180-4) and
  `actions::transformation::tests::sha256_in_a_rule`.
- **Audit log encryption: `SecAuditLogEncryptionKey`,
  `SecAuditLogEncryptedParts`, `SecAuditLogEncryptionCipher`** (new; C++
  refuses the directives): parts of the JSON audit log entry are
  encrypted to a public key (HPKE). With part H encrypted the rule
  messages of the audit log, the error log and the log of an intervention
  show `[encrypted]` for the match message, the reference, `logdata` and
  the macro values of `msg`; with part B, the Concurrent index line masks
  the referer, user agent, user and query string. A part to encrypt is
  never written in clear. Nothing changes without the directives.
  `SecAuditLogEncryptionCipher` takes one of the cipher names in every
  build: another value is "Invalid value for
  SecAuditLogEncryptionCipher: ...", and a build without the
  `audit-log-encryption` feature refuses a valid one as not compiled in
  (until 2026-12-15 such a build refused any text that way). See
  `docs/audit-log-encryption.md`. Regression tests:
  `audit_log::encrypted_entry_tests`, `audit_log::encryption::tests`,
  `tests/audit_log_decrypt.rs`,
  `parser::tests::audit_log_encryption_without_the_feature`,
  `parser::tests::an_unknown_cipher_is_an_invalid_value`.
- **Scores can be removed: `SecRemoveScoreById`, `SecRemoveScoreByTag`,
  `ctl:removeScoreById`** (new, not in C++; as in the ModSecurity fork
  `secunity/ModSecurity`, branch `FlowSec/master`, whose regression tests
  `config-remove-score.json`, `config-remove-score-auditlog.json` and
  `action-ctl-remove-score-by-id.json` are in the suite). A rule they name
  matches and logs as before, but its `setvar`s that set a score do not
  run: those whose key, as written without its macros, has `score` in it,
  in any case (`tx.inbound_anomaly_score_pl1`, `tx.xss_score`). Its other
  `setvar`s run. With OWASP CRS, whose rules block by the sum of their
  scores, this keeps a rule in the logs without letting it block. A chain
  is named by its first rule (its id and tags), whichever rule of it sets
  the score; the `setvar`s of `SecDefaultAction` and
  `SecRuleUpdateActionById` count. `SecRemoveScoreById` takes ids and
  ranges as `SecRuleRemoveById` does, `SecRemoveScoreByTag` a tag compared
  as written (as `SecRuleRemoveByTag` here; the fork compares the tag
  expanded, which differs only for a tag with macros), and
  `ctl:removeScoreById` ids and ranges separated by `;`, for the rules
  after it in the transaction. The JSON audit log has, after `messages`
  (part H), `"score_removals":[...]`: the ids of the rules whose scores
  were removed, as strings, in order; `[]` when none was, in every entry,
  as the fork writes it. The debug log (level 9) says "Skipping score
  setvar `KEY' due to SecRemoveScore directive.". These directives weaken
  detection on purpose and only for the rules a configuration names;
  added with the owner's approval. Regression tests:
  `rules_set::score_removal_tests`,
  `rules_set::plan::folding_tests::the_folded_steps_of_a_phase`.
- **Requests can be validated against an OpenAPI document:
  `SecOpenApiSpec <file>`** (new, not in C++). The engine finds the
  operation of each request in an OpenAPI 3.0 or 3.1 document and
  validates its parameters before phase 1 and its body before phase 2;
  it blocks nothing by itself, and rules decide with the variables
  `OPENAPI_UNMATCHED`, `OPENAPI_OPERATION`, `OPENAPI_ERROR`,
  `OPENAPI_ERROR_MSG` and `OPENAPI_VIOLATIONS` (`rules/openapi.conf`, ids
  200100-200199). Without the directive nothing changes; without the
  `openapi` feature (on by default) the directive is refused. See
  `docs/openapi.md`. Regression tests: `openapi::transaction_tests`,
  `regression/config-openapi.json`,
  `parser::tests::openapi_spec_without_the_feature`.
- **`@geoLookup` also reads a database of autonomous systems:
  `SecAsnLookupDb <file>`** (new, not in C++). The directive opens a
  MaxMind database of autonomous systems (GeoLite2-ASN, GeoIP2-ISP, or one
  in their format; a path relative to the configuration file), once per
  rule set, shared with the rule sets merged from it; a file that does not
  open is a configuration error. `@geoLookup` looks the address up in the
  database of `SecGeoLookupDb` and in this one, and matches when either
  knows it. From any of the two, it sets `GEO:ASN` (the number, in
  decimal) and `GEO:ASN_ORG` (the organization) when the record has them,
  besides the entries it set before. With `SecAsnLookupDb` alone,
  `@geoLookup` no longer says "Database is not open". Without the
  `maxmind` feature the directive is refused. *Why:* the autonomous system
  tells a datacenter or a hosting provider from a home or mobile network,
  which bot defense needs; the GeoIP databases do not have it. Regression
  tests: `parser::settings::asn_lookup_db_tests`,
  `geo_lookup::tests::the_asn_database` (modsecurity-operators), with
  MaxMind's test database `test/test-cases/data/GeoLite2-ASN-Test.mmdb`
  (Apache-2.0 or MIT, from github.com/maxmind/MaxMind-DB).
- **A JavaScript challenge: `CHALLENGE_TOKEN`, `@verifyChallenge`,
  `SecChallengeKey`, `SecChallengeLifetime`, `SecChallengeDifficulty`**
  (new, not in C++). `CHALLENGE_TOKEN` is a token for the client of the
  transaction (its address, an IPv6 address by its /64, and its
  `User-Agent`, under an HMAC-SHA256 cut to 128 bits); a browser sends it
  back in a cookie with a proof of work, and `@verifyChallenge` checks
  it. Nothing is stored on the server. Without `SecChallengeKey` the
  process makes a random key once (shared by the nginx workers, kept
  across reloads). See `docs/challenge.md`. Regression tests:
  `challenge::tests`.
- **The `challenge` action** (new, not in C++). A disruptive action for
  phases 1 and 2 (refused in a later phase, also in a `SecDefaultAction`):
  a client whose cookie `msc_pass` verifies as for `@verifyChallenge` goes
  on, and its rule's message is not logged (in `DetectionOnly` too); a
  page load (`GET` or `HEAD` with `Sec-Fetch-Mode: navigate` or an
  `Accept` with `text/html`) is answered 403 with a new token in
  `TX:challenge`; anything else is denied as by `deny`, or goes on when
  `TX:challenge_other_requests` is `pass`. `rules/challenge.conf` uses it
  (rule 200301 is gone: the action checks the cookie). Regression tests:
  `challenge::tests::the_challenge_action` and the tests after it.
  `challenge:pow` and `challenge:interactive` ask for a level: a solved
  proof of work passes `pow`, a challenge provider's pass both; without a
  level, `interactive` where the connector offers a provider
  (`Transaction::offer_interactive_challenge`), else `pow`. The level asked
  is in `TX:challenge_level`. With a provider, a solved proof of work no
  longer lets a client through `challenge.conf`'s rules, which it did when
  `@verifyChallenge` took any cookie. Regression tests:
  `challenge::tests::the_levels_of_a_challenge` and the two after it.

## Verification

What is run for a change is in `CLAUDE.md` ("Verification"). `cargo
test` runs the two suites of the original ModSecurity
(`crates/modsecurity/tests/suites.rs`): the regression suite passes
whole (a case that needs a feature the build does not have is skipped),
and the unit suite fails, as the C++ library does, the 11 cases of
`phpArgsNames.json` (a transformation libmodsecurity does not have),
which the runner expects. `test/differential/run.sh` compares the
outputs, the debug log and the audit logs with those of the C++ library
on CRS traffic. During the port, the transformations, the operators, the
parser (the regression rule sets, CRS and mutated configurations), the
audit log writers, LMDB, the Lua callbacks and the body processors were
also compared with the C++ code on generated inputs.

## Known gaps

- Legacy GeoIP (libGeoIP, `WITH_GEOIP`) is not supported — only MaxMind, as in
  the reference build used for comparison.
- The C++ class API is not available to C++ connectors; they must use the C
  API (which is complete: every `msc_*` function is exported, and the shared
  library has the C++ library's SONAME, `libmodsecurity.so.3`).
