# A configuration written in JSON

A program that writes a configuration (a rule editor, a script, an API)
can write it as JSON instead of SecLang. The document is a list of
directives, the same ones a SecLang file has, each with the same parts
under the same names. What changes is how a text is written.

In SecLang, a text sits inside quotes, and some characters in it mean
something: `"` ends it, `\"` is a quote, `%{...}` is a variable. A program
that builds the line from what a person typed has to escape all of that,
and some texts cannot be written at all: one that ends with a backslash,
for example, or the literal text `%{name}`.

In JSON, the string **is** the text. The engine reads nothing into it. The
only escaping is JSON's own, which every JSON library does:

```json
{
  "directives": [
    {"directive": "SecRuleEngine", "value": "On"},
    {"directive": "SecResponseBodyAccess", "value": "On"},
    {
      "directive": "SecRule",
      "variables": [{"name": "RESPONSE_BODY"}],
      "operator": {"name": "contains", "value": "this is a \"quote\""},
      "actions": [
        {"name": "id", "value": 1001},
        {"name": "phase", "value": 4},
        {"name": "deny"},
        {"name": "status", "value": 403},
        {"name": "msg", "value": "The response has a \"quote\""}
      ]
    },
    {
      "directive": "SecRuleUpdateTargetById",
      "value": 942100,
      "variables": [{"name": "ARGS", "key": "comment \"text\"", "exclude": true}]
    }
  ]
}
```

In SecLang, this is:

```
SecRuleEngine On
SecResponseBodyAccess On
SecRule RESPONSE_BODY "@contains this is a \"quote\"" \
    "id:1001,phase:4,deny,status:403,msg:'The response has a \"quote\"'"
```

and a fourth directive that SecLang cannot write, because the name of the
argument has quotes in it. Once loaded, a directive does the same whichever
way it was written: the same rules, the same evaluation, the same logs.

## Loading

A file whose name ends in `.json` is read as a configuration in JSON
wherever a configuration file is loaded:

- `modsecurity_rules_file /etc/modsecurity/main.json;` in nginx;
- `Include /etc/modsecurity/custom.json` in a SecLang configuration (also
  through a pattern, `Include rules/*.json`);
- `msc_rules_add_file` of the C API, `RulesBuilder::load_file` of the
  Rust API.

The Rust API also loads a document from memory:
`RulesBuilder::load_json(bytes, reference)`.

The two ways mix. A JSON document includes SecLang files, such as OWASP
CRS, with the `Include` directive, and a SecLang file includes JSON
documents. Each directive applies to everything loaded, whichever file it
is in.

A configuration given inline (`modsecurity_rules`, `msc_rules_add`) or
downloaded (`SecRemoteRules`) is SecLang.

## The document

```
{"directives": [DIRECTIVE, ...]}
```

The directives are applied in order, as the lines of a SecLang file are.
A field that is not listed here is an error, so a misspelled name is not
ignored.

Every directive has a `directive`, its SecLang name (`SecRule`,
`SecRuleEngine`, `Include`, ...). Its other fields are the parts the
directive has:

| Directive | Fields |
|---|---|
| `SecRule` | `variables`, `operator`, `actions`, `chain`: see [A rule](#a-rule) |
| `SecAction` | `actions`: a list of [actions](#an-action) |
| `SecDefaultAction` | `actions` |
| `SecRuleUpdateTargetById`, `SecRuleUpdateTargetByTag`, `SecRuleUpdateTargetByMsg` | `value`: the id, the tag or the message of the rules. `variables`: a list of [variables](#a-variable) to add, or with `exclude` to stop inspecting |
| `SecRuleUpdateActionById` | `value`: the id of the rule. `actions` |
| `SecRuleScript` | `value`: the path of the script. `actions` |
| Every other directive | `value`: see [A setting](#a-setting) |

### A setting

Every directive that SecLang writes as a name and a value has that value
as `value`, without quotes around it:

```json
{"directive": "SecRequestBodyLimit", "value": 13107200}
{"directive": "SecAuditLog", "value": "/var/log/modsec audit.log"}
{"directive": "SecRuleRemoveById", "value": "942100 942200-942299"}
{"directive": "SecRuleRemoveByMsg", "value": "A message with \"quotes\""}
{"directive": "SecMarker", "value": "END-OF-CHECKS"}
{"directive": "Include", "value": "/etc/modsecurity/crs/rules/*.conf"}
{"directive": "SecResponseBodyMimeTypesClear"}
```

A whole number may be written as a number. A directive that takes several
things on its line takes them in the one string, as SecLang writes them:
the ids of `SecRuleRemoveById`, the key and the URL of `SecRemoteRules`.
A path in `Include` that is not absolute is looked for from the directory
of the JSON file.

### A rule

| Field | |
|---|---|
| `variables` | What the rule inspects: a list of [variables](#a-variable). |
| `operator` | How it is inspected: an [operator](#an-operator). |
| `actions` | A list of [actions](#an-action). |
| `chain` | The rule that continues this one: see [Chained rules](#chained-rules). |

A rule needs an `id` action, as in SecLang.

### Chained rules

In SecLang, a rule with the `chain` action is continued by the rule after
it, and the first rule's actions run only when every rule of the chain
matches. In JSON, the rule that continues a rule is its `chain`. A rule
that is continued again has a `chain` of its own, where SecLang writes
the `chain` action again. There is no `chain` action, and a chain cannot
be left open.

```json
{
  "directive": "SecRule",
  "variables": [{"name": "REQUEST_METHOD"}],
  "operator": {"name": "streq", "value": "POST"},
  "actions": [
    {"name": "id", "value": 1002},
    {"name": "phase", "value": 2},
    {"name": "deny"},
    {"name": "msg", "value": "A login from outside the office"}
  ],
  "chain": {
    "variables": [{"name": "REQUEST_URI"}],
    "operator": {"name": "beginsWith", "value": "/login"},
    "chain": {
      "variables": [{"name": "REMOTE_ADDR"}],
      "operator": {"name": "ipMatch", "value": "10.0.0.0/8", "negated": true},
      "actions": [{"name": "t", "value": "none"}]
    }
  }
}
```

is

```
SecRule REQUEST_METHOD "@streq POST" "id:1002,phase:2,deny,msg:'A login from outside the office',chain"
    SecRule REQUEST_URI "@beginsWith /login" "chain"
    SecRule REMOTE_ADDR "!@ipMatch 10.0.0.0/8" "t:none"
```

A rule of a chain has `variables` and an `operator`, no `directive`, and
may have `actions` of its own: transformations, `setvar`, `capture` and
the like. As in SecLang, the `id`, the phase and the disruptive action
(`deny`, `block`, ...) are the first rule's.

### A variable

| Field | |
|---|---|
| `name` | The name of the variable or collection: `ARGS`, `REQUEST_HEADERS`, `RESPONSE_BODY`, `TX`, ... |
| `key` | One entry of a collection: `{"name": "ARGS", "key": "user"}` is `ARGS:user`. |
| `regex` | The entries whose name matches: `{"name": "ARGS", "regex": "^id_"}` is `ARGS:/^id_/`. |
| `exclude` | `true`: not this one. `{"name": "ARGS", "key": "comment", "exclude": true}` is `!ARGS:comment`. |
| `count` | `true`: how many there are, not their values. `{"name": "ARGS", "count": true}` is `&ARGS`. |

Only `name` is required. `key` and `regex` exclude each other, and so do
`exclude` and `count`.

### An operator

| Field | |
|---|---|
| `name` | The operator without its `@`: `contains`, `streq`, `rx`, `detectSQLi`, ... |
| `value` | Its parameter, a [text](#a-text). Left out for an operator without one (`detectSQLi`). |
| `negated` | `true`: the rule matches when the operator does not (`!@contains`). |

The value is the parameter as the operator takes it. For `contains`,
`streq`, `beginsWith`, `endsWith` and `within` that is the text to
compare with, as it is. For `rx` it is a regular expression, so a text to
be found literally there needs the escaping of regular expressions;
prefer `contains` for a literal text. `pm` takes its words separated by
spaces, `ipMatch` its addresses separated by commas, as in SecLang.

### An action

| Field | |
|---|---|
| `name` | The name of the action, as in SecLang: `id`, `phase`, `deny`, `status`, `msg`, `tag`, `severity`, `t`, `ctl`, `setvar`, ... |
| `value` | What SecLang writes after the `:`, without quotes around it. Left out for an action without a value (`deny`, `log`, `capture`). |

`{"name": "t", "value": "lowercase"}` is `t:lowercase`,
`{"name": "ctl", "value": "ruleEngine=Off"}` is `ctl:ruleEngine=Off`,
`{"name": "ver", "value": "OWASP_CRS/4.8.0"}` is `ver:'OWASP_CRS/4.8.0'`.
A whole number may be written as a number: `{"name": "status", "value": 403}`.

The value of `msg`, `logdata`, `tag`, `redirect`, `setenv`, `setsid`,
`setuid`, `setrsc` and `expirevar` is a [text](#a-text), which may hold
variables.

Two actions have fields of their own:

- **`setvar`**: `collection` (`tx`, `ip`, `session`, ...), `key` (a text)
  and optionally `op` and `value` (a text).

  | JSON | SecLang |
  |---|---|
  | `{"name": "setvar", "collection": "tx", "key": "seen"}` | `setvar:tx.seen` (sets it to 1) |
  | `{..., "key": "score", "value": 5}` | `setvar:tx.score=5` |
  | `{..., "key": "score", "op": "add", "value": 5}` | `setvar:tx.score=+5` |
  | `{..., "key": "score", "op": "subtract", "value": 5}` | `setvar:tx.score=-5` |
  | `{..., "key": "seen", "op": "unset"}` | `setvar:!tx.seen` |

- **`initcol`**: `collection` (`ip`, `global` or `resource`) and `value`
  (a text): `{"name": "initcol", "collection": "ip", "value": [{"name": "REMOTE_ADDR"}]}`
  is `initcol:ip=%{REMOTE_ADDR}`.

### A text

A text is a JSON string. Every character of it is part of the text.

Where SecLang would use a macro (`%{TX.score}`), the text is a list
instead: strings, and [variables](#a-variable) whose value takes their
place when the rule runs.

```json
{"name": "msg", "value": ["Score ", {"name": "TX", "key": "score"}, " for ", {"name": "REMOTE_ADDR"}]}
```

is `msg:'Score %{TX.score} for %{REMOTE_ADDR}'`. In a string, `%{TX.score}`
is those eleven characters and no variable.

## Errors

A document that cannot be loaded is refused as a SecLang configuration
is, with a message that says where:

```
Rules error. File: /etc/modsecurity/custom.json. Line: 12. Column: 5. directives[3]: actions[1]: Expecting an action, got: denny
```

The line and the column are where the directive starts in the file. The
message names the directive (counted from 0, for a program that wrote the
list) and the part of it. For an error of JSON itself, or a field that
does not exist, they are where the reader stopped.

## What JSON does not hold

- **Bytes that are not text.** A JSON string is Unicode, so a directive
  cannot hold a byte that is not UTF-8 as itself. `rx` can match one
  (`\xff`). A SecLang file can hold any byte.
- The value of `ctl`, of `pm` and of the other operators and actions that
  read their value in a form of their own (lists, ranges) is in that form,
  as in SecLang.
