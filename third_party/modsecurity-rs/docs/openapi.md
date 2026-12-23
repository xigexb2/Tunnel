# Validating requests against an OpenAPI document

`SecOpenApiSpec` gives the engine an OpenAPI document of the application,
and the engine checks every request against it: the path and the method,
the path, query, header and cookie parameters, the `Content-Type` and the
body. The engine reports what it finds in variables, and rules decide what
to do with it. `rules/openapi.conf` has rules that deny a request the
document does not allow.

This is a positive security model: the CRS looks for known attacks,
the document says what a valid request is, and the two work together.

## Quick start

```apache
SecRuleEngine On
SecRequestBodyAccess On
SecOpenApiSpec /etc/api/openapi.yaml
Include /etc/nginx/modsecurity/openapi.conf
```

With nginx, in a `server` or `location` (the container image has the
rules file at `/etc/nginx/modsecurity/openapi.conf`):

```nginx
location /api/ {
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecOpenApiSpec /etc/api/openapi.yaml
        Include /etc/nginx/modsecurity/openapi.conf
    ';
    proxy_pass http://api;
}
```

A request then gets:

| request | status | rule |
|---|---|---|
| a path the document does not have | 404 | 200101 |
| a method the path does not have | 405 | 200102 |
| a path, query, header or cookie parameter that does not conform (wrong type, missing, out of range, ...) | 400 | 200110 |
| a body without a `Content-Type`, or with one the operation does not take | 415 | 200120 |
| a body over `SecRequestBodyLimit` with `SecRequestBodyLimitAction ProcessPartial` | 413 | 200121 |
| a body that does not conform to its schema | 400 | 200122 |

Each denial is logged with what was wrong, for example:

```
ModSecurity: Access denied with code 400 (phase 1). ... [id "200110"]
[msg "OpenAPI: a parameter of the request does not conform to the document"]
[data "OPENAPI_VIOLATIONS:query:limit=invalid_type:expected:integer: Invalid value for query parameter 'limit': \"many\" is not of type \"integer\""]
[tag "openapi"] ...
```

To watch before blocking, run with `SecRuleEngine DetectionOnly`: the same
rules log what they would have denied.

## The directive

`SecOpenApiSpec <file>` reads an OpenAPI 3.0 or 3.1 document: JSON when
the file name ends in `.json`, YAML otherwise. A relative path is relative
to the configuration file. The document is compiled once, when the rules
load, and every transaction uses the compiled form. A document that cannot
be read or compiled is a configuration error, so nginx does not start with
a broken document.

There is one document per rule set. In nginx, a `location` with its own
`SecOpenApiSpec` uses its own document; one without uses the document of
the enclosing block.

References (`$ref`) resolve inside the document only: the engine never
fetches a schema from the network or from another file.

The directive needs the `openapi` feature, which is on by default. A build
without it refuses the directive: "This version of ModSecurity was not
compiled with OpenAPI support."

## What is validated, and when

Before the rules of phase 1, the engine finds the operation of the request
from its method and its path. The path is taken as sent: a `%2F` does not
separate path segments. It then validates the path, query, header and
cookie parameters of that operation.

Before the rules of phase 2, when `SecRequestBodyAccess` is `On`, the
engine validates the request's `Content-Type` and its body against the
operation's `requestBody`: JSON, `application/x-www-form-urlencoded` and
XML bodies against their schemas. The body is validated from the bytes of
the request, whichever body processor parsed it for the rules. A body cut
at `SecRequestBodyLimit` (with `ProcessPartial`) is not validated: it is a
`body_size` violation, so it cannot slip through unchecked.

When no operation matches, nothing is validated: the request is only
reported as unmatched.

What the validator does not check:

- Bodies other than JSON, `application/x-www-form-urlencoded` and XML
  (`multipart/form-data`, `text/plain`, binary types): only their
  `Content-Type` and, when the body is `required`, its presence.
- Parameters the operation does not declare: an extra query parameter,
  header or cookie is let through.
- `discriminator`: the `oneOf` or `anyOf` it belongs to is validated in
  full, so a value must still match its branches, but the discriminating
  property is not checked against `mapping`.
- `security`: whether the request carries the credentials a security
  requirement names is for the backend or for other rules.
- Header parameters named `Accept`, `Content-Type` or `Authorization`,
  which OpenAPI says to ignore (the `Content-Type` is checked against the
  `requestBody` instead).
- Responses.

How a request is matched to an operation:

- Each segment of the path is percent-decoded on its own, after the path
  is split at `/`, so `%2F` stays in its segment.
- A trailing `/` is ignored: `/users/` is the operation of `/users`.
- A HEAD request is validated against the GET operation of its path when
  the document declares no HEAD.
- The validator sees the whole request target and refuses a `#` (see
  below). The rule variables are unchanged: `REQUEST_URI`, `QUERY_STRING`
  and `ARGS_GET` end at a `#`, and `REQUEST_URI_RAW` keeps it.

## How the document is read

The validator follows the OpenAPI Specification
([3.0.4](https://spec.openapis.org/oas/v3.0.4.html),
[3.1.1](https://spec.openapis.org/oas/v3.1.1.html)). Where the
specification leaves a reading open, the validator checks every reading a
backend could make, or refuses the request:

- `nullable: true` (3.0) adds `null` to the schema's `type` and to nothing
  else: an `enum` that does not list `null` refuses it, and without a
  `type` the keyword has no effect.
- `format` is checked for the formats of the 3.0.4 table that constrain a
  value: `int32` and `int64` (the range of a signed 32 or 64 bit
  integer), `byte` (base64), `date` and `date-time` (RFC 3339). Other
  formats (`float`, `double`, `binary`, `password`, `email`, `uuid`, ...)
  are annotations, which the specification allows. A violation is
  `constraint_violation:format_violation:<format>`.
- `servers`: the paths are served under the path of each server URL; a
  URL with no path (or no `servers`) serves at the root, and a relative
  URL is taken from the root. A variable takes its `default` and each
  value of its `enum`. The `servers` of a Path Item replace the
  document's, and those of an operation replace both.
- A request path with a dot segment (`/files/../admin`, also written
  `%2e%2e`), an empty segment (`//`; a trailing `/` is ignored) or a `#`,
  and a query string with a `#`, are refused
  (`invalid_encoding:dot_segment`, `empty_segment`, `fragment`), also when
  `tx.openapi_block_unmatched` lets unmatched requests through: backends
  that resolve dot segments or merge slashes serve another path than the
  one the document's templates would match.
- A path template may have several parameters in a segment
  (`/files/{name}.{ext}`). A concrete path wins over templates; a request
  path that two templates match, or that splits more than one way
  (`/files/a.b.c`), is refused (`invalid_encoding:ambiguous_path`).
- The text of a parameter is never `null`: an empty value or the word
  `null` is a string.
- A value whose schema has no `type` is a string, or a number or a boolean
  when it is written as one; it is never parsed as a JSON object or array.
- `explode` defaults to `true` for the `form` style (query and cookie
  parameters) and to `false` for the others. An exploded array takes one
  item per key (`?id=1&id=2`), and refuses a comma in an item, since a
  client that sends comma lists cannot be told from one that sends an
  item per key. Cookies are decoded as the query string is: an exploded
  array takes one item per cookie of its name, and an exploded object
  takes its properties from cookies of their names.
- A query parameter with `allowEmptyValue: true` sent with an empty value
  (`?limit=` or `?limit`) is taken as not sent, as the specification asks.
- A key given more than once in the query string, in cookies or in a
  form body: every value is validated. A property of an object given
  twice (`?a=1&a=2` for an exploded object, `p[a]=1&p[a]=2`), or a name
  given both a value and a structure (`a=1&a[b]=2`), is refused.
- A header parameter sent on several lines is one value, the lines joined
  with `, ` as HTTP defines (RFC 9110, 5.3). The items of an array or an
  object in a header may have spaces around their commas.
- Bracketed names (`a[b][0]`) in a form body are read as nested objects
  and arrays, also where the media type's `encoding` does not declare
  `deepObject`, since that is how PHP or Rails backends read them. A name
  with anything after a `]` (`a[b]c`) or a `[` that is not closed is
  refused.
- A body sent to an operation without a `requestBody` is refused
  (`constraint_violation:unexpected_body`). In a 3.0 document, a
  `requestBody` on GET, HEAD or DELETE is ignored, as 3.0.4 says, so such
  an operation refuses a body; a 3.1 document's is used.
- A body whose `Content-Type` matches no media type of the operation is
  not decoded: the `Content-Type` violation is the answer.
- An XML element of a scalar property holds text only: child elements or
  attributes in it are refused, and so is text beside the child elements
  of an object or a wrapped array.
- A parameter with `content` instead of `schema` is a document of its
  media type (JSON, or else text) validated against the media type's
  schema. A parameter with both, or neither, or a `content` that is not
  one entry, is a load error.
- A key twice in a JSON object, in a body, in a form field or parameter
  that holds JSON, or in a JSON document, is refused: one backend reads
  the first and another the last.
- A `pattern` runs as ECMA-262 syntax. A pattern without backreferences
  or lookaround runs in time linear in the value. One with them runs on a
  backtracking engine with a limit of 1,000,000 steps (some tens of
  milliseconds); a value whose match reaches the limit, where the answer
  would decide the result, is refused
  (`constraint_violation:pattern_backtrack_limit`).
- A YAML document: a key is its text (`200:` is `"200"`), merge keys
  (`<<: *base`) are applied, and a tag, a key twice in a map, and `.inf` or
  `.nan` are load errors.

## The variables

| variable | value |
|---|---|
| `OPENAPI_UNMATCHED` | `path` when no path of the document is the request's, `method` when the path has no operation for the method; empty when an operation matched |
| `OPENAPI_OPERATION` | the path template of the operation that matched, such as `/pets/{petId}` |
| `OPENAPI_ERROR` | `1` when the request does not conform to its operation, `0` when it does; empty when no operation matched |
| `OPENAPI_ERROR_MSG` | the messages of the violations, separated by `; ` |
| `OPENAPI_VIOLATIONS` | a collection with one entry per violation |

The key of an `OPENAPI_VIOLATIONS` entry is `location:target`:

| key | the violation is in |
|---|---|
| `path:petId` | the path parameter `petId` |
| `query:limit` | the query parameter `limit` |
| `header:X-Api-Key` | the header parameter, with its name as the document spells it |
| `cookie:session` | the cookie parameter `session` |
| `header:content-type` | the request's `Content-Type` (phase 2) |
| `body:` | the body as a whole (phase 2) |
| `body:/items/0/name` | a part of the body, by its JSON pointer (phase 2) |

Its value is the class of the violation, then a detail after a `:` when
there is one:

| class | for example |
|---|---|
| `missing_required` | a required parameter, body or property is missing |
| `invalid_type` | `invalid_type:expected:integer` |
| `constraint_violation` | `constraint_violation:maximum`, `constraint_violation:pattern_no_match`, `constraint_violation:enum` |
| `invalid_syntax` | `invalid_syntax:invalid_json` |
| `invalid_encoding` | a value that cannot be decoded (its percent-encoding, its `style`, a form or XML body, `contentEncoding`) |
| `duplicate_value` | `duplicate_value:unique_items`: an array with `uniqueItems` has an item twice |
| `invalid_media_type` | `invalid_media_type:missing`, `invalid_media_type:malformed` |
| `unsupported_media_type` | `unsupported_media_type:unsupported` |
| `body_size` | the body was over the limit and not validated |

Without `SecOpenApiSpec`, or with the rule engine off, the variables are
empty.

## Writing your own rules

The rules file is a starting point; the variables work with any operator
and action. For example, to add to the CRS anomaly score instead of
denying:

```apache
SecRule OPENAPI_VIOLATIONS "@unconditionalMatch" \
    "id:1100,phase:2,pass,log,msg:'OpenAPI violation',\
    logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}',\
    setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
```

To enforce only some kinds of violation, select by key or value:

```apache
# Only the body's schema, not the parameters.
SecRule OPENAPI_VIOLATIONS:/^body:/ "@unconditionalMatch" "id:1101,phase:2,deny,status:400,log"
# Only type errors in the query string.
SecRule OPENAPI_VIOLATIONS:/^query:/ "@beginsWith invalid_type" "id:1102,phase:1,deny,status:400,log"
```

## Settings and exceptions of the rules file

`tx.openapi_block_unmatched` (default `1`): `0` lets requests for paths or
methods that the document does not have through, unvalidated. Use it when
the document describes only part of the site. Set it before the `Include`:

```apache
SecAction "id:1000,phase:1,pass,nolog,setvar:tx.openapi_block_unmatched=0"
Include /etc/nginx/modsecurity/openapi.conf
```

The rules have the ids 200100 to 200199 and the tag `openapi`. To skip
them for some requests, remove them in an earlier phase 1 rule:

```apache
SecRule REQUEST_URI "@beginsWith /api/legacy/" \
    "id:1001,phase:1,pass,nolog,ctl:ruleRemoveById=200100-200199"
```

To ignore one parameter, remove it from the rule's targets:

```apache
SecRuleUpdateTargetById 200110 "!OPENAPI_VIOLATIONS:query:debug"
```

(`SecRuleUpdateTargetById` goes after the `Include`.)

## Performance

The document is compiled once, and matching a request to its operation is
a lookup in a routing tree. Without `SecOpenApiSpec`, the cost is a check
that there is no document. Validating a body parses it a second time (after
the body processor), so expect large JSON bodies to cost more than their
parsing by the rules alone.
