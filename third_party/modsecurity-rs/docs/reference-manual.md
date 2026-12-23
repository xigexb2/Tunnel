# Reference manual

Everything a configuration of this engine can say: the directives, the
processing phases, the variables, the transformation functions, the
actions and the operators of the rule language (SecLang), with macro
expansion and persistent storage at the end.

The page describes this engine, not the C++ library. It follows the
layout of the ModSecurity
[Reference Manual (v3.x)](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v3.x%29),
and a configuration written for libmodsecurity v3 loads here. Where the
two engines differ, the entry says so under **Differs from
libmodsecurity**; [MIGRATION.md](../MIGRATION.md) has the whole list,
with the reason for each difference.

The entries show the directives as SecLang writes them. The same
directives can be written in JSON, where no text needs escaping:
[json-configuration.md](json-configuration.md).

- [Configuration directives](#configuration-directives)
- [Processing phases](#processing-phases)
- [Variables](#variables)
- [Transformation functions](#transformation-functions)
- [Actions](#actions)
- [Operators](#operators)
- [Macro expansion](#macro-expansion)
- [Persistent storage](#persistent-storage)

Each of the five lists starts with how its items are written and a table
of the items by purpose, followed by one entry per item in alphabetical
order. The examples are complete: each loads as it is written, given the
files it names. An item that libmodsecurity has and this engine does not
has an entry too, which says what happens when a configuration uses it.

How a server gives the engine its configuration, and what it does with a
verdict, is not on this page:

- nginx: the directives of the module (`modsecurity`,
  `modsecurity_rules_file`, `modsecurity_rules`, ...) and its variables
  are in the [README of the connector](../connectors/nginx/README.md);
- a C program: the functions of `modsecurity/modsecurity.h`, as with
  libmodsecurity;
- a Rust program: [building.md](building.md).

Features with a page of their own: [the challenge](challenge.md),
[OpenAPI validation](openapi.md),
[the encrypted audit log](audit-log-encryption.md) and
[transformations written in Lua](lua-transformation.md).

## Configuration directives

A configuration is a text of directives, one per line. The engine gets it from a file, from a file named by [Include](#include), or, with nginx, from `modsecurity_rules_file`, `modsecurity_rules` (directives written in the nginx configuration) and `modsecurity_rules_remote` (see the [nginx connector](../connectors/nginx/README.md)).

How directives are written:

- Names are read in any case: the directive (`secruleengine on`), the words it takes (`On`, `Off`, `Reject`), and the names of variables, operators and actions.
- Blank lines and lines that start with `#` are ignored. A setting may be followed by a `#` comment on its line; `SecRule`, `SecAction`, `SecDefaultAction`, `SecRuleScript` and the `SecRuleUpdate...` directives may not.
- A `\` at the end of a line continues `SecRule`, `SecAction`, `SecDefaultAction`, `SecRuleScript` and the `SecRuleUpdate...` directives on the next line. Every other directive is one line.
- White space before and after a value is not part of it. Lines may end with CR LF.
- A number is decimal digits only: no sign, no unit (`13107200`, not `12m`).
- A path is made of letters, digits, spaces and `_ / . * : \ ( ) -`, and may be in double quotes. Any other character (`+`, `@`, `$`, `~`) is refused.
- The first directive that is refused stops the load with `Rules error. File: F. Line: L. Column: C. MESSAGE`, and nothing of that load is kept. A directive the engine does not know is refused (`Invalid input: ...`).

How configurations combine. Within one load (a file with everything it includes, or one `modsecurity_rules` block) directives apply in order, and a later value of a setting replaces an earlier one. When several loads go into one rule set (several `modsecurity_rules...` directives of one nginx level), and when an nginx level (`location`, `server`) with directives of its own inherits from its parent:

- Loads: a later load replaces the value an earlier one gave a setting, as a later line of one file does. A load that is refused changes nothing: neither its settings nor its rules are kept.
- Levels: a setting with one value keeps the value of the inner level; the parent only gives a value where there is none.
- Rules are added: those of the first load, or of the inner level, run first in each phase. Two rules with the same id are an error.
- `SecRuleRemoveBy...`, `SecRuleUpdate...`, `SecRemoveScoreBy...` and `SecComponentSignature` add up, and act on every rule of the resulting rule set, wherever the rule is written.
- [SecDefaultAction](#secdefaultaction) of a phase comes from one configuration; [SecResponseBodyMimeType](#secresponsebodymimetype) lists add up unless cleared.
- The audit log directives and [SecUnicodeMapFile](#secunicodemapfile) go the other way between levels: the value of the parent replaces the one of the inner level.

| Purpose | Directives |
|---|---|
| Engine | [SecRuleEngine](#secruleengine), [SecArgumentSeparator](#secargumentseparator), [SecUnicodeMapFile](#secunicodemapfile), [SecGeoLookupDb](#secgeolookupdb), [SecHttpBlKey](#sechttpblkey), [SecWebAppId](#secwebappid), [SecComponentSignature](#seccomponentsignature) |
| Request body | [SecRequestBodyAccess](#secrequestbodyaccess), [SecRequestBodyLimit](#secrequestbodylimit), [SecRequestBodyLimitAction](#secrequestbodylimitaction), [SecRequestBodyNoFilesLimit](#secrequestbodynofileslimit), [SecRequestBodyJsonDepthLimit](#secrequestbodyjsondepthlimit), [SecParseXmlIntoArgs](#secparsexmlintoargs), [SecXmlExternalEntity](#secxmlexternalentity) |
| Response body | [SecResponseBodyAccess](#secresponsebodyaccess), [SecResponseBodyLimit](#secresponsebodylimit), [SecResponseBodyLimitAction](#secresponsebodylimitaction), [SecResponseBodyMimeType](#secresponsebodymimetype), [SecResponseBodyMimeTypesClear](#secresponsebodymimetypesclear) |
| Audit log | [SecAuditEngine](#secauditengine), [SecAuditLog](#secauditlog), [SecAuditLog2](#secauditlog2), [SecAuditLogType](#secauditlogtype), [SecAuditLogFormat](#secauditlogformat), [SecAuditLogParts](#secauditlogparts), [SecAuditLogRelevantStatus](#secauditlogrelevantstatus), [SecAuditLogStorageDir](#secauditlogstoragedir), [SecAuditLogDirMode](#secauditlogdirmode), [SecAuditLogFileMode](#secauditlogfilemode), [SecAuditLogPrefix](#secauditlogprefix) |
| Debug log | [SecDebugLog](#secdebuglog), [SecDebugLogLevel](#secdebugloglevel) |
| Rules and exclusions | [SecRule](#secrule), [SecAction](#secaction), [SecRuleScript](#secrulescript), [SecDefaultAction](#secdefaultaction), [SecMarker](#secmarker), [Include](#include), [SecRemoteRules](#secremoterules), [SecRemoteRulesFailAction](#secremoterulesfailaction), [SecRuleRemoveById](#secruleremovebyid), [SecRuleRemoveByMsg](#secruleremovebymsg), [SecRuleRemoveByTag](#secruleremovebytag), [SecRuleUpdateActionById](#secruleupdateactionbyid), [SecRuleUpdateTargetById](#secruleupdatetargetbyid), [SecRuleUpdateTargetByMsg](#secruleupdatetargetbymsg), [SecRuleUpdateTargetByTag](#secruleupdatetargetbytag) |
| Persistent storage | [SecDataDir](#secdatadir), [SecCollectionTimeout](#seccollectiontimeout), [SecWebAppId](#secwebappid) |
| Uploads | [SecUploadDir](#secuploaddir), [SecUploadFileLimit](#secuploadfilelimit), [SecUploadFileMode](#secuploadfilemode), [SecUploadKeepFiles](#secuploadkeepfiles), [SecTmpSaveUploadedFiles](#sectmpsaveuploadedfiles) |
| Limits and regular expressions | [SecArgumentsLimit](#secargumentslimit), [SecPcreMatchLimit](#secpcrematchlimit), and the body limits above |
| Additions of this engine | [SecAsnLookupDb](#secasnlookupdb), [SecAuditLogEncryptedParts](#secauditlogencryptedparts), [SecAuditLogEncryptionCipher](#secauditlogencryptioncipher), [SecAuditLogEncryptionKey](#secauditlogencryptionkey), [SecChallengeDifficulty](#secchallengedifficulty), [SecChallengeKey](#secchallengekey), [SecChallengeLifetime](#secchallengelifetime), [SecOpenApiSpec](#secopenapispec), [SecRemoveScoreById](#secremovescorebyid), [SecRemoveScoreByTag](#secremovescorebytag) |
| Accepted and ignored | [SecCookieFormat](#seccookieformat), [SecPcreMatchLimitRecursion](#secpcrematchlimitrecursion), [SecStatusEngine](#secstatusengine), [SecTmpDir](#sectmpdir) |
| Only `Off` is accepted | [SecConnEngine](#secconnengine), [SecContentInjection](#seccontentinjection), [SecDisableBackendCompression](#secdisablebackendcompression), [SecHashEngine](#sechashengine), [SecInterceptOnError](#secinterceptonerror), [SecRuleInheritance](#secruleinheritance) |
| Refused | [SecCacheTransformations](#seccachetransformations), [SecChrootDir](#secchrootdir), [SecConnReadStateLimit](#secconnreadstatelimit), [SecConnWriteStateLimit](#secconnwritestatelimit), [SecCookieV0Separator](#seccookiev0separator), [SecGsbLookupDb](#secgsblookupdb), [SecGuardianLog](#secguardianlog), [SecHashKey](#sechashkey), [SecHashMethodPm](#sechashmethodpm), [SecHashMethodRx](#sechashmethodrx), [SecHashParam](#sechashparam), [SecRequestBodyInMemoryLimit](#secrequestbodyinmemorylimit), [SecRulePerfTime](#secruleperftime), [SecSensorId](#secsensorid), [SecServerSignature](#secserversignature), [SecStreamInBodyInspection](#secstreaminbodyinspection), [SecStreamOutBodyInspection](#secstreamoutbodyinspection) |

### Include

**Description:** Loads another configuration file in place: its directives apply where the `Include` is written.

**Syntax:** `Include PATH`

**Example:** `Include /etc/modsecurity/rules/*.conf`

A path that names a file is that file, also when its name has a space or a parenthesis. Any other path is expanded as a shell expands words: `*` matches file names (the files load in alphabetical order), and spaces separate several paths. `?`, `[...]` and `$VAR` cannot be written (see the characters of a path above).

A relative path is looked for from the working directory of the process first, then from the directory of the file that has the directive.

A path that names no file is a load error (`Not able to open file`). A file that includes itself, directly or through other files, is a load error (`the file includes itself`). Of the files a `*` matches, one that cannot be opened is skipped without an error. The same file included twice, one `Include` after the other, loads twice (and then fails on its duplicate rule ids).

**Differs from libmodsecurity:** A file whose name has a space or a parenthesis loads (libmodsecurity loads nothing, without an error). A file that includes itself is an error instead of a crash.

### SecAction

**Description:** A rule without variables and operator: its actions run every time its phase reaches it.

**Syntax:** `SecAction "ACTIONS"`

**Example:** `SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=1"`

The action list is written as in [SecRule](#secrule); see [Actions](#actions). Without `phase` the rule runs in phase 1. An `id` is not required, and the ids of `SecAction` rules are not checked for duplicates. The transformations and actions of [SecDefaultAction](#secdefaultaction) apply to it as to a `SecRule`.

A `SecAction` does not take part in chains: it neither starts one nor ends one that a `SecRule` before it left open.

### SecArgumentSeparator

**Description:** The character that separates the arguments of a query string and of an `application/x-www-form-urlencoded` body.

**Syntax:** `SecArgumentSeparator CHARACTER`

**Default:** `&`

**Example:** `SecArgumentSeparator ;`

The value is the rest of the line, without the blanks around it and without double or single quotes around it. It is one character; anything else is a load error (`Argument separator should be set to a single character.`), a comment after the value included (`SecArgumentSeparator ; # for PHP`).

### SecArgumentsLimit

**Description:** The largest number of arguments (`ARGS`) a transaction collects.

**Syntax:** `SecArgumentsLimit NUMBER`

**Default:** no limit (when the directive is absent)

**Example:** `SecArgumentsLimit 1000`

Once `ARGS` has that many entries, further arguments of the query string and of URL-encoded, JSON, XML and `multipart/form-data` bodies are not added. A JSON or XML body stops being parsed there, and a multipart body with a form field that was left out is in error too (`REQBODY_ERROR` is 1, and for multipart `REQBODY_ERROR_MSG` is `SecArgumentsLimit exceeded`); the arguments before the limit stay. Arguments of a query string or a URL-encoded body over the limit set no error. Uploaded files are not arguments. `0` keeps no argument at all.

The engine does not reject the request. A rule does, as rule 200007 of `modsecurity.conf-recommended`: `SecRule &ARGS "@ge 1000" "id:200007,phase:2,t:none,deny,status:400"`.

A value above 4294967295 is a load error (`Value is too big.`).

### SecAsnLookupDb

**Description:** A MaxMind database of autonomous systems (GeoLite2-ASN, GeoIP2-ISP, or one in their format) that `@geoLookup` reads besides the one of [SecGeoLookupDb](#secgeolookupdb).

**Syntax:** `SecAsnLookupDb PATH`

**Example:** `SecAsnLookupDb /usr/share/GeoIP/GeoLite2-ASN.mmdb`

`@geoLookup` matches when either database knows the address, and sets `GEO:ASN` (the number, in decimal) and `GEO:ASN_ORG` (the organization) when the record has them. With this directive alone `@geoLookup` works without a `SecGeoLookupDb`.

A relative path is looked for from the working directory, then from the directory of the configuration file. A file that cannot be opened is a load error. Each rule set has its own database; an nginx level without one uses its parent's.

Needs the `maxmind` feature (on by default); without it the directive is refused.

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecAuditEngine

**Description:** Says which transactions are written to the audit log.

**Syntax:** `SecAuditEngine On|Off|RelevantOnly`

**Default:** `Off`

**Example:** `SecAuditEngine RelevantOnly`

| Value | Transactions logged |
|---|---|
| `On` | every transaction |
| `RelevantOnly` | a transaction whose response status matches [SecAuditLogRelevantStatus](#secauditlogrelevantstatus), or in which a rule matched and logs to the audit log (not a rule with `nolog` or `noauditlog`) |
| `Off` | none |

A rule changes it for one transaction with `ctl:auditEngine`. A rule set that has such an action for `On` or `RelevantOnly` sets up the audit log even when the directive says `Off`.

### SecAuditLog

**Description:** The file of the audit log. With [SecAuditLogType](#secauditlogtype) `Concurrent` it is the index file, and with `HTTPS` the URL the entries are posted to.

**Syntax:** `SecAuditLog PATH`

**Example:** `SecAuditLog /var/log/modsecurity/audit.log`

The file is opened for appending (and created) when the configuration is loaded, if the audit engine is not `Off`. Before each write the engine checks that the path still names the open file, and opens the path again when the file was renamed or removed (log rotation without `copytruncate`). Several processes can write to one file.

A file that cannot be opened does not fail the load: nothing is audited, and the debug log has `Internal error, audit log writer is null` (level 1) for each entry. A write that fails later is a warning in the server's error log, at most once a minute.

Piped logging (`|/path/to/program`) is not available: `|` is not a character of a path.

**Differs from libmodsecurity:** The file follows its path after a rotation, and a failed write is reported in the server log (libmodsecurity: the debug log only).

### SecAuditLog2

**Description:** The index file of a `Concurrent` audit log, in place of [SecAuditLog](#secauditlog).

**Syntax:** `SecAuditLog2 PATH`

**Example:** `SecAuditLog2 /var/log/modsecurity/audit-index.log`

With both directives the index lines go to `SecAuditLog2` only, and the file of `SecAuditLog` is neither opened nor created. The serial log does not use it. The path cannot be in quotes.

**Differs from libmodsecurity:** libmodsecurity also opens the file of `SecAuditLog`, which stays empty.

### SecAuditLogDirMode

**Description:** The permissions of the directories a `Concurrent` audit log creates.

**Syntax:** `SecAuditLogDirMode OCTAL_MODE`

**Default:** `0750`

**Example:** `SecAuditLogDirMode 0750`

Applies to [SecAuditLogStorageDir](#secauditlogstoragedir) when the engine creates it, and to the directories per day and per minute under it. The value is octal digits; anything else (`0789`, `default`) is a load error.

**Differs from libmodsecurity:** A value that is not an octal number is refused (libmodsecurity reads the digits it can: `0789` is mode 7).

### SecAuditLogEncryptedParts

**Description:** The parts of a JSON audit log entry that are written encrypted to the key of [SecAuditLogEncryptionKey](#secauditlogencryptionkey).

**Syntax:** `SecAuditLogEncryptedParts PARTS`

**Default:** none

**Example:** `SecAuditLogEncryptedParts BIEFH`

The letters are those of [SecAuditLogParts](#secauditlogparts), without `A` and `Z` (naming them is a load error). `C` and `I` are both the request body: either one encrypts both. A part listed here is never written in clear: without a key, or in the native format, it is left out of the entry. With part `H` encrypted, the rule messages in the error log show `[encrypted]` in place of request data. See [Audit log encryption](audit-log-encryption.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecAuditLogEncryptionCipher

**Description:** The cipher the encrypted parts of the audit log are sealed with.

**Syntax:** `SecAuditLogEncryptionCipher AES-128-GCM|AES-256-GCM|ChaCha20-Poly1305`

**Default:** `AES-128-GCM`

**Example:** `SecAuditLogEncryptionCipher ChaCha20-Poly1305`

Needs the `audit-log-encryption` feature (on by default); a build without it refuses the directive. See [Audit log encryption](audit-log-encryption.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecAuditLogEncryptionKey

**Description:** The public key the encrypted parts of the audit log are encrypted to.

**Syntax:** `SecAuditLogEncryptionKey PATH`

**Example:** `SecAuditLogEncryptionKey /etc/modsecurity/audit-log-public.pem`

A PEM public key (`-----BEGIN PUBLIC KEY-----`), X25519 or P-256, read when the configuration is loaded. A relative path is looked for from the working directory, then from the directory of the configuration file. A missing file, a private key or a key of another kind is a load error. Nothing is encrypted without [SecAuditLogEncryptedParts](#secauditlogencryptedparts) and [SecAuditLogFormat](#secauditlogformat) `JSON`.

Needs the `audit-log-encryption` feature (on by default). See [Audit log encryption](audit-log-encryption.md), which also says how to make the key pair and how to read the entries (`modsec-audit-decrypt`).

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecAuditLogFileMode

**Description:** The permissions of the entry files of a `Concurrent` audit log.

**Syntax:** `SecAuditLogFileMode OCTAL_MODE`

**Default:** `0640`

**Example:** `SecAuditLogFileMode 0640`

Applies to the file of each entry under [SecAuditLogStorageDir](#secauditlogstoragedir). The serial log file and the index file are created with the permissions the process's umask gives. The value is octal digits, without quotes; anything else is a load error.

**Differs from libmodsecurity:** A value that is not an octal number is refused.

### SecAuditLogFormat

**Description:** The format of an audit log entry.

**Syntax:** `SecAuditLogFormat JSON|Native`

**Default:** `Native`

**Example:** `SecAuditLogFormat JSON`

`Native` is the multi-line format of ModSecurity 2, with a section per part. `JSON` is one JSON object per entry. Entries sent with [SecAuditLogType](#secauditlogtype) `HTTPS` are always JSON. Encrypted parts need `JSON`.

**Differs from libmodsecurity:** In the JSON entry, `time_stamp` is UTC in ISO 8601 (`2026-12-08T08:15:30Z`), a header that occurs several times is one key (values joined with `, `; `Set-Cookie` is an array), and bytes that are not UTF-8 are written `\xHH`, so the entry is always valid JSON.

### SecAuditLogParts

**Description:** The parts of a transaction that an audit log entry has.

**Syntax:** `SecAuditLogParts PARTS`

**Default:** `ABCFHZ`

**Example:** `SecAuditLogParts ABIJDEFHZ`

| Part | Content |
|---|---|
| `A` | The entry header: time, transaction id, client and server address and port. Always written. |
| `B` | The request line and the request headers. |
| `C` | The request body. |
| `D` | Reserved: a section header without content. |
| `E` | The response body, when it was kept (see [SecResponseBodyAccess](#secresponsebodyaccess)). |
| `F` | The response status and headers. |
| `G` | Reserved: a section header without content. |
| `H` | The trailer: the messages of the rules that matched (in JSON also the producer: engine, connector, [components](#seccomponentsignature)). |
| `I` | The request body without the content of uploaded files: a multipart body as a URL-encoded form of its fields. With both `C` and `I`, `C` has the body and `I` is a section header. |
| `J` | Reserved: a section header without content. |
| `K` | Reserved: a section header without content. |
| `Z` | The end of the entry. Always written. |

The letters are capitals, in any order, optionally in double quotes; any other character is a load error. A rule changes the parts of one transaction with `ctl:auditLogParts=+E` or `=-E`. Values that the `sanitise...` actions hide are written as `*`.

**Differs from libmodsecurity:** Part `I` has the request body without the files (libmodsecurity writes an empty section).

### SecAuditLogPrefix

**Description:** A text that every line of a native audit log entry starts with.

**Syntax:** `SecAuditLogPrefix TEXT`

**Default:** none

**Example:** `SecAuditLogPrefix "[modsec] "`

The text may be in double quotes, which keeps the white space at its end. It cannot contain `"` or `|`. The JSON format does not use it.

### SecAuditLogRelevantStatus

**Description:** A regular expression: with [SecAuditEngine](#secauditengine) `RelevantOnly`, a transaction whose response status matches it is logged.

**Syntax:** `SecAuditLogRelevantStatus "REGEX"`

**Default:** none: no status is relevant

**Example:** `SecAuditLogRelevantStatus "^(?:5|4(?!04))"`

The expression (PCRE2) is searched in the status code written in decimal (`403`). Write it in double quotes: without them it cannot contain `|`. Between quotes it cannot contain a space or a comma. An expression that does not compile is a load error (`Invalid regular expression: ...`).

**Differs from libmodsecurity:** An invalid expression is refused (libmodsecurity loads it as one that never matches).

### SecAuditLogStorageDir

**Description:** The directory where a `Concurrent` audit log keeps its entries.

**Syntax:** `SecAuditLogStorageDir PATH`

**Example:** `SecAuditLogStorageDir /var/log/modsecurity/audit`

When the audit engine is not `Off`, the engine creates the directory at load time if it is missing (with [SecAuditLogDirMode](#secauditlogdirmode); its parent must exist). A directory that cannot be created does not fail the load: nothing is audited then, as for a [SecAuditLog](#secauditlog) that cannot be opened. An entry is the file `DIR/YYYYMMDD/YYYYMMDD-HHMM/YYYYMMDD-HHMMSS-ID`, from the local time the transaction started and its id. Without the directive a `Concurrent` log writes nothing (`Log path is not valid.` in the debug log).

A transaction id that has other characters than letters, digits, `.`, `_` and `-`, or more than 96 bytes, is not put in the file name as it is: the other bytes become `_` and a hash follows.

### SecAuditLogType

**Description:** Where audit log entries go.

**Syntax:** `SecAuditLogType Serial|Concurrent|Parallel|HTTPS`

**Default:** `Serial`

**Example:** `SecAuditLogType Concurrent`

| Value | Entries |
|---|---|
| `Serial` | All entries are appended to the file of [SecAuditLog](#secauditlog). |
| `Concurrent`, `Parallel` | Each entry is a file of its own under [SecAuditLogStorageDir](#secauditlogstoragedir). A line per entry (the index, in the format of ModSecurity 2) goes to [SecAuditLog2](#secauditlog2), or else to `SecAuditLog`, when one is set. |
| `HTTPS` | Each entry is sent as JSON in a `POST` to the URL of `SecAuditLog`, by the thread that served the request, with a time limit of 5 seconds. Needs the `https-client` feature (on by default). |

An entry that cannot be written or sent is reported in the debug log (level 1) and in the server's error log, and has no index line.

**Differs from libmodsecurity:** The index line ends with the size of the entry as a whole number (`247`, not `247.000000`). The `HTTPS` post has a time limit (libmodsecurity: none).

### SecCacheTransformations

**Description:** Not supported: the directive is a load error (`SecCacheTransformations is not supported.`).

### SecChallengeDifficulty

**Description:** The work a browser does to pass the JavaScript challenge, in leading zero bits of a hash.

**Syntax:** `SecChallengeDifficulty BITS`

**Default:** `18`

**Example:** `SecChallengeDifficulty 20`

From 0 to 32; each bit doubles the work. Another value is a load error. See [The JavaScript challenge](challenge.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecChallengeKey

**Description:** A key that signs and verifies the tokens of the JavaScript challenge (`CHALLENGE_TOKEN`, `@verifyChallenge`, the `challenge` action).

**Syntax:** `SecChallengeKey PATH`

**Default:** a random key made when the process starts (when the directive is absent)

**Example:** `SecChallengeKey /etc/modsecurity/challenge.key`

The file holds at least 32 bytes (`openssl rand -hex 32` makes one); white space at its end is left out. A missing or shorter file is a load error. A relative path is looked for from the working directory, then from the directory of the configuration file.

The directive can be given several times: the first key signs, and every key verifies, so a key can be replaced without refusing the tokens the old one signed. Servers that answer for the same site need the same key. Without the directive the key lasts until the server restarts (nginx keeps it across reloads). See [The JavaScript challenge](challenge.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecChallengeLifetime

**Description:** How long a passed challenge is good for, in seconds.

**Syntax:** `SecChallengeLifetime SECONDS`

**Default:** `3600`

**Example:** `SecChallengeLifetime 1800`

More than 0; `0` is a load error. See [The JavaScript challenge](challenge.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecChrootDir

**Description:** Not supported: the directive is a load error (`SecChrootDir is not supported.`).

### SecCollectionTimeout

**Description:** How long a variable of a persistent collection (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`) is kept after it was last written, in seconds.

**Syntax:** `SecCollectionTimeout SECONDS`

**Default:** `3600`

**Example:** `SecCollectionTimeout 600`

Every write of a variable (`setvar`, `expirevar`, Lua's `m.setvar`) gives it that long from then; reading it does not. A variable is gone at the earlier of this time and the one `expirevar` gave it. `0` is no timeout: the variable stays until its `expirevar` or until it is unset. The largest value is `2592000` (30 days); a larger one is a load error.

The timeout is per variable, not per record: `ip.blocked` set once is gone an hour later although `ip.hits` of the same address is still counted. A flag that must last longer needs an `expirevar`, or a longer timeout.

**Differs from libmodsecurity:** libmodsecurity reads the directive and ignores it: a variable stays until its `expirevar`.

### SecComponentSignature

**Description:** Names a component of the configuration (a rule set and its version) in the audit log.

**Syntax:** `SecComponentSignature "TEXT"`

**Example:** `SecComponentSignature "OWASP_CRS/4.8.0"`

The text must be in double quotes. Each directive adds one entry to `producer.components` of the JSON audit log entry (part `H`).

**Differs from libmodsecurity:** The value is the text between the quotes (libmodsecurity keeps the closing quote in it).

### SecConnEngine

**Description:** Not supported. `SecConnEngine Off` is accepted and does nothing; `On` is a load error (`SecConnEngine is not yet supported.`).

### SecConnReadStateLimit

**Description:** Not supported: the directive is a load error (`SecConnReadStateLimit is not yet supported.`).

### SecConnWriteStateLimit

**Description:** Not supported: the directive is a load error (`SecConnWriteStateLimit is not yet supported.`).

### SecContentInjection

**Description:** Not supported. `SecContentInjection Off` is accepted and does nothing; `On` is a load error (`SecContentInjection is not yet supported.`).

### SecCookieFormat

**Description:** Accepted and ignored: cookies are always read in the format of version 0 (Netscape). `SecCookieFormat 1` is a load error (`SecCookieFormat 1 is not yet supported.`).

**Syntax:** `SecCookieFormat 0`

**Example:** `SecCookieFormat 0`

### SecCookieV0Separator

**Description:** Not supported: the directive is a load error (`SecCookieV0Separator is not yet supported.`).

### SecDataDir

**Description:** The directory of the file that holds the persistent collections (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`).

**Syntax:** `SecDataDir PATH`

**Default:** the working directory of the process (when the directive is absent)

**Example:** `SecDataDir /var/lib/modsecurity`

The file is `modsec-shared-collections` (LMDB, the `lmdb` feature, on by default) or `modsec-shared-collections.redb` (the `redb` feature). A build with neither keeps the collections in the memory of each process and does not use the directory.

The directory is not checked when the configuration is loaded. It must exist and be writable by the processes that serve requests (the nginx workers); when it is not, the server's error log says so with the path and the reason, and the rules go on with nothing stored. Under nginx the working directory is often `/`, so set the directive whenever rules use persistent collections.

The file is opened once per process, by the first request that uses a collection, in the directory of the first rule set that named one: a process whose rule sets name different directories uses one of them.

With LMDB on Linux the file is not flushed to disk at every write, and is good for one boot of the system: the collections survive a restart or reload of the server, and start empty after a reboot.

**Differs from libmodsecurity:** libmodsecurity accepts the directive and ignores it: its file is always in the working directory.

### SecDebugLog

**Description:** The file of the debug log.

**Syntax:** `SecDebugLog PATH`

**Example:** `SecDebugLog /var/log/modsecurity/debug.log`

The file is opened for appending (and created) when the configuration is loaded; one that cannot be opened is a load error (`Failed to start DebugLog: ...`). Nothing is logged without both this directive and [SecDebugLogLevel](#secdebugloglevel). A line is `[transaction id] [URI] [level] message`. Request bytes that are not UTF-8 are shown as `�`.

As for the audit log, the path is opened again after a rotation that renamed the file. An nginx level without the directive writes to its parent's file.

**Differs from libmodsecurity:** The file follows its path after a rotation.

### SecDebugLogLevel

**Description:** How much the debug log says.

**Syntax:** `SecDebugLogLevel LEVEL`

**Default:** nothing is logged (when the directive is absent)

**Example:** `SecDebugLogLevel 3`

A message is written when its level is at most the one set. The engine uses 0 to 9:

| Level | Messages |
|---|---|
| 0 | only that `@rbl` has no [SecHttpBlKey](#sechttpblkey) |
| 1 to 3 | failures and warnings: a log or a collection that cannot be written, a regular expression error, a Lua error, a multipart part that is not valid |
| 4 | the phases, each rule evaluated and its result, the actions run |
| 5 to 9 | more and more detail, up to each transformation step and each rule skipped |

A number above 9 logs everything. Level 9 on a server with traffic writes many lines per request.

### SecDefaultAction

**Description:** Actions and transformations that every rule of a phase gets, and the disruptive action that `block` stands for in that phase.

**Syntax:** `SecDefaultAction "ACTIONS"`

**Default:** none (when the directive is absent for a phase: rules have their own actions only, and `block` interrupts nothing)

**Example:**

```apache
SecDefaultAction "phase:1,log,auditlog,deny,status:403"
SecDefaultAction "phase:2,log,auditlog,deny,status:403"
```

The list names the phase it is for (`phase:N`; phase 1 without it) and must have one disruptive action (`pass`, `deny`, `drop`, `redirect`, ...) other than `block`. For every `SecRule`, `SecAction` and `SecRuleScript` of that phase:

- The transformations run before the rule's own, unless the rule has a `t:none`.
- The disruptive action runs when the rule has `block`, and only then: a rule without a disruptive action of its own does not get this one.
- The other actions (`log`, `auditlog`, `tag`, `status`, `setvar`, ...) run when the rule matches, before the rule's own. A `setvar` runs on every match, as the rule's own do.

It applies to all rules of the phase in the rule set, also those written before it.

Load errors: no disruptive action (`SecDefaultAction must specify a disruptive action.`); `id`, `rev`, `ver`, `maturity`, `accuracy` or `chain` in the list; `t:none`; `challenge` for a phase after 2; a second `SecDefaultAction` for the same phase in the rule set (`SecDefaultActions can only be placed once per phase and configuration context.`). `capture` and `multiMatch` are accepted and have no effect.

When an nginx level inherits from its parent, the default actions of a phase are the level's own if it has some for that phase, else the parent's.

**Differs from libmodsecurity:** libmodsecurity adds the parent's default actions to the level's own, so both lists run and `block` does what the parent says. Here they come from one configuration.

### SecDisableBackendCompression

**Description:** Not supported. `SecDisableBackendCompression Off` is accepted and does nothing; `On` is a load error (`SecDisableBackendCompression is not supported.`).

### SecGeoLookupDb

**Description:** The MaxMind database (`.mmdb`: GeoLite2 or GeoIP2 City or Country) that `@geoLookup` looks addresses up in.

**Syntax:** `SecGeoLookupDb PATH`

**Example:** `SecGeoLookupDb /usr/share/GeoIP/GeoLite2-Country.mmdb`

The path is written without quotes. A relative path is looked for from the working directory, then from the directory of the configuration file. A file that is not found is a load error. A file that is found and is not a database is a load error too, unless a `SecGeoLookupDb` before it in the same load opened one, which then stays in use.

Each rule set has its own database; an nginx level without one uses its parent's. Without a database (and without [SecAsnLookupDb](#secasnlookupdb)) `@geoLookup` matches nothing. The legacy GeoIP format (`.dat`) is not supported.

Needs the `maxmind` feature (on by default); without it the directive is refused.

**Differs from libmodsecurity:** libmodsecurity has one database per process, the last one any configuration loaded. Here it is a setting of the rule set.

### SecGsbLookupDb

**Description:** Not supported: the directive is a load error (`SecGsbLookupDb is not supported.`).

### SecGuardianLog

**Description:** Not supported: the directive is a load error.

### SecHashEngine

**Description:** Not supported. `SecHashEngine Off` is accepted and does nothing; `On` is a load error (`SecHashEngine is not yet supported.`).

### SecHashKey

**Description:** Not supported: the directive is a load error.

### SecHashMethodPm

**Description:** Not supported: the directive is a load error.

### SecHashMethodRx

**Description:** Not supported: the directive is a load error.

### SecHashParam

**Description:** Not supported: the directive is a load error.

### SecHttpBlKey

**Description:** The access key of Project Honey Pot's http:BL, which `@rbl` needs to ask `dnsbl.httpbl.org`.

**Syntax:** `SecHttpBlKey KEY`

**Example:** `SecHttpBlKey whdkfieyhtnf`

The key is written without quotes. Without it, `@rbl dnsbl.httpbl.org` looks nothing up and does not match (the debug log says so at level 0). Other block lists do not use it.

### SecInterceptOnError

**Description:** Not supported. `SecInterceptOnError Off` is accepted and does nothing; `On` is a load error (`SecInterceptOnError is not yet supported.`).

### SecMarker

**Description:** A named place among the rules, which the `skipAfter` action jumps to.

**Syntax:** `SecMarker NAME`

**Example:**

```apache
SecRule REQUEST_URI "@beginsWith /static/" "id:1003,phase:1,pass,nolog,skipAfter:END_STATIC"
SecRule ARGS "@detectSQLi" "id:1004,phase:1,deny,status:403"
SecMarker END_STATIC
```

The name is one word without spaces or commas, optionally in double or single quotes. The marker stands at its place in every phase: after `skipAfter:NAME` the rules of the phase are skipped up to it. A `skipAfter` whose marker is nowhere in the rule set skips to the end of its phase only.

The number of rules a load reports counts each marker seven times (once per phase).

**Differs from libmodsecurity:** With a `skipAfter` whose marker does not exist, libmodsecurity skips every later rule of every phase.

### SecOpenApiSpec

**Description:** An OpenAPI 3.0 or 3.1 document of the application. The engine validates each request against it and reports the result in the `OPENAPI_...` variables; rules decide what to do.

**Syntax:** `SecOpenApiSpec PATH`

**Example:** `SecOpenApiSpec /etc/modsecurity/openapi.yaml`

The file is JSON when its name ends in `.json`, YAML otherwise. It is read and compiled when the configuration is loaded; a file that cannot be read or compiled is a load error. A relative path is looked for from the working directory, then from the directory of the configuration file. There is one document per rule set; an nginx level without one uses its parent's.

The engine blocks nothing by itself: `rules/openapi.conf` (ids 200100 to 200199) has rules that deny what the document does not allow. The body is validated only with [SecRequestBodyAccess](#secrequestbodyaccess) `On`. See [OpenAPI validation](openapi.md).

Needs the `openapi` feature (on by default); without it the directive is refused.

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecParseXmlIntoArgs

**Description:** Makes the elements and attributes of an XML request body arguments (`ARGS`), named after their path: `xml.order.item` for `<order><item>`.

**Syntax:** `SecParseXmlIntoArgs On|Off|OnlyArgs`

**Default:** `Off`

**Example:** `SecParseXmlIntoArgs On`

| Value | Effect |
|---|---|
| `Off` | The body is the `XML` document only. |
| `On` | The arguments, and the `XML` document. |
| `OnlyArgs` | The arguments, without the document: `XML`, `@validateDTD` and `@validateSchema` have nothing to read. |

It applies to bodies the XML processor parses (`ctl:requestBodyProcessor=XML`). A rule changes it for one transaction with `ctl:parseXmlIntoArgs`.

What becomes an argument, for `<order id="7" xmlns:x="urn:x"><item>pen</item>at<b/>tack</order>`:

| Argument | Value | From |
|---|---|---|
| `xml.order.@xmlns:x` | `urn:x` | a namespace declaration (`.@xmlns` without a prefix) |
| `xml.order.@id` | `7` | an attribute, with its character references and the five entities of XML resolved |
| `xml.order.item` | `pen` | an element without child elements |
| `xml.order.b` | (empty) | the same, empty |
| `xml.order` | `attack` | the text an element has next to its child elements, joined, after the arguments of the children; white space alone is no text |

A reference to an entity that is not one of the five of XML (`&nbsp;` in an XHTML body) cannot be resolved: the arguments of the whole body are still made, and the body is a body error ([REQBODY_ERROR](#reqbody_error)).

The arguments count against [SecArgumentsLimit](#secargumentslimit), and their names and values may total 8 times the size of the body (64 KiB for a body smaller than 8 KiB); past either, parsing stops with a body error. Needs the `libxml2` feature (on by default).

**Differs from libmodsecurity:** up to 3.0.18, only elements without child elements became arguments, an unresolved entity was read as nothing without an error, and nothing bounded the size of the arguments. 3.0.19 does as described here.

### SecPcreMatchLimit

**Description:** The match limit PCRE2 gets for every regular expression search an operator makes: how many steps a search may take before it is given up.

**Syntax:** `SecPcreMatchLimit NUMBER`

**Default:** PCRE2's own limit (when the directive is absent, or `0`)

**Example:** `SecPcreMatchLimit 1000`

A search that reaches the limit does not match. `MSC_PCRE_LIMITS_EXCEEDED` and `TX:MSC_PCRE_LIMITS_EXCEEDED` are set to 1, and the debug log has a line at level 1. Rule 200005 of `modsecurity.conf-recommended` denies such a request (`SecRule TX:/^MSC_/ "!@streq 0" ...`). A low limit makes long values fail expressions that would match.

**Differs from libmodsecurity:** The limit also applies to `@verifyCC`, `@verifySSN`, `@verifyCPF` and `@verifySVNR`.

### SecPcreMatchLimitRecursion

**Description:** Accepted and ignored (so that `modsecurity.conf-recommended` loads). The value must be a number.

**Syntax:** `SecPcreMatchLimitRecursion NUMBER`

**Example:** `SecPcreMatchLimitRecursion 1000`

### SecRemoteRules

**Description:** Downloads a configuration from a URL and loads it in place.

**Syntax:** `SecRemoteRules KEY URL`

**Example:** `SecRemoteRules some-key https://rules.example.com/modsecurity.conf`

The key and the URL are separated by one space. The engine sends a `GET` with the headers `ModSec-key: KEY`, `ModSec-unique-id` (an id of the server) and `ModSec-status` (the engine version), and waits 60 seconds at most. The download happens once, when the configuration is loaded.

A download that fails (no answer, an HTTP error status) is ignored without a message, and the configuration loads without those rules, unless [SecRemoteRulesFailAction](#secremoterulesfailaction) `Abort` is written before the directive. Needs the `https-client` feature (on by default); in a build without it every download fails.

**Differs from libmodsecurity:** The download has a time limit, and its error says why it failed.

### SecRemoteRulesFailAction

**Description:** What a [SecRemoteRules](#secremoterules) download that fails does to the load.

**Syntax:** `SecRemoteRulesFailAction Abort|Warn`

**Default:** `Warn`

**Example:** `SecRemoteRulesFailAction Abort`

| Value | A failed download |
|---|---|
| `Abort` | is a load error: `URL - Failed to download: REASON` |
| `Warn` | is ignored: the load goes on without those rules, and nothing is logged |

Write it before the `SecRemoteRules` it is for, in the same file or block: it does not carry over to another load or to another nginx level.

### SecRemoveScoreById

**Description:** The rules it names still match and log, but their `setvar` actions that set a score do not run.

**Syntax:** `SecRemoveScoreById ID|FIRST-LAST ...`

**Example:** `SecRemoveScoreById 942100 941000-941999`

Ids and ranges are written as for [SecRuleRemoveById](#secruleremovebyid). A `setvar` sets a score when its key, as written without its macros, has `score` in it, in any case (`tx.inbound_anomaly_score_pl1`, `tx.xss_score`); the rule's other `setvar`s run. The `setvar`s the rule gets from [SecDefaultAction](#secdefaultaction) and [SecRuleUpdateActionById](#secruleupdateactionbyid) count too. A chain is named by the id of its first rule, whichever of its rules sets the score.

With a rule set that blocks by the sum of scores (OWASP CRS), this keeps a rule in the logs without letting it block. The JSON audit log entry lists the ids of the rules whose scores were removed in `score_removals`. `ctl:removeScoreById` does the same for one transaction.

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecRemoveScoreByTag

**Description:** As [SecRemoveScoreById](#secremovescorebyid), for the rules that have a tag.

**Syntax:** `SecRemoveScoreByTag TAG`

**Example:** `SecRemoveScoreByTag attack-xss`

The tag is compared whole, with the rule's `tag` as written (a macro in it is not expanded), as for [SecRuleRemoveByTag](#secruleremovebytag). A chain is named by the tags of its first rule.

**Differs from libmodsecurity:** Not in libmodsecurity.

### SecRequestBodyAccess

**Description:** Whether the engine keeps and parses request bodies for the rules.

**Syntax:** `SecRequestBodyAccess On|Off`

**Default:** the body is inspected, as with `On` (when the directive is absent)

**Example:** `SecRequestBodyAccess On`

With `Off` the body is not kept, not parsed and not limited: there is no `REQUEST_BODY`, `ARGS_POST`, `FILES` or `XML` in any phase, `REQBODY_ERROR` and `REQBODY_PROCESSOR_ERROR` are 0, and the audit log has no request body. The rules of phase 2 still run, on everything else. A rule changes it for one transaction with `ctl:requestBodyAccess`, in phase 1.

Which processor parses a body: `application/x-www-form-urlencoded` and `multipart/form-data` are parsed by their `Content-Type`; JSON and XML only when a rule chooses the processor (`ctl:requestBodyProcessor=JSON`, as rules 200000 and 200001 of `modsecurity.conf-recommended`). A body of another type is kept as `REQUEST_BODY` and not parsed.

**Differs from libmodsecurity:** With `Off`, libmodsecurity up to 3.0.17 skipped the rules of phase 2 and still parsed the body for later phases and the audit log.

### SecRequestBodyInMemoryLimit

**Description:** Not supported: the directive is a load error. The server's own configuration decides how much of a body is held in memory.

### SecRequestBodyJsonDepthLimit

**Description:** How deep the arrays and objects of a JSON request body may be nested.

**Syntax:** `SecRequestBodyJsonDepthLimit NUMBER`

**Default:** `10000`

**Example:** `SecRequestBodyJsonDepthLimit 512`

A body nested deeper stops being parsed and is a body error: `REQBODY_ERROR` is 1 and `REQBODY_ERROR_MSG` ends with `Parsing depth limit exceeded`. The arguments read before that stay. The engine does not reject the request; a rule on `REQBODY_ERROR` does (rule 200002 of `modsecurity.conf-recommended`).

### SecRequestBodyLimit

**Description:** The largest request body the engine keeps, in bytes.

**Syntax:** `SecRequestBodyLimit BYTES`

**Default:** `134217728` (128 MB)

**Example:** `SecRequestBodyLimit 13107200`

A body that goes past the limit sets `INBOUND_DATA_ERROR` to 1, and [SecRequestBodyLimitAction](#secrequestbodylimitaction) decides what happens. `0` is no limit. The limit does not apply to a body the engine does not keep: with [SecRuleEngine](#secruleengine) `Off` or [SecRequestBodyAccess](#secrequestbodyaccess) `Off`. The server's own limit (nginx `client_max_body_size`) applies before it.

**Differs from libmodsecurity:** The default is the one of ModSecurity 2 and of libmodsecurity 3.0.18; up to 3.0.17 there was no limit when the directive was absent.

### SecRequestBodyLimitAction

**Description:** What happens to a request whose body is over [SecRequestBodyLimit](#secrequestbodylimit).

**Syntax:** `SecRequestBodyLimitAction Reject|ProcessPartial`

**Default:** `Reject`

**Example:** `SecRequestBodyLimitAction Reject`

| Value | Effect |
|---|---|
| `Reject` | With `SecRuleEngine On` the transaction is interrupted with status 403 when the body crosses the limit. With `DetectionOnly` nothing is rejected: the body is kept up to the limit and the rules see that part. |
| `ProcessPartial` | The body is kept up to the limit, and the rules of phase 2 run on that part. The rest passes uninspected. |

In both cases `INBOUND_DATA_ERROR` is 1, so a rule can act on it.

**Differs from libmodsecurity:** With `Reject` and `DetectionOnly`, libmodsecurity drops the piece that crosses the limit whole, so the rules see nothing of a body that came in one piece.

### SecRequestBodyNoFilesLimit

**Description:** The largest request body, not counting uploaded files, that the engine parses, in bytes.

**Syntax:** `SecRequestBodyNoFilesLimit BYTES`

**Default:** no limit (when the directive is absent)

**Example:** `SecRequestBodyNoFilesLimit 131072`

It applies to URL-encoded bodies, to bodies whose processor a rule chose (JSON, XML), and to a multipart body measured without the content of its files. A body over the limit sets `REQBODY_ERROR` to 1, `REQBODY_ERROR_MSG` to `Request body excluding files is bigger than the maximum expected.` and `INBOUND_DATA_ERROR` to 1. A URL-encoded, JSON or XML body over it is not parsed (no arguments); a multipart body is parsed first and measured after. For a multipart body the size is that of the form fields and of the header lines of the parts, and the name of a part is counted once more for each of its header lines (see [MULTIPART_PART_HEADERS](#multipart_part_headers)).

The engine does not reject the request; a rule on `REQBODY_ERROR` does (rule 200002 of `modsecurity.conf-recommended`).

### SecResponseBodyAccess

**Description:** Whether the engine keeps response bodies for the rules of phase 4.

**Syntax:** `SecResponseBodyAccess On|Off`

**Default:** `Off`

**Example:** `SecResponseBodyAccess On`

With `On`, the body of a response whose content type is listed (see [SecResponseBodyMimeType](#secresponsebodymimetype)) is kept up to [SecResponseBodyLimit](#secresponsebodylimit), and is `RESPONSE_BODY` in phase 4. The connector holds such a response until the rules have seen its body or the limit is reached, which delays a streamed response.

Without `On` the body is not kept, not counted and not limited: `RESPONSE_BODY` is empty and the audit log has no part `E`. The rules of phase 4 run either way, on everything else.

**Differs from libmodsecurity:** Up to 3.0.17 libmodsecurity kept the body for the audit log whatever the directive said, and skipped the rules of phase 4 when the body was not inspected.

### SecResponseBodyLimit

**Description:** The largest response body the engine keeps, in bytes.

**Syntax:** `SecResponseBodyLimit BYTES`

**Default:** `524288` (512 KB)

**Example:** `SecResponseBodyLimit 524288`

A body that goes past the limit sets `OUTBOUND_DATA_ERROR` to 1, and [SecResponseBodyLimitAction](#secresponsebodylimitaction) decides what happens. `0` is no limit. The limit applies only to bodies that are inspected ([SecResponseBodyAccess](#secresponsebodyaccess) `On` and a listed content type).

With `SecResponseBodyAccess On`, `SecRuleEngine On` and the default limit action (`Reject`), a response of an inspected type over 512 KB is refused with 403. Set `SecResponseBodyLimitAction ProcessPartial` to let it through, as `modsecurity.conf-recommended` does.

**Differs from libmodsecurity:** The default is the one of ModSecurity 2 and of libmodsecurity 3.0.18; up to 3.0.17 there was no limit when the directive was absent.

### SecResponseBodyLimitAction

**Description:** What happens to a response whose body is over [SecResponseBodyLimit](#secresponsebodylimit).

**Syntax:** `SecResponseBodyLimitAction Reject|ProcessPartial`

**Default:** `Reject`

**Example:** `SecResponseBodyLimitAction ProcessPartial`

| Value | Effect |
|---|---|
| `Reject` | With `SecRuleEngine On` the transaction is interrupted with status 403 when the body crosses the limit. With `DetectionOnly` nothing is rejected: the body is kept up to the limit and the rules see that part. |
| `ProcessPartial` | The body is kept up to the limit, the rules of phase 4 run on that part, and the rest is sent uninspected. |

In both cases `OUTBOUND_DATA_ERROR` is 1.

### SecResponseBodyMimeType

**Description:** The content types whose response bodies are inspected.

**Syntax:** `SecResponseBodyMimeType TYPE ...`

**Default:** every type (when neither this directive nor [SecResponseBodyMimeTypesClear](#secresponsebodymimetypesclear) is given)

**Example:** `SecResponseBodyMimeType text/plain text/html text/xml`

The types are separated by spaces and written without quotes. Each directive adds to the list. A response is of a listed type when the media type of its `Content-Type` header (without parameters such as `; charset=utf-8`, and without the white space around it) is in the list; case is ignored. Nothing is inspected without [SecResponseBodyAccess](#secresponsebodyaccess) `On`.

**Differs from libmodsecurity:** `text/html ; charset=utf-8` (a space before the `;`) is the type `text/html`; libmodsecurity keeps the space in the type, which then is not a listed one.

### SecResponseBodyMimeTypesClear

**Description:** Empties the list of [SecResponseBodyMimeType](#secresponsebodymimetype).

**Syntax:** `SecResponseBodyMimeTypesClear`

**Example:**

```apache
SecResponseBodyMimeTypesClear
SecResponseBodyMimeType application/json
```

The list is emptied where the directive is written: the types listed after it are the list, and they replace the types of the configurations loaded before and of the parent level. With no type after it, no response body is inspected.

**Differs from libmodsecurity:** In libmodsecurity a clear followed by types ends with an empty list.

### SecRule

**Description:** A rule: it inspects variables with an operator and, when the operator matches, runs actions.

**Syntax:** `SecRule VARIABLES "OPERATOR" ["ACTIONS"]`

**Example:**

```apache
SecRule REQUEST_HEADERS:User-Agent "@pm nikto sqlmap" \
    "id:1001,phase:1,deny,status:403,log,msg:'Scanner user agent',tag:'scanner'"
```

The three parts are separated by spaces. A `\` at the end of a line continues the rule on the next line, also inside the action list. The rule runs in the phase its `phase` action names (phase 1 without one; see [Processing phases](#processing-phases)): each variable is transformed, the operator is tried on each value, and the actions run when it matches.

**Variables.** One or more variables separated by `|` (a `,` works too); the list may be in double quotes. See [Variables](#variables) for the names.

| Form | Meaning |
|---|---|
| `ARGS` | every value of a collection |
| `ARGS:name` (also `ARGS.name`) | the values with that key; keys ignore case |
| `ARGS:/regex/` | the values whose key matches the regular expression |
| `ARGS:'a b'` | a key in single quotes may hold spaces, `,` and a vertical bar |
| `!ARGS:name` | leaves that key out of the rule's other variables |
| `&ARGS` | the number of values instead of the values |

A name that is not a variable (`Expecting a variable, got: ...`), a key regular expression that does not compile, and a key that is not UTF-8 are load errors.

**Operator.** `"@name parameter"`: see [Operators](#operators). A `!` before the `@` negates it (`"!@streq GET"`). Text without `@` is a regular expression, as with `@rx` (`"^/admin"`). The parameter may hold macros (`%{TX.name}`); a `%` that does not start a macro is a plain character. Inside the quotes `\"` is a quote, except for `@rx`, whose parameter is kept as written (PCRE reads `\"` as `"`).

Write the operator in double quotes. Without them it ends at the first space after its parameter, and an operator that takes no parameter cannot be followed by actions on the same line (they are read as its parameter). An operator the engine does not know, a parameter given to an operator that takes none, and a missing parameter are load errors.

**Actions.** A list separated by commas, in double quotes: see [Actions](#actions) and [Transformation functions](#transformation-functions). Spaces around the commas are allowed. A value with a comma or a space goes in single quotes (`msg:'a, b'`). A single action may be written without the double quotes (`id:1`). A list whose closing quote is missing ends at the end of its line. The action list may also be on the line after the rule, unless that line starts with `#`, `Sec` or `Include`.

A rule needs an `id`, unless it continues a chain (`Rules must have an ID.`). The id is a decimal integer up to 18446744073709551615; leading zeros are allowed (`id:007` is 7) and `0` is an id. No two `SecRule` or `SecRuleScript` of a rule set may have the same id (`Rule id: N is duplicated`). An unknown action or transformation is a load error (`Expecting an action, got: ...`).

The transformations of a rule are, in order: those of [SecDefaultAction](#secdefaultaction) for its phase (unless the rule has a `t:none`), the rule's own after its last `t:none`, then those of [SecRuleUpdateActionById](#secruleupdateactionbyid).

**Chains.** A rule with the `chain` action is continued by the next `SecRule` or `SecRuleScript`; the chain matches when each of its rules matches, in order. The chained rules need no `id`, run in the phase of the first rule, and may not have a disruptive action (`Disruptive actions can only be specified by chain starter rules.`): the first rule has it, and it runs when the whole chain matched. A chain counts as one rule.

```apache
SecRule REQUEST_METHOD "@streq POST" "id:1002,phase:2,deny,status:403,chain"
    SecRule REQUEST_URI "@beginsWith /admin" "chain"
    SecRule &ARGS:token "@eq 0"
```

A chain whose last rule has `chain` loads without an error and is continued by the next `SecRule`, also after a `SecAction` or in an included file: check that each chain ends with a rule without `chain`.

**Comments.** A commented-out `SecRule` or `SecAction` whose line ends with `\` also comments out the lines it continues on. A comment cannot follow a rule on its line.

The line number that logs give for a rule is the line of its `SecRule` keyword.

**Differs from libmodsecurity:** An unknown operator (`@containz`) is a load error; libmodsecurity reads it as a regular expression that matches the text literally. `\"` in a quoted operator parameter is a quote. A key in single quotes is the text inside them (`ARGS:'foo'` is `ARGS:foo`). `msg:'100%'` loads. An invalid key regular expression is refused instead of matching nothing. A directive or a comment on the line after a rule without actions starts a new statement.

### SecRuleEngine

**Description:** Turns the rules on, off, or on without blocking.

**Syntax:** `SecRuleEngine On|Off|DetectionOnly`

**Default:** `DetectionOnly` (when the directive is absent; the audit log then shows the engine as `PropertyNotSet/DetectionOnly`)

**Example:** `SecRuleEngine On`

| Value | Effect |
|---|---|
| `On` | Rules run, and their disruptive actions (`deny`, `drop`, `redirect`, `block`, ...) interrupt the transaction. |
| `DetectionOnly` | Rules run and log, and no disruptive action takes effect. A body over its limit is not rejected. |
| `Off` | No rule of any phase runs, and no body is kept. |

A rule changes it for the rest of one transaction with `ctl:ruleEngine`. With nginx, `modsecurity on` enables the module for a level; `SecRuleEngine` then says what the rules do.

**Differs from libmodsecurity:** `Off` also skips the rules of phase 0, which libmodsecurity runs whatever the engine says. A configuration that is `Off` and turns the engine on with `ctl:ruleEngine=On` in phase 0 no longer does: use `DetectionOnly` with the same rule.

### SecRuleInheritance

**Description:** Not supported. `SecRuleInheritance Off` is accepted and does nothing; `On` is a load error (`SecRuleInheritance is not yet supported.`). An nginx level always inherits the rules of its parent; remove the ones it should not have with [SecRuleRemoveById](#secruleremovebyid).

### SecRulePerfTime

**Description:** Not supported: the directive is a load error (`SecRulePerfTime is not yet supported.`).

### SecRuleRemoveById

**Description:** Removes rules by id: they do not run.

**Syntax:** `SecRuleRemoveById ID|FIRST-LAST ...`

**Example:** `SecRuleRemoveById 920350 942100-942199`

Ids and ranges (both ends included) are separated by spaces. Each may be in single quotes; the list may not be in double quotes. An item that is not a decimal id or a range with `FIRST` at most `LAST` refuses the whole directive.

A rule is removed wherever it is written, before or after the directive, and in an nginx level also the rules inherited from its parent. A `SecAction` or `SecRuleScript` with that id is removed too. A chain is removed by the id of its first rule. `ctl:ruleRemoveById` does the same for one transaction.

**Differs from libmodsecurity:** Ranges are compared as numbers: libmodsecurity refuses `5-10` and accepts `10-5`. An id is the whole number: `12abc` is refused, and rule 1 is not also rule 4294967297.

### SecRuleRemoveByMsg

**Description:** Removes the rules whose `msg` is the given text.

**Syntax:** `SecRuleRemoveByMsg "MESSAGE"`

**Example:** `SecRuleRemoveByMsg "SQL Injection Attack"`

The text may be in double quotes, in single quotes or bare, and cannot contain `"` or a vertical bar. It is compared whole, with the `msg` as the rule writes it: it is not a regular expression, and a macro in the `msg` is not expanded. For a chain, the `msg` of the first rule counts. One message per directive.

**Differs from libmodsecurity:** libmodsecurity compares with the `msg` after its macros were expanded, for each transaction.

### SecRuleRemoveByTag

**Description:** Removes the rules that have the given tag.

**Syntax:** `SecRuleRemoveByTag "TAG"`

**Example:** `SecRuleRemoveByTag "attack-sqli"`

The tag is written as the message of [SecRuleRemoveByMsg](#secruleremovebymsg), and is compared whole with each `tag` of the rule as written: `attack` does not remove the rules tagged `attack-sqli`, and a macro in a tag is not expanded. For a chain, the tags of the first rule count. `ctl:ruleRemoveByTag` does the same for one transaction, with the tags expanded.

**Differs from libmodsecurity:** libmodsecurity compares with the tags after their macros were expanded, for each transaction.

### SecRuleScript

**Description:** A rule whose test is a Lua script: the rule matches when the script's `main` function returns a string that is not empty (or a number).

**Syntax:** `SecRuleScript PATH "ACTIONS"`

**Example:** `SecRuleScript /etc/modsecurity/check.lua "id:2001,phase:2,deny,status:403,log,msg:'Refused by check.lua'"`

```lua
function main()
    local uri = m.getvar("REQUEST_URI")
    if uri and string.find(uri, "/admin") then
        return "admin path"
    end
    return nil
end
```

The script is compiled when the configuration is loaded; a file that is missing or does not compile is a load error. A relative path is relative to the working directory of the process, not to the configuration file: use an absolute path. The script reads variables with `m.getvar` and `m.getvars`, writes them with `m.setvar` and logs with `m.log`. `m.getvar` gives `nil` for a variable that is absent or empty, so `tonumber(m.getvar("REQUEST_HEADERS.X-Version"))` is `nil` for a request without the header. The value `m.setvar` stores and the string `main` returns are taken whole, NUL bytes included.

The action list is required and is written as in [SecRule](#secrule). The rule needs an `id` that no other `SecRule` or `SecRuleScript` has. It takes part in chains as a `SecRule` does: after a rule with `chain` it continues that chain, and with `chain` it starts one. When the script matches, the rule runs its actions and writes its message as a matching `SecRule` does.

Needs the `lua` feature (on by default); without it the directive is a load error (`Lua support was not enabled.`). A Lua script can also be a transformation: see [Lua transformations](lua-transformation.md).

**Differs from libmodsecurity:** In libmodsecurity a `SecRuleScript` is never part of a chain, its id is not checked, a match writes no message, and its `setvar`s run whatever the script returns. Up to 3.0.18, `m.getvar` returned no value where it now returns `nil` (a script that passed the result on ended with an error, and its rule did not match), and `m.setvar` stored a value up to its first NUL byte.

### SecRuleUpdateActionById

**Description:** Adds actions and transformations to a rule that is already written, by its id, without editing the rule.

**Syntax:** `SecRuleUpdateActionById ID "ACTIONS"`

**Example:** `SecRuleUpdateActionById 942100 "deny,status:403"`

The id is one decimal rule id (no range, no `ID:OFFSET` for a rule inside a chain). For a chain it names the first rule. The directive applies wherever the rule is written; several for one rule apply in the order they are written.

| In the list | Effect on the rule |
|---|---|
| a disruptive action (`pass`, `deny`, `redirect`, ...) or `block` | replaces the rule's own disruptive action |
| `msg`, `logdata`, `severity` | replaces the rule's own |
| `tag` and other actions | are added: they run when the rule matches |
| `setvar` | is added, and runs on every match, after the rule's own |
| `t:...` | is added after the rule's transformations; a `t:none` drops the ones before it |
| `id`, `phase`, `chain`, `rev`, `ver`, `maturity`, `accuracy` | a load error: `the action ... of a rule cannot be updated` |

An action that is not disruptive leaves the rule's disruptive action in place: `SecRuleUpdateActionById 942100 "tag:'reviewed'"` does not disarm rule 942100. `capture` and `multiMatch` are accepted and have no effect. [SecRuleRemoveByMsg](#secruleremovebymsg) and [SecRuleUpdateTargetByMsg](#secruleupdatetargetbymsg) still compare with the rule's own `msg`.

**Differs from libmodsecurity:** In libmodsecurity any added action switches off the rule's own disruptive action, an added `msg`, `logdata` or `severity` is overwritten by the rule's own, the order of several updates depends on how configurations were merged, and an `id` or `phase` in the list is ignored with a message on standard output.

### SecRuleUpdateTargetById

**Description:** Changes the variables a rule inspects, by its id, without editing the rule: usually to exclude a parameter that causes false positives.

**Syntax:** `SecRuleUpdateTargetById ID "TARGETS"`

**Example:** `SecRuleUpdateTargetById 942100 "!ARGS:comment|!REQUEST_COOKIES:/^session_/"`

The id is one decimal rule id, optionally in quotes; a range is a load error. For a chain it names the first rule. The targets are written as the variables of [SecRule](#secrule), separated by vertical bars:

- `!VARIABLE` excludes: `!ARGS:comment` leaves that argument out of what the rule inspects, and `!ARGS:/regex/` every argument whose name matches. An exclusion that names one of the rule's own variables as written removes it.
- A variable without `!` is added to the rule's variables.

Exclusions compare the collection and the key ignoring case (`!ARGS:password` also excludes `Password`). A regular expression exclusion excludes the keys of its own collection only: `!ARGS:/^id$/` does not exclude a cookie named `id`, nor `ARGS_NAMES`. The directive applies wherever the rule is written, and several for one rule apply in the order they are written. The form of ModSecurity 2 with a third argument (a replacement) is not accepted. `ctl:ruleRemoveTargetById` excludes for one transaction.

**Differs from libmodsecurity:** The id must be a whole decimal number (libmodsecurity reads `942100abc` and `9.421e5` as 942100). Exclusions ignore case. A regular expression exclusion is limited to its collection.

### SecRuleUpdateTargetByMsg

**Description:** As [SecRuleUpdateTargetById](#secruleupdatetargetbyid), for the rules whose `msg` is the given text.

**Syntax:** `SecRuleUpdateTargetByMsg "MESSAGE" "TARGETS"`

**Example:** `SecRuleUpdateTargetByMsg "SQL Injection Attack" "!ARGS:comment"`

A message with spaces must be in double quotes. It is compared whole with the `msg` as the rule writes it, macros not expanded.

**Differs from libmodsecurity:** libmodsecurity compares with the `msg` after its macros were expanded, for each transaction.

### SecRuleUpdateTargetByTag

**Description:** As [SecRuleUpdateTargetById](#secruleupdatetargetbyid), for the rules that have the given tag.

**Syntax:** `SecRuleUpdateTargetByTag "TAG" "TARGETS"`

**Example:** `SecRuleUpdateTargetByTag "attack-sqli" "!ARGS:comment"`

The tag is compared whole with each `tag` of a rule as written, macros not expanded; each rule of a chain is looked at with its own tags. `ctl:ruleRemoveTargetByTag` excludes for one transaction, with the tags expanded.

**Differs from libmodsecurity:** libmodsecurity compares with the tags after their macros were expanded, for each transaction.

### SecSensorId

**Description:** Not supported: the directive is a load error (`SecSensorId is not yet supported.`).

### SecServerSignature

**Description:** Not supported: the directive is a load error (`SecServerSignature is not supported.`).

### SecStatusEngine

**Description:** Accepted and ignored: the engine reports nothing to anyone.

**Syntax:** `SecStatusEngine On|Off`

**Example:** `SecStatusEngine Off`

### SecStreamInBodyInspection

**Description:** Not supported: the directive is a load error.

### SecStreamOutBodyInspection

**Description:** Not supported: the directive is a load error.

### SecTmpDir

**Description:** Accepted and ignored: the engine writes no temporary files of its own (uploads go to [SecUploadDir](#secuploaddir)).

**Syntax:** `SecTmpDir PATH`

**Example:** `SecTmpDir /tmp/`

### SecTmpSaveUploadedFiles

**Description:** Writes the files of a multipart body to disk for the time of the transaction, so that rules can inspect them.

**Syntax:** `SecTmpSaveUploadedFiles On|Off`

**Default:** `Off`

**Example:** `SecTmpSaveUploadedFiles On`

With `On` (or with [SecUploadKeepFiles](#secuploadkeepfiles) `On`) each uploaded file is written under [SecUploadDir](#secuploaddir): `FILES_TMP_NAMES` has the paths (for `@inspectFile`) and `FILES_TMP_CONTENT` the contents. Otherwise the files are only counted and measured (`FILES`, `FILES_NAMES`, `FILES_SIZES`, `FILES_COMBINED_SIZE`), and those two variables have nothing. The files are deleted when the transaction ends unless `SecUploadKeepFiles On` keeps them.

### SecUnicodeMapFile

**Description:** The table that `t:urlDecodeUni` uses to turn a `%uHHHH` character into a byte of a code page.

**Syntax:** `SecUnicodeMapFile PATH CODEPAGE`

**Default:** no map (when the directive is absent)

**Example:** `SecUnicodeMapFile /etc/modsecurity/unicode.mapping 20127`

The file is `unicode.mapping`, which comes with the engine; the code page is the number of one of its sections (`20127` is US-ASCII). The value is written without quotes, and the code page is its last word. A relative path is looked for from the working directory, then from the directory of the configuration file. A file that is not found, cannot be read or is empty is a load error.

**Differs from libmodsecurity:** The code page must be a decimal number (libmodsecurity reads `20127x` as 20127), several spaces before it are allowed, and an entry of the file that is not `HHHH:HH` in hexadecimal is ignored.

### SecUploadDir

**Description:** The directory uploaded files are written to.

**Syntax:** `SecUploadDir PATH`

**Example:** `SecUploadDir /var/tmp/modsecurity`

Used when [SecTmpSaveUploadedFiles](#sectmpsaveuploadedfiles) or [SecUploadKeepFiles](#secuploadkeepfiles) is `On`. A file is `DIR/YYYYMMDD-HHMMSS-ID-file-XXXXXX`, with the transaction id and six random characters. The directory is not checked when the configuration is loaded: when a file cannot be created the multipart body is in error (`REQBODY_ERROR` is 1, `Multipart: Failed to create file: ...`). Without the directive the files are made in `/`, which usually fails: set it whenever uploads are saved.

### SecUploadFileLimit

**Description:** The largest number of files of one multipart body that are written to disk.

**Syntax:** `SecUploadFileLimit NUMBER`

**Default:** no limit (when the directive is absent, or `0`)

**Example:** `SecUploadFileLimit 10`

The limit counts files written, so it applies only when uploads are saved ([SecTmpSaveUploadedFiles](#sectmpsaveuploadedfiles) or [SecUploadKeepFiles](#secuploadkeepfiles) `On`). The first `NUMBER` files are written whole. A file past the limit is not written, and the body is in error: `MULTIPART_FILE_LIMIT_EXCEEDED`, `MULTIPART_STRICT_ERROR` and `REQBODY_ERROR` are 1 (`Multipart: Upload file limit exceeded ...`).

**Differs from libmodsecurity:** libmodsecurity stops writing the last file allowed after its first line and sets the error for a request with exactly `NUMBER` files; it never sets `MULTIPART_FILE_LIMIT_EXCEEDED`.

### SecUploadFileMode

**Description:** The permissions of the files of uploads.

**Syntax:** `SecUploadFileMode OCTAL_MODE`

**Default:** `0600`

**Example:** `SecUploadFileMode 0640`

Octal digits; anything else is a load error. A program run by `@inspectFile` under another user needs a mode that lets it read the file. A file that cannot be given the mode is deleted, and the body is in error.

### SecUploadKeepFiles

**Description:** Keeps the uploaded files in [SecUploadDir](#secuploaddir) after the transaction.

**Syntax:** `SecUploadKeepFiles On|Off`

**Default:** `Off`

**Example:** `SecUploadKeepFiles Off`

With `On` the files are written to disk (as with [SecTmpSaveUploadedFiles](#sectmpsaveuploadedfiles)) and stay there when the transaction ends; nothing removes them later. The file of an upload that was cut short (a body that ends inside a file) is always deleted. `RelevantOnly` is a load error (`SecUploadKeepFiles RelevantOnly is not currently supported.`).

**Differs from libmodsecurity:** libmodsecurity leaves the file of an upload that was cut short on disk.

### SecWebAppId

**Description:** Names the application in the keys of the persistent collections, so that applications that share a storage do not share records.

**Syntax:** `SecWebAppId "NAME"`

**Default:** empty

**Example:** `SecWebAppId "shop"`

The name may be in double quotes, in single quotes or bare. Records written under one name are not found under another (`IP:hits` of an address is counted per application); the name is compared exactly, case included. Changing it starts every collection empty.

**Differs from libmodsecurity:** The value is the text between the quotes (libmodsecurity keeps the closing quote in it).

### SecXmlExternalEntity

**Description:** Whether the XML parser loads external entities (files and URLs that a document's DTD names) while it reads an XML request body.

**Syntax:** `SecXmlExternalEntity On|Off`

**Default:** `Off`

**Example:** `SecXmlExternalEntity Off`

Keep it `Off` unless the application needs external entities: with `On` a request can make the server read local files (XXE). With `Off`, `@validateDTD` and `@validateSchema` cannot read their DTD or schema file either, and report a failed validation (`XML: Failed to load DTD: ...` in the debug log): they need `On`. Needs the `libxml2` feature (on by default).

## Processing phases

Every rule belongs to one phase, named by its [phase](#phase) action. A phase is a point of the HTTP exchange at which the server gives the engine what it has so far, and the engine runs the rules of that phase on it. All rules of phase 1 run before any rule of phase 2, wherever they are written in the configuration.

| Phase | Name | Runs when | What is new in it |
|---|---|---|---|
| 1 | request headers | the request line and all request headers are read, before the body | [REQUEST_LINE](#request_line), [REQUEST_METHOD](#request_method), [REQUEST_URI](#request_uri), [REQUEST_HEADERS](#request_headers), [REQUEST_COOKIES](#request_cookies), [ARGS_GET](#args_get), [ARGS](#args) (the query string), [REMOTE_ADDR](#remote_addr), the `TX` keys the server sets |
| 2 | request body | the request body is read and parsed | [REQUEST_BODY](#request_body), [ARGS_POST](#args_post), [ARGS](#args) (the body too), [FILES](#files), [XML](#xml), [REQBODY_ERROR](#reqbody_error), [FULL_REQUEST](#full_request) |
| 3 | response headers | the response status and headers are ready, before they are sent | [RESPONSE_STATUS](#response_status), [RESPONSE_PROTOCOL](#response_protocol), [RESPONSE_HEADERS](#response_headers), [RESPONSE_CONTENT_TYPE](#response_content_type) |
| 4 | response body | the response body is read, to its end or to its limit | [RESPONSE_BODY](#response_body), [RESPONSE_CONTENT_LENGTH](#response_content_length), [OUTBOUND_DATA_ERROR](#outbound_data_error) |
| 5 | logging | the transaction is over, just before the audit log entry is written | nothing new: every variable keeps its last value |

A variable is empty, and a collection has no entries, in the phases before the one that fills it; each entry of [Variables](#variables) says "Available from". What a rule writes ([TX](#tx), the persistent collections) is there for every later rule of the transaction.

The engine does not run phases by itself: the server calls it once for each (`msc_process_request_headers`, `msc_process_request_body`, `msc_process_response_headers`, `msc_process_response_body`, `msc_process_logging` in the C API) and asks after each call whether a rule interrupted the transaction. With [SecRuleEngine](#secruleengine) `Off` no rule of any phase runs.

There is also `phase:0`, the connection: its rules run when the engine is told the addresses and ports of the client and the server (`msc_process_connection`), before the request line is known. They see the addresses and ports ([REMOTE_ADDR](#remote_addr), [REMOTE_PORT](#remote_port), [SERVER_ADDR](#server_addr), [SERVER_PORT](#server_port)) and [UNIQUE_ID](#unique_id), and nothing of the request. nginx runs it right before phase 1.

### Phase 1: request headers

Rules see the request line, the headers, the cookies and the arguments of the query string. The body is not read yet: `ARGS` has no body argument, and `REQUEST_BODY` and `FILES` are empty.

This is the place for what must be decided before the body is handled: `ctl:requestBodyAccess`, `ctl:requestBodyProcessor`, the `ctl:ruleRemove...` options for the rules that follow, [initcol](#initcol), and denying by address, method or header. A disruptive action answers the request before its body is read; with nginx the request never reaches the backend.

### Phase 2: request body

Rules see the whole request: the body as [REQUEST_BODY](#request_body), and its arguments, files or XML document as the body processor read them. Most rules of a rule set are here.

The phase runs for every request, also one without a body. With [SecRequestBodyAccess](#secrequestbodyaccess) `Off` (or `ctl:requestBodyAccess=Off`) it still runs, on everything but the body. nginx reads the whole body before it runs the phase. A disruptive action answers the request in place of the backend, which does not get it.

### Phase 3: response headers

Rules see the status and the headers of the response, and still every variable of the request. The backend has already handled the request: a disruptive action here hides the response, it does not undo what the request did.

With nginx, a `deny` or `redirect` of phase 3 replaces the response of the backend at once: the client gets the page nginx has for the status (or the `error_page` of the site), with `Connection: close`, and nothing of the backend's headers or body.

### Phase 4: response body

Rules see [RESPONSE_BODY](#response_body) when the body is inspected: [SecResponseBodyAccess](#secresponsebodyaccess) `On` and a content type listed in [SecResponseBodyMimeType](#secresponsebodymimetype). The rules of the phase run for every other response too, with an empty `RESPONSE_BODY`. nginx runs the phase at the end of the body, or as soon as the body passes [SecResponseBodyLimit](#secresponsebodylimit).

What a disruptive action can still do depends on the server. nginx holds a response whose body is inspected until the phase has run, so a `deny` replaces it whole, with a status of its own. A response whose body is not inspected is sent as it comes: its headers are out when phase 4 runs, and a `deny` can only cut the connection. A rule that does not read the body belongs in phase 3.

The [challenge](#challenge) action is refused in a rule of phase 3, 4 or 5: no page can answer the request any more.

### Phase 5: logging

Rules run when nothing can be changed for the client. They run for every transaction: also one that a rule interrupted, and one that [allow](#allow) let through. The audit log entry is written after them, so they can still set what it has (`ctl:auditEngine`, `ctl:auditLogParts`, the `sanitize...` actions), update persistent collections and log.

A disruptive action has no effect here. nginx runs the phase in its log phase, after the response is sent and the access log line is written, and reads no interruption from it.

### Order of the rules, and what crosses a phase

- **Order.** Within a phase, rules run in the order in which the configuration was loaded, an [Include](#include)d file in place. A chain runs as one rule, at the place of its first rule. When several configurations make one rule set, see [Configuration directives](#configuration-directives) for whose rules come first.
- **Interruption.** When a disruptive action interrupts the transaction, the remaining rules of the phase do not run. The server then answers the client; of the later phases, nginx runs phase 5 only.
- **`skip`.** [skip](#skip) counts rules of its own phase. What it has not skipped at the end of the phase is forgotten: it never skips rules of the next phase.
- **`skipAfter`.** A [SecMarker](#secmarker) stands at its place in every phase, and [skipAfter](#skipafter) skips to it in the current phase. When the marker is written before the rule, the skip goes on in the next phases until it reaches the marker there. When no marker of that name exists, the skip ends with its phase.
- **`allow`.** [allow](#allow) skips the rest of its phase and every later phase but phase 5. `allow:request` skips the rest of the request phases (1 and 2) and leaves phases 3 and 4. `allow:phase` skips the rest of its phase only.
- **`ctl`.** What a [ctl](#ctl) action changes holds for the rest of the transaction, in every later phase.

### A rule without a phase

A rule without a `phase` action is a rule of phase 1: it does not see the request body. Write the phase in every rule.

[SecDefaultAction](#secdefaultaction) does not change this. Its `phase` says for which phase's rules the directive is (phase 1 when it has none); it gives no phase to a rule. A rule inside a chain is always in the phase of the first rule of its chain.

## Variables

The first argument of `SecRule` names what the rule inspects. A variable is either a **single value** (`REQUEST_METHOD`) or a **collection** of entries, each with a key and a value (`ARGS`, `REQUEST_HEADERS`). The operator runs once for every value the targets give.

| Written | What the rule inspects |
|---|---|
| `REQUEST_URI` | the value of a single variable |
| `ARGS` | every entry of a collection |
| `ARGS:id` or `ARGS.id` | the entries whose key is `id` |
| `ARGS:'user name'` | the same, for a key with a space, a comma or a `\|` in it. A quote that is not closed, text after the closing quote and a quoted key that starts with `/` refuse the configuration (`Invalid collection key selector`). |
| `ARGS:/^id_/` | the entries whose key matches the regular expression |
| `&ARGS`, `&ARGS:id` | one value: the number of entries selected |
| `ARGS\|!ARGS:id`, `ARGS\|!ARGS:/^id_/` | `ARGS` without the entries excluded |
| `ARGS\|REQUEST_HEADERS:User-Agent` | several targets, one after the other |

- **Names.** A variable name is read in any case: `args` is `ARGS`. A name the engine does not know, and a selector on a single value (`REQUEST_METHOD:x`), refuse the configuration: "Expecting a variable, got: ...".
- **Keys.** The keys of the collections filled from the request and the response (`ARGS`, `REQUEST_HEADERS`, `REQUEST_COOKIES`, `FILES`, `GEO`, ...), of [`TX`](#tx) and of the persistent collections are compared ignoring ASCII case: `ARGS:ID` selects the argument `id`. Three variables differ: the keys of [`RULE`](#rule) are lower case and compared exactly, the names of [`ENV`](#env) are compared exactly, and the selector of [`XML`](#xml) is an XPath expression.
- **Regular expressions.** `VAR:/regex/` is a PCRE2 expression, matched ignoring case against each key, anywhere in it unless it is anchored. It cannot hold white space or `"`; one with a `|` in it is written in single quotes (`ARGS:'/^(a|b)$/'`), and ends at the first `/'`. An expression that does not compile refuses the configuration.
- **Counting.** `&VAR` gives the number of values as a decimal number, `0` for a collection without entries or a key that is not there. A single value counts as `1` even when it is empty.
- **Excluding.** `!ARGS:id` removes the key `id` (compared ignoring case) from every `ARGS` target of the rule, wherever it is written in the list; `!ARGS:/regex/` removes the keys the expression matches; `!ARGS` removes the target `ARGS` itself. An exclusion only applies to targets of the same collection.
- **Order.** A collection filled from the request is visited in the order of the request: the first argument first, the first header first. Under one key (`ARGS:id`) the most recent value comes first. `TX` is visited in the order of its names.
- **Empty and absent.** A single value that was not set is an empty string, and the operator runs on it. A collection without entries gives no value: the operator does not run and the rule does not match, also with a negated operator. Test for absence with a count: `SecRule &REQUEST_HEADERS:Host "@eq 0" ...`.
- **Phases.** "Available from" in the entries below is the first of the [Processing phases](#processing-phases) in which the variable has its value. Before it, a single value is empty and a collection has no entries.

Values are the bytes the server gave, decoded only where an entry says so. [Transformation functions](#transformation-functions) change the value a rule inspects, not the variable. A variable can also be written into a string of a rule as `%{VAR}`: see [Macro expansion](#macro-expansion).

| Purpose | Variables |
|---|---|
| Request line | [REQUEST_LINE](#request_line), [REQUEST_METHOD](#request_method), [REQUEST_PROTOCOL](#request_protocol), [REQUEST_URI](#request_uri), [REQUEST_URI_RAW](#request_uri_raw), [REQUEST_FILENAME](#request_filename), [REQUEST_BASENAME](#request_basename), [PATH_INFO](#path_info), [QUERY_STRING](#query_string) |
| Request headers and cookies | [REQUEST_HEADERS](#request_headers), [REQUEST_HEADERS_NAMES](#request_headers_names), [REQUEST_COOKIES](#request_cookies), [REQUEST_COOKIES_NAMES](#request_cookies_names), [AUTH_TYPE](#auth_type), [REMOTE_USER](#remote_user) |
| Arguments | [ARGS](#args), [ARGS_NAMES](#args_names), [ARGS_GET](#args_get), [ARGS_GET_NAMES](#args_get_names), [ARGS_POST](#args_post), [ARGS_POST_NAMES](#args_post_names), [ARGS_COMBINED_SIZE](#args_combined_size) |
| Request body and its parsing | [REQUEST_BODY](#request_body), [REQUEST_BODY_LENGTH](#request_body_length), [FULL_REQUEST](#full_request), [FULL_REQUEST_LENGTH](#full_request_length), [XML](#xml), [REQBODY_PROCESSOR](#reqbody_processor), [REQBODY_ERROR](#reqbody_error), [REQBODY_ERROR_MSG](#reqbody_error_msg), [REQBODY_PROCESSOR_ERROR](#reqbody_processor_error), [REQBODY_PROCESSOR_ERROR_MSG](#reqbody_processor_error_msg), [INBOUND_DATA_ERROR](#inbound_data_error), [URLENCODED_ERROR](#urlencoded_error) |
| Files and multipart bodies | [FILES](#files), [FILES_NAMES](#files_names), [FILES_SIZES](#files_sizes), [FILES_COMBINED_SIZE](#files_combined_size), [FILES_TMPNAMES](#files_tmpnames), [FILES_TMP_CONTENT](#files_tmp_content), [MULTIPART_NAME](#multipart_name), [MULTIPART_FILENAME](#multipart_filename), [MULTIPART_FILENAME_CHARSET](#multipart_filename_charset), [MULTIPART_FILENAME_LANGUAGE](#multipart_filename_language), [MULTIPART_PART_HEADERS](#multipart_part_headers), [MULTIPART_STRICT_ERROR](#multipart_strict_error), [MULTIPART_UNMATCHED_BOUNDARY](#multipart_unmatched_boundary), [MULTIPART_BOUNDARY_QUOTED](#multipart_boundary_quoted), [MULTIPART_BOUNDARY_WHITESPACE](#multipart_boundary_whitespace), [MULTIPART_CRLF_LF_LINES](#multipart_crlf_lf_lines), [MULTIPART_DATA_AFTER](#multipart_data_after), [MULTIPART_DATA_BEFORE](#multipart_data_before), [MULTIPART_DUPLICATE_PART_HEADER](#multipart_duplicate_part_header), [MULTIPART_FILE_LIMIT_EXCEEDED](#multipart_file_limit_exceeded), [MULTIPART_HEADER_FOLDING](#multipart_header_folding), [MULTIPART_INVALID_HEADER_FOLDING](#multipart_invalid_header_folding), [MULTIPART_INVALID_PART](#multipart_invalid_part), [MULTIPART_INVALID_QUOTING](#multipart_invalid_quoting), [MULTIPART_LF_LINE](#multipart_lf_line), [MULTIPART_MISSING_SEMICOLON](#multipart_missing_semicolon), [MULTIPART_SEMICOLON_MISSING](#multipart_semicolon_missing) |
| Response | [RESPONSE_STATUS](#response_status), [STATUS](#status), [STATUS_LINE](#status_line), [RESPONSE_PROTOCOL](#response_protocol), [RESPONSE_HEADERS](#response_headers), [RESPONSE_HEADERS_NAMES](#response_headers_names), [RESPONSE_CONTENT_TYPE](#response_content_type), [RESPONSE_CONTENT_LENGTH](#response_content_length), [RESPONSE_BODY](#response_body), [OUTBOUND_DATA_ERROR](#outbound_data_error) |
| Connection and server | [REMOTE_ADDR](#remote_addr), [REMOTE_HOST](#remote_host), [REMOTE_PORT](#remote_port), [SERVER_ADDR](#server_addr), [SERVER_NAME](#server_name), [SERVER_PORT](#server_port), [GEO](#geo), [ENV](#env) |
| Time | [TIME](#time), [TIME_DAY](#time_day), [TIME_EPOCH](#time_epoch), [TIME_HOUR](#time_hour), [TIME_MIN](#time_min), [TIME_MON](#time_mon), [TIME_SEC](#time_sec), [TIME_WDAY](#time_wday), [TIME_YEAR](#time_year), [DURATION](#duration) |
| Rule and match information | [MATCHED_VAR](#matched_var), [MATCHED_VAR_NAME](#matched_var_name), [MATCHED_VARS](#matched_vars), [MATCHED_VARS_NAMES](#matched_vars_names), [RULE](#rule), [HIGHEST_SEVERITY](#highest_severity) |
| Transaction and persistent collections | [TX](#tx), [IP](#ip), [GLOBAL](#global), [RESOURCE](#resource), [SESSION](#session), [USER](#user), [SESSIONID](#sessionid), [USERID](#userid), [WEBAPPID](#webappid) |
| Engine and status | [UNIQUE_ID](#unique_id), [MODSEC_BUILD](#modsec_build), [MSC_PCRE_ERROR](#msc_pcre_error), [MSC_PCRE_LIMITS_EXCEEDED](#msc_pcre_limits_exceeded), [WEBSERVER_ERROR_LOG](#webserver_error_log) |
| Additions of this engine | [OPENAPI_ERROR](#openapi_error), [OPENAPI_ERROR_MSG](#openapi_error_msg), [OPENAPI_OPERATION](#openapi_operation), [OPENAPI_UNMATCHED](#openapi_unmatched), [OPENAPI_VIOLATIONS](#openapi_violations), [CHALLENGE_TOKEN](#challenge_token) |

A value the server knows and the request does not have, such as a TLS fingerprint of the client (JA3, JA4), has no variable of its own: the connector gives it to the rules as a key of [`TX`](#tx).

### ARGS

Every argument of the request: those of the query string and, from phase 2, those of the request body.

**Type:** collection, keyed by argument name.

**Available from:** phase 1 for the query string, phase 2 for the body.

**Example:** `SecRule ARGS "@detectSQLi" "id:1000,phase:2,deny,status:403"`

Where the arguments come from:

- **The query string and a URL-encoded body** are split at `&` (or the character of `SecArgumentSeparator`), and each piece at its first `=`. The name and the value are percent-decoded, and a `+` is a space. An escape that is not valid stays as it is written and sets [URLENCODED_ERROR](#urlencoded_error). A piece without `=` is a name with an empty value.
- **A `multipart/form-data` body** gives one argument for each part that is not a file: the name of the part and its content, as sent.
- **A JSON body** gives one argument for each scalar, named after its path: `{"user":{"name":"x"},"ids":[7]}` gives `json.user.name` and `json.ids.array_0`. An empty key is `empty-key`. A number is its text as written, a boolean `true` or `false`, and `null` an empty value. The JSON processor runs only when a rule chooses it with `ctl:requestBodyProcessor=JSON`.
- **An XML body** gives one argument for each leaf element, named `xml.root.child`, when `SecParseXmlIntoArgs` is `On` or `OnlyArgs`. The XML processor too is chosen with `ctl:requestBodyProcessor=XML`.

The arguments of JSON and XML bodies are in `ARGS` only, not in [ARGS_POST](#args_post). With `SecArgumentsLimit`, the arguments of the query string, of a URL-encoded body and of a JSON or XML body beyond the limit are not added. The names and values of the arguments of one JSON or XML body may total 8 times the size of the body (64 KiB for a body smaller than 8 KiB); past that, parsing stops and [REQBODY_ERROR](#reqbody_error) is 1. Without access to the request body (`SecRequestBodyAccess Off`, `ctl:requestBodyAccess=Off`) the body is not parsed and gives no argument in any phase.

**Differs from libmodsecurity:** the entries are visited in the order of the request, where libmodsecurity visits them in the order of a hash table. libmodsecurity up to 3.0.17 parses the body, and fills `ARGS` from it for phases 3 to 5, even without access to the request body.

### ARGS_COMBINED_SIZE

The sum of the lengths of the names and the values of the arguments, in bytes after decoding, as a decimal number.

**Type:** single value.

**Available from:** phase 1; it grows with the arguments of the body in phase 2.

**Example:** `SecRule ARGS_COMBINED_SIZE "@gt 64000" "id:1001,phase:2,deny,status:413"`

It counts the arguments of the query string and of URL-encoded, JSON and XML bodies, and the form fields of a multipart body (not its files). For a request without arguments it is empty, not `0`.

**Differs from libmodsecurity:** the value is a whole number (`8`), where libmodsecurity writes `8.000000`. Up to 3.0.18, the form fields of a multipart body were not counted.

### ARGS_GET

The arguments of the query string. See [ARGS](#args) for how they are read.

**Type:** collection, keyed by argument name.

**Available from:** phase 1.

**Example:** `SecRule ARGS_GET:id "!@rx ^\d+$" "id:1002,phase:1,deny,status:400"`

**Differs from libmodsecurity:** visited in the order of the query string.

### ARGS_GET_NAMES

The names of the arguments of the query string. An argument sent twice is there twice.

**Type:** collection; the key and the value of an entry are both the name.

**Available from:** phase 1.

**Example:** `SecRule ARGS_GET_NAMES "@rx [^\w.-]" "id:1003,phase:1,deny,status:400"`

### ARGS_NAMES

The names of the arguments in [ARGS](#args).

**Type:** collection; the key and the value of an entry are both the name.

**Available from:** phase 1 for the query string, phase 2 for the body.

**Example:** `SecRule ARGS_NAMES "@rx ^(?:cmd|exec)$" "id:1004,phase:2,deny,status:403"`

### ARGS_POST

The arguments of a URL-encoded request body and the form fields of a multipart body. See [ARGS](#args) for how they are read.

**Type:** collection, keyed by argument name.

**Available from:** phase 2.

**Example:** `SecRule ARGS_POST:password "@rx ^.{0,7}$" "id:1005,phase:2,deny,status:400"`

The arguments of a JSON or XML body are not here, only in [ARGS](#args). The form fields of a multipart body are added only when the body was parsed to its final boundary. Without access to the request body the collection is empty.

**Differs from libmodsecurity:** visited in the order of the body. libmodsecurity up to 3.0.17 fills it for phases 3 to 5 even without access to the request body.

### ARGS_POST_NAMES

The names of the arguments in [ARGS_POST](#args_post).

**Type:** collection; the key and the value of an entry are both the name.

**Available from:** phase 2.

**Example:** `SecRule &ARGS_POST_NAMES "@gt 255" "id:1006,phase:2,deny,status:400"`

### AUTH_TYPE

The first word of the `Authorization` request header, as sent: `Basic`, `Bearer`, `Digest`. Empty without the header.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule AUTH_TYPE "@streq Basic" "id:1007,phase:1,deny,status:403,msg:'Basic authentication is not accepted'"`

### CHALLENGE_TOKEN

A new token of the JavaScript challenge for the client of the transaction. Every evaluation makes a new one.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecAction "id:1008,phase:1,deny,status:403,setvar:tx.challenge=%{CHALLENGE_TOKEN}"`

The token is `1.<time>.<difficulty>.<mac>`. The mac is an HMAC-SHA256 over the time, the difficulty (`SecChallengeDifficulty`), the address of the client (the /64 of an IPv6 address) and its `User-Agent`, under `SecChallengeKey` or, without it, a key the process makes. A browser sends the token back with a proof of work in the cookie `msc_pass`, which `@verifyChallenge` checks. The `challenge` action does both steps; the variable is for rules that do them by hand. See [the JavaScript challenge](challenge.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### DURATION

The time since the transaction was created, in seconds with six decimals: `0.001742`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule DURATION "@ge 2" "id:1009,phase:5,pass,log,msg:'Slow transaction: %{DURATION} s'"`

The time is measured on the monotonic clock and includes the time the transaction waited (for the request body, for the backend). The numeric operators read the whole seconds: `@ge 2` matches from two seconds on.

**Differs from libmodsecurity:** libmodsecurity gives the CPU time the whole process used since the transaction was created, which does not advance while a request waits and counts the work of other requests.

### ENV

The environment variables of the server process, and the variables the `setenv` action set in this transaction. A variable set with `setenv` replaces one of the process with the same name.

**Type:** collection, keyed by variable name. The name is compared exactly: `ENV:path` is not `ENV:PATH`.

**Available from:** phase 1.

**Example:** `SecRule ENV:DEPLOYMENT "@streq staging" "id:1010,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"`

`ENV` without a key is every variable, in the order of the names. `ENV:/text/` is not a regular expression: the text between the slashes is taken as a name.

**Differs from libmodsecurity:** `setenv` sets the variable for the transaction only. In libmodsecurity it changes the environment of the process, so every later transaction sees it.

### FILES

The file names of the files uploaded in a `multipart/form-data` body, as the client sent them.

**Type:** collection, keyed by the name of the form field.

**Available from:** phase 2.

**Example:** `SecRule FILES "@rx \.(?:php\d?|phtml|jsp|exe)$" "id:1011,phase:2,t:lowercase,deny,status:403"`

A part is a file when its `Content-Disposition` has a `filename` that is not empty; a part with `filename*` alone is a form field, in `ARGS`, and sets [MULTIPART_INVALID_PART](#multipart_invalid_part). When a part has both `filename` and `filename*` there is an entry for each name, the decoded `filename*` first (one entry when they are the same), and when the two differ `TX:MSC_MULTIPART_FILENAME_MISMATCH` is 1, which rule 200005 of `modsecurity.conf-recommended` denies. The `FILES*` collections are filled only when the body was parsed to its final boundary; a body cut short gives none (and sets [REQBODY_ERROR](#reqbody_error)).

**Differs from libmodsecurity:** visited in the order of the body, and `filename*` before `filename`. Up to 3.0.18, `filename*` alone made a part a file, and only its name was reported when the part had both.

### FILES_COMBINED_SIZE

The sum of the sizes of the uploaded files, in bytes. Empty for a body without files.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule FILES_COMBINED_SIZE "@gt 10485760" "id:1012,phase:2,deny,status:413"`

**Differs from libmodsecurity:** the sum is kept in 64 bits. In libmodsecurity it wraps around past 2 GB and turns negative.

### FILES_NAMES

The names of the form fields that hold the uploaded files.

**Type:** collection; the key and the value of an entry are both the field name.

**Available from:** phase 2.

**Example:** `SecRule FILES_NAMES "!@within avatar attachment" "id:1013,phase:2,deny,status:400"`

### FILES_SIZES

The size of each uploaded file, in bytes.

**Type:** collection, keyed by the name of the form field.

**Available from:** phase 2.

**Example:** `SecRule FILES_SIZES:avatar "@gt 1048576" "id:1014,phase:2,deny,status:413"`

### FILES_TMP_CONTENT

The content of each uploaded file.

**Type:** collection, keyed by the name of the form field.

**Available from:** phase 2.

**Example:** `SecRule FILES_TMP_CONTENT "@rx <\?php" "id:1015,phase:2,deny,status:403"`

The content is there only when the files are written to disk, with `SecUploadKeepFiles On` or `SecTmpSaveUploadedFiles On`. Otherwise every file has an entry with an empty value. The value is the file as it is saved, with its line breaks.

**Differs from libmodsecurity:** libmodsecurity up to 3.0.17 gave the content without the line breaks between its lines.

### FILES_TMPNAMES

The paths of the temporary files the uploaded files were written to.

**Type:** collection; the key and the value of an entry are both the path.

**Available from:** phase 2.

**Example:** `SecRule &FILES_TMPNAMES "@gt 0" "id:1016,phase:2,pass,log,msg:'Upload saved as %{FILES_TMPNAMES}'"`

The key of an entry is the name of the form field, as in the other `FILES*` collections, and its value is the path: `FILES_TMPNAMES:avatar` is the file of the field `avatar`. Files are written only with `SecUploadKeepFiles On` or `SecTmpSaveUploadedFiles On`, to the directory of `SecUploadDir`; without them the collection is empty. The files are deleted when the transaction ends, unless `SecUploadKeepFiles On` keeps them. This is the target for the `@inspectFile` operator, which gives each path to a script or a program.

### FULL_REQUEST

The request in one value: the request line, an empty line, each header as `Name: value` on a line of its own, in the order they were sent, an empty line, then the body as it is kept.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule FULL_REQUEST "@contains <!ENTITY" "id:1017,phase:2,deny,status:403"`

Without access to the request body (`SecRequestBodyAccess Off`, `ctl:requestBodyAccess=Off`) it is everything but the body.

**Differs from libmodsecurity:** up to 3.0.18, the headers, two line feeds and the body, without the request line, and empty without access to the body. 3.0.19 has the layout described here.

### FULL_REQUEST_LENGTH

The length of [FULL_REQUEST](#full_request) in bytes: the request line and the headers count, so a long query string does.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule FULL_REQUEST_LENGTH "@gt 1048576" "id:1018,phase:2,deny,status:413"`

### GEO

What the `@geoLookup` operator found about an address in the databases of `SecGeoLookupDb` and `SecAsnLookupDb`. It needs the `maxmind` feature, which is in the default build.

**Type:** collection, keyed by field name.

**Available from:** the first rule after one whose `@geoLookup` found the address.

**Example:**

```apache
SecRule REMOTE_ADDR "@geoLookup" "id:1019,phase:1,pass,nolog"
SecRule GEO:COUNTRY_CODE "@within KP SY" "id:1020,phase:1,deny,status:403"
```

| Key | Value |
|---|---|
| `COUNTRY_CODE` | the ISO code of the country, two letters |
| `COUNTRY_NAME` | the name of the country, in English |
| `COUNTRY_CONTINENT` | the name of the continent, in English |
| `CITY` | the name of the city, in English |
| `POSTAL_CODE` | the postal code |
| `LATITUDE`, `LONGITUDE` | the coordinates, with six decimals |
| `ASN` | the number of the autonomous system, in decimal |
| `ASN_ORG` | the organization of the autonomous system |

A key is there only when the database has the field for the address. A second lookup in the same transaction adds its entries to those of the first; `GEO:COUNTRY_CODE` then gives the most recent first.

**Differs from libmodsecurity:** `ASN` and `ASN_ORG`, and the directive `SecAsnLookupDb`, are not in libmodsecurity. Only MaxMind databases are read, not the legacy GeoIP format (and its keys such as `COUNTRY_CODE3` and `REGION`).

### GLOBAL

The persistent collection shared by every client. The record is named with `initcol:global=<key>`. See [Persistent storage](#persistent-storage).

**Type:** collection, keyed by variable name.

**Available from:** the rule that names the record with `initcol`.

**Example:**

```apache
SecAction "id:1021,phase:1,pass,nolog,initcol:global=global"
SecRule GLOBAL:lockdown "@eq 1" "id:1022,phase:1,deny,status:503"
```

### HIGHEST_SEVERITY

The highest severity of the rules that matched so far in the transaction: the lowest number, from `0` (emergency) to `7` (debug). `255` until a rule with a `severity` action matched.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule HIGHEST_SEVERITY "@le 2" "id:1023,phase:2,deny,status:403,msg:'A critical rule matched'"`

### INBOUND_DATA_ERROR

`1` when the request body is larger than `SecRequestBodyLimit`, or larger than `SecRequestBodyNoFilesLimit` without its files; `0` otherwise.

**Type:** single value.

**Available from:** phase 2 (empty in phase 1).

**Example:** `SecRule INBOUND_DATA_ERROR "@eq 1" "id:1024,phase:2,deny,status:413,msg:'Request body too large'"`

**Differs from libmodsecurity:** with `SecRequestBodyLimitAction Reject` and an engine that only detects, the body is kept up to the limit and the rules see that part. libmodsecurity drops the piece that crosses the limit.

### IP

The persistent collection for a client address, by convention. The record is named with `initcol:ip=<key>`. See [Persistent storage](#persistent-storage).

**Type:** collection, keyed by variable name.

**Available from:** the rule that names the record with `initcol`.

**Example:**

```apache
SecAction "id:1025,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1,expirevar:ip.hits=60"
SecRule IP:hits "@gt 100" "id:1026,phase:1,deny,status:429"
```

### MATCHED_VAR

The value the operator matched most recently in the rule being evaluated, after the transformations of the rule.

**Type:** single value.

**Available from:** the first match of a rule, until the rule (with its chain) is done.

**Example:**

```apache
SecRule ARGS "@rx ^https?://" "id:1027,phase:2,deny,status:403,chain"
    SecRule MATCHED_VAR "!@beginsWith https://www.example.com/"
```

The four `MATCHED_*` variables belong to one rule and the rules chained to it: they are cleared before the next rule starts. Use them in a chained rule, or as macros in the actions of the rule that matched (`logdata:'%{MATCHED_VAR}'`).

### MATCHED_VAR_NAME

The full name of the variable the operator matched most recently: `ARGS:id`, `REQUEST_HEADERS:User-Agent`, `REQUEST_URI`. A key is spelled as the request has it.

**Type:** single value.

**Available from:** the first match of a rule, until the rule (with its chain) is done.

**Example:** `SecRule ARGS "@detectXSS" "id:1028,phase:2,deny,status:403,logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"`

A variable of a persistent collection is named with its record and the `SecWebAppId`: `IP:203.0.113.7::app::hits`.

**Differs from libmodsecurity:** the values of [UNIQUE_ID](#unique_id), [REQBODY_PROCESSOR_ERROR_MSG](#reqbody_processor_error_msg), [WEBAPPID](#webappid) and [REMOTE_USER](#remote_user) are named as rules write them. libmodsecurity names them `UNIQUEID`, `PROCESSOR_ERROR_MSG`, an empty name and `REQUEST_HEADERS:Authorization`.

### MATCHED_VARS

Every value the rule being evaluated, and the rules of its chain before it, matched so far, after transformations.

**Type:** collection, keyed by the full name of the variable matched (`ARGS:id`).

**Available from:** the first match of a rule, until the rule (with its chain) is done.

**Example:**

```apache
SecRule ARGS_NAMES "@rx ^url" "id:1029,phase:2,deny,status:403,chain"
    SecRule ARGS "@rx ^file:" "chain"
    SecRule &MATCHED_VARS "@ge 2"
```

### MATCHED_VARS_NAMES

The full names of the variables in [MATCHED_VARS](#matched_vars).

**Type:** collection; the key and the value of an entry are both the full name.

**Available from:** the first match of a rule, until the rule (with its chain) is done.

**Example:**

```apache
SecRule ARGS "@detectSQLi" "id:1030,phase:2,deny,status:403,chain"
    SecRule MATCHED_VARS_NAMES "!@rx ^ARGS:(?:comment|body)$"
```

### MODSEC_BUILD

The version of the engine as a number: the major, minor and patch numbers in two digits each, then `100`. Version 3.0.18 is `030018100`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule MODSEC_BUILD "@lt 030018100" "id:1031,phase:1,pass,log,msg:'This rule set needs ModSecurity 3.0.18'"`

### MSC_PCRE_ERROR

`1` once a regular expression of `@rx` or `@rxGlobal` failed in the transaction: it hit the match limit of `SecPcreMatchLimit`, another PCRE2 error occurred, or an expression built from a macro did not compile. `0` until then.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule MSC_PCRE_ERROR "@eq 1" "id:1032,phase:5,pass,log,msg:'A regular expression failed'"`

A value on which the search fails does not match, with a negated operator (`!@rx`) either. `TX:MSC_PCRE_ERROR` is set to `1` at the same time.

### MSC_PCRE_LIMITS_EXCEEDED

`1` once a regular expression search hit the match limit (`SecPcreMatchLimit`) in the transaction; `0` until then. [MSC_PCRE_ERROR](#msc_pcre_error) is `1` as well.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule MSC_PCRE_LIMITS_EXCEEDED "@eq 1" "id:1033,phase:2,deny,status:403,msg:'PCRE match limit exceeded'"`

`TX:MSC_PCRE_LIMITS_EXCEEDED` is set to `1` at the same time.

### MULTIPART_BOUNDARY_QUOTED

`1` when the boundary in the `Content-Type` header of a multipart body is in double quotes, `0` when it is not.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_BOUNDARY_QUOTED "@eq 1" "id:1034,phase:2,deny,status:400"`

The `MULTIPART_*` flags are set when a `multipart/form-data` body is parsed, and are empty for any other request. Each flag that is `1` also sets [MULTIPART_STRICT_ERROR](#multipart_strict_error), except [MULTIPART_CRLF_LF_LINES](#multipart_crlf_lf_lines) and [MULTIPART_UNMATCHED_BOUNDARY](#multipart_unmatched_boundary).

### MULTIPART_BOUNDARY_WHITESPACE

`1` when the `Content-Type` header of a multipart body has white space between `boundary` and `=`, or right after the `=`; `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_BOUNDARY_WHITESPACE "@eq 1" "id:1035,phase:2,deny,status:400"`

### MULTIPART_CRLF_LF_LINES

`1` when a multipart body has both lines that end with CR LF and lines that end with LF alone; `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_CRLF_LF_LINES "@eq 1" "id:1036,phase:2,deny,status:400"`

### MULTIPART_DATA_AFTER

`1` when a multipart body has data after its final boundary; `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_DATA_AFTER "@eq 1" "id:1037,phase:2,deny,status:400"`

### MULTIPART_DATA_BEFORE

`1` when a multipart body has data before its first boundary; `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_DATA_BEFORE "@eq 1" "id:1038,phase:2,deny,status:400"`

### MULTIPART_DUPLICATE_PART_HEADER

`1` when a part of a multipart body has the same header twice, or its `Content-Disposition` has `name`, `filename` or `filename*` twice; `0` otherwise. The body is then in error ([REQBODY_ERROR](#reqbody_error) is 1).

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_DUPLICATE_PART_HEADER "@eq 1" "id:1039,phase:2,deny,status:400"`

**Differs from libmodsecurity:** a parameter given twice is refused also when the first one is empty (`filename=""; filename="x.php"`), which libmodsecurity accepts with the second value.

### MULTIPART_FILE_LIMIT_EXCEEDED

`1` when a multipart body has more files than `SecUploadFileLimit`. For any other body it is not set: empty, not `0`.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_FILE_LIMIT_EXCEEDED "@eq 1" "id:1040,phase:2,deny,status:413"`

With a limit of N, N files are processed whole; the file after them is counted but not written, and sets this flag, [MULTIPART_STRICT_ERROR](#multipart_strict_error) and [REQBODY_ERROR](#reqbody_error).

**Differs from libmodsecurity:** libmodsecurity has the variable and never sets it. It also sets the error for a body with exactly N files, which this engine accepts.

### MULTIPART_FILENAME

The file name of each part of a multipart body that has one, as soon as the header of the part is read.

**Type:** collection, keyed by the name of the form field.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_FILENAME "@rx [/\\\\]|\.\." "id:1041,phase:2,deny,status:400"`

Unlike [FILES](#files), the entries are there also for a body that is in error later on, and for a part with `filename*` alone. A part with `filename` and `filename*` has an entry for each name, the decoded `filename*` first (one entry when they are the same).

### MULTIPART_FILENAME_CHARSET

The character set of the `filename*` parameter of a part (`UTF-8` in `filename*=UTF-8''name.txt`), for the parts that have one.

**Type:** collection, keyed by the name of the form field.

**Available from:** phase 2.

**Example:**

```apache
SecRule &MULTIPART_FILENAME_CHARSET "@gt 0" "id:1042,phase:2,deny,status:400,chain"
    SecRule MULTIPART_FILENAME_CHARSET "!@within utf-8 iso-8859-1 us-ascii" "t:lowercase"
```

### MULTIPART_FILENAME_LANGUAGE

The language of the `filename*` parameter of a part (`en` in `filename*=UTF-8'en'name.txt`), for the parts that give one.

**Type:** collection, keyed by the name of the form field.

**Available from:** phase 2.

**Example:** `SecRule &MULTIPART_FILENAME_LANGUAGE "@gt 0" "id:1043,phase:2,deny,status:400"`

### MULTIPART_HEADER_FOLDING

`1` when a header of a part of a multipart body continues on a following line (a line that starts with white space); `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_HEADER_FOLDING "@eq 1" "id:1044,phase:2,deny,status:400"`

### MULTIPART_INVALID_HEADER_FOLDING

`1` when a folded header line of a part starts with white space other than a space or a tab; `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_INVALID_HEADER_FOLDING "!@eq 0" "id:1045,phase:2,deny,status:400"`

### MULTIPART_INVALID_PART

`1` when a part of a multipart body cannot be read as one, or can be read in two ways: a header line of it is refused or is longer than 4096 bytes, it has no name, a boundary comes where its data should begin, or `--` and the boundary stand inside a line. `0` otherwise.

It is also set for a part that servers do not read alike:

- `filename*` without a `filename` that is not empty, an empty `filename*` next to a `filename`, or a control character in a file name;
- a `filename*` with a percent escape that is not valid, with a character set other than `utf-8`, `iso-8859-1` or `us-ascii`, with bytes its character set does not have, or with a language that is not a language tag;
- a `Content-Type` of the part that is a multipart media type (a nested multipart body, which is not parsed: a saved web page, `multipart/related`, is refused too);
- a CR in a header line that is not the one before the LF that ends it.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_INVALID_PART "@eq 1" "id:1046,phase:2,deny,status:400"`

### MULTIPART_INVALID_QUOTING

`1` when the boundary or a `Content-Disposition` header of a part is written in a way servers read differently. `0` otherwise. What sets it:

- a value in single quotes, a quoted value that is not closed, a quote inside a value that is not quoted or inside `filename*`;
- a boundary without quotes that has another character than a letter, a digit, `+`, `_`, `-` or `.` (`boundary=----=_Part_1`, as some mail libraries write);
- a `name` in quotes with a backslash or an RFC 2047 encoded-word (`=?UTF-8?Q?id?=`) in it;
- a `name` or `filename` without quotes that has `*`, `{` or `}`, or a `name` without quotes followed by a blank;
- blanks or a `;` after the last value of the header, or anything but `; ` between a `filename` and the parameter after it.

Blanks around the `=` of `name`, `filename` or `filename*` are more than a flag: the header is refused and the body is in error ([REQBODY_ERROR](#reqbody_error)).

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_INVALID_QUOTING "@eq 1" "id:1047,phase:2,deny,status:400"`

### MULTIPART_LF_LINE

`1` when a line of a multipart body ends with LF alone instead of CR LF; `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_LF_LINE "@eq 1" "id:1048,phase:2,deny,status:400"`

### MULTIPART_MISSING_SEMICOLON

`1` when the `Content-Type` header of a multipart body has no `;` between `multipart/form-data` and `boundary`; `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_MISSING_SEMICOLON "@eq 1" "id:1049,phase:2,deny,status:400"`

### MULTIPART_NAME

The name of each part of a multipart body, as soon as the header of the part is read.

**Type:** collection; the key and the value of an entry are both the name.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_NAME "@rx [\x00-\x1f\"';=]" "id:1050,phase:2,deny,status:400"`

Unlike [ARGS_POST](#args_post) and [FILES_NAMES](#files_names), the entries are there also for a body that is in error later on.

### MULTIPART_PART_HEADERS

The header lines of the parts of a multipart body, each line whole (`Content-Type: image/jpeg`), with a folded header joined into one line. The key of an entry is the name of its part, and that name counts in the size of the body without files for each line: past [SecRequestBodyNoFilesLimit](#secrequestbodynofileslimit), or past 1 MiB of names without that directive, no more lines are added and the body is in error.

**Type:** collection, keyed by the name of the form field the part is for; a part with several headers has several entries.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_PART_HEADERS "@rx ^content-transfer-encoding:" "id:1051,phase:2,t:lowercase,deny,status:400"`

### MULTIPART_SEMICOLON_MISSING

Another name of [MULTIPART_MISSING_SEMICOLON](#multipart_missing_semicolon). Logs and [MATCHED_VAR_NAME](#matched_var_name) say `MULTIPART_MISSING_SEMICOLON`.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_SEMICOLON_MISSING "@eq 1" "id:1052,phase:2,deny,status:400"`

### MULTIPART_STRICT_ERROR

`1` when anything is unusual about a multipart body: the parser failed, or one of the flags `MULTIPART_BOUNDARY_QUOTED`, `MULTIPART_BOUNDARY_WHITESPACE`, `MULTIPART_DATA_BEFORE`, `MULTIPART_DATA_AFTER`, `MULTIPART_DUPLICATE_PART_HEADER`, `MULTIPART_HEADER_FOLDING`, `MULTIPART_LF_LINE`, `MULTIPART_MISSING_SEMICOLON`, `MULTIPART_INVALID_QUOTING`, `MULTIPART_INVALID_PART`, `MULTIPART_INVALID_HEADER_FOLDING` or `MULTIPART_FILE_LIMIT_EXCEEDED` is set. `0` otherwise.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:1053,phase:2,deny,status:400,msg:'Multipart request body failed strict validation'"`

It is empty when no multipart body was parsed, which `!@eq 0` reads as 0.

**Differs from libmodsecurity:** a body with exactly `SecUploadFileLimit` files does not set it.

### MULTIPART_UNMATCHED_BOUNDARY

Whether a multipart body has a line that looks like a boundary (it starts with `--`, however short it is, or has `--` and the boundary in it) and is not a boundary of this body.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" "id:1054,phase:2,deny,status:400"`

| Value | Meaning |
|---|---|
| `0` | no such line |
| `1` | such a line before the first boundary, or in a part with no boundary of the body after it |
| `2` | such a line in a part, and a boundary of the body after it: most likely data of the part (a PEM file starts with `-----BEGIN`) |

A rule with `@eq 1` lets files with such lines through; `!@eq 0` refuses them too.

`--` and the boundary inside a line also set [MULTIPART_INVALID_PART](#multipart_invalid_part).

**Differs from libmodsecurity:** the values are those of libmodsecurity 3.0.18, with the short lines (`--`, `--x`) that 3.0.19 counts. Up to 3.0.17 the value was `2` for every body with two boundary lines.

### OPENAPI_ERROR

`1` when the request does not conform to the operation of the OpenAPI document (`SecOpenApiSpec`) that it matched, `0` when it does. Empty when no operation matched, and without the directive. See [OpenAPI validation](openapi.md).

**Type:** single value.

**Available from:** phase 1 for the path, query, header and cookie parameters; phase 2 adds the body.

**Example:** `SecRule OPENAPI_ERROR "@eq 1" "id:1055,phase:2,deny,status:400,msg:'%{OPENAPI_ERROR_MSG}'"`

The `OPENAPI_*` variables need the `openapi` feature, which is in the default build.

**Differs from libmodsecurity:** Not in libmodsecurity.

### OPENAPI_ERROR_MSG

The messages of the OpenAPI violations found so far, separated by `; `. Empty when there is none.

**Type:** single value.

**Available from:** phase 1; phase 2 adds the messages about the body.

**Example:** `SecRule OPENAPI_ERROR_MSG "@contains is not of type" "id:1056,phase:2,deny,status:400"`

**Differs from libmodsecurity:** Not in libmodsecurity.

### OPENAPI_OPERATION

The path template of the operation of the OpenAPI document that the request matched, such as `/pets/{petId}`. Empty when none matched.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule OPENAPI_OPERATION "@streq /pets/{petId}" "id:1057,phase:1,pass,nolog,setvar:tx.is_pet_request=1"`

**Differs from libmodsecurity:** Not in libmodsecurity.

### OPENAPI_UNMATCHED

Why the request matched no operation of the OpenAPI document: `path` when no path of the document is the request's, `method` when the path has no operation for the method. Empty when an operation matched.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule OPENAPI_UNMATCHED "@streq path" "id:1058,phase:1,deny,status:404"`

**Differs from libmodsecurity:** Not in libmodsecurity.

### OPENAPI_VIOLATIONS

One entry for each way the request does not conform to its operation of the OpenAPI document.

**Type:** collection. The key is `location:target` (`query:limit`, `path:petId`, `header:X-Api-Key`, `cookie:session`, `header:content-type`, `body:`, `body:/items/0/name`). The value is the class of the violation, then a detail after a `:` when there is one (`invalid_type:expected:integer`, `missing_required`, `constraint_violation:maximum`).

**Available from:** phase 1 for the parameters; phase 2 adds the entries of the body.

**Example:** `SecRule OPENAPI_VIOLATIONS:/^query:/ "@beginsWith invalid_type" "id:1059,phase:1,deny,status:400"`

The keys and the classes are listed in [OpenAPI validation](openapi.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### OUTBOUND_DATA_ERROR

`1` when the response body is larger than `SecResponseBodyLimit`, `0` when it is not.

**Type:** single value.

**Available from:** phase 4, for a response whose body is inspected; empty otherwise.

**Example:** `SecRule OUTBOUND_DATA_ERROR "@eq 1" "id:1060,phase:4,pass,log,msg:'Response body larger than the limit'"`

A response body that is not inspected (no `SecResponseBodyAccess On`, or a content type `SecResponseBodyMimeType` does not list) is not kept and has no limit, so it never sets the variable.

**Differs from libmodsecurity:** with `SecResponseBodyLimitAction Reject` and an engine that only detects, the body is kept up to the limit and the rules see that part.

### PATH_INFO

The path of the request URI, percent-decoded: the same value as [REQUEST_FILENAME](#request_filename).

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule PATH_INFO "@contains /../" "id:1061,phase:1,deny,status:400"`

### QUERY_STRING

The query string of the request URI: what follows the first `?`, without a fragment, as sent (not decoded). Empty without a query string.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule QUERY_STRING "@rx %00" "id:1062,phase:1,deny,status:400"`

### REMOTE_ADDR

The address of the client, as the server gives it: an IPv4 address in dotted decimal, or an IPv6 address without brackets.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REMOTE_ADDR "@ipMatch 192.0.2.0/24,2001:db8::/32" "id:1063,phase:1,deny,status:403"`

It is the address of the connection as the server reports it. Behind a proxy that is the address of the proxy, unless the server replaces it (nginx: the realip module).

### REMOTE_HOST

The address of the client: the same value as [REMOTE_ADDR](#remote_addr). The engine does not look up host names.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REMOTE_HOST "@streq 127.0.0.1" "id:1064,phase:1,pass,nolog,ctl:ruleEngine=Off"`

### REMOTE_PORT

The port of the client side of the connection, as a decimal number.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REMOTE_PORT "@lt 1024" "id:1065,phase:1,pass,log,msg:'Request from a privileged port'"`

### REMOTE_USER

The user name of HTTP Basic authentication: the `Authorization` header decoded from base64, up to its first `:`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REMOTE_USER "@streq admin" "id:1066,phase:1,deny,status:403"`

The variable has no value at all, so a rule on it does not run its operator and `&REMOTE_USER` is `0`, when the request has no `Authorization` header, the header does not start with `Basic ` (written so), or the decoded text has no `:`. With several `Authorization` headers the last one is read. The engine does not check the password: the name is what the client claims.

**Differs from libmodsecurity:** the value is named `REMOTE_USER` in logs, in [MATCHED_VAR_NAME](#matched_var_name) and for target exclusions. libmodsecurity names it `REQUEST_HEADERS:Authorization`.

### REQBODY_ERROR

`1` when the request body could not be parsed by its processor, or is larger than `SecRequestBodyNoFilesLimit` without its files; `0` when it was parsed.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule REQBODY_ERROR "!@eq 0" "id:1067,phase:2,deny,status:400,msg:'Failed to parse request body',logdata:'%{REQBODY_ERROR_MSG}'"`

It is `0` for a body with no processor and for a request whose body the rules have no access to. For a URL-encoded body within the limit it stays empty, which a numeric operator reads as 0; a bad escape in such a body shows in [URLENCODED_ERROR](#urlencoded_error). An empty JSON body is not an error. A JSON or XML body larger than `SecRequestBodyNoFilesLimit` is not parsed. In a build without the `libxml2` feature every body for the XML processor is an error ("XML support was not enabled").

**Differs from libmodsecurity:** a multipart body with spaces or tabs between its final boundary and the line break, and one whose boundary has the word `boundary` in it, are not errors.

### REQBODY_ERROR_MSG

The reason [REQBODY_ERROR](#reqbody_error) is 1: `Multipart parsing error: ...`, `JSON parsing error: ...`, `XML parsing error: ...`, or `Request body excluding files is bigger than the maximum expected.` Empty when there is no error.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule REQBODY_ERROR_MSG "@contains depth limit" "id:1068,phase:2,deny,status:400"`

**Differs from libmodsecurity:** the message of the JSON processor is one line, without the line feed libmodsecurity has in it.

### REQBODY_PROCESSOR

The processor of the request body: `URLENCODED`, `MULTIPART`, `JSON` or `XML`. Empty when the body has none.

**Type:** single value.

**Available from:** phase 1.

**Example:**

```apache
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/(?:[a-z0-9.-]+\+)?json" "id:1069,phase:1,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQBODY_PROCESSOR "!@within URLENCODED MULTIPART JSON XML" "id:1070,phase:2,deny,status:415"
```

A `Content-Type` request header that starts with `application/x-www-form-urlencoded` or `multipart/form-data` (in any case) selects `URLENCODED` or `MULTIPART`. `JSON` and `XML` are selected only by a rule, with `ctl:requestBodyProcessor`, in phase 1. A body without a processor is kept ([REQUEST_BODY](#request_body)) and not parsed.

### REQBODY_PROCESSOR_ERROR

`1` when the processor of the request body failed, `0` when it did not. Unlike [REQBODY_ERROR](#reqbody_error), it is not set by a body over `SecRequestBodyNoFilesLimit`.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule REQBODY_PROCESSOR_ERROR "@eq 1" "id:1071,phase:2,deny,status:400,logdata:'%{REQBODY_PROCESSOR_ERROR_MSG}'"`

### REQBODY_PROCESSOR_ERROR_MSG

The error of the processor of the request body, when [REQBODY_PROCESSOR_ERROR](#reqbody_processor_error) is 1: the same text as [REQBODY_ERROR_MSG](#reqbody_error_msg).

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule REQBODY_PROCESSOR_ERROR_MSG "@contains Final boundary missing" "id:1072,phase:2,deny,status:400"`

**Differs from libmodsecurity:** the value is named `REQBODY_PROCESSOR_ERROR_MSG` in logs and in [MATCHED_VAR_NAME](#matched_var_name), where libmodsecurity names it `PROCESSOR_ERROR_MSG`.

### REQUEST_BASENAME

The last segment of the path: what follows the last `/` or `\` of [REQUEST_FILENAME](#request_filename). Empty when the path ends with a slash.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_BASENAME "@rx \.(?:bak|old|sql|swp)$" "id:1073,phase:1,deny,status:403"`

### REQUEST_BODY

The request body, as the bytes the client sent, up to `SecRequestBodyLimit`.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule REQUEST_BODY "@contains <!DOCTYPE" "id:1074,phase:2,deny,status:403"`

It is set for a body of any content type, also one a processor parsed. It is empty when the request has no body and when the rules have no access to the request body (`SecRequestBodyAccess Off`, `ctl:requestBodyAccess=Off`).

### REQUEST_BODY_LENGTH

The length in bytes of the request body that is kept. Empty, not `0`, when [REQUEST_BODY](#request_body) is empty.

**Type:** single value.

**Available from:** phase 2.

**Example:** `SecRule REQUEST_BODY_LENGTH "@gt 1048576" "id:1075,phase:2,deny,status:413"`

### REQUEST_COOKIES

The cookies of the request, from its `Cookie` headers.

**Type:** collection, keyed by cookie name.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_COOKIES:session "!@rx ^[A-Za-z0-9_-]{32,128}$" "id:1076,phase:1,deny,status:400"`

A `Cookie` header is split at `;`. White space before a name is dropped; the name ends at the first `=` and the value is the rest, as sent (not decoded, quotes kept). A piece without `=` is a cookie with an empty value. A piece with nothing before its `=` is a cookie with an empty name (`Cookie: a=1; =x` has two cookies), and an empty piece is nothing.

**Differs from libmodsecurity:** visited in the order of the header. Up to 3.0.18, a cookie with an empty name was skipped with its value.

### REQUEST_COOKIES_NAMES

The names of the cookies in [REQUEST_COOKIES](#request_cookies).

**Type:** collection; the key and the value of an entry are both the name.

**Available from:** phase 1.

**Example:** `SecRule &REQUEST_COOKIES_NAMES "@gt 50" "id:1077,phase:1,deny,status:400"`

### REQUEST_FILENAME

The path of the request target: its origin form (see [REQUEST_URI](#request_uri)) up to the first `?`, without a fragment, percent-decoded.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_FILENAME "@beginsWith /admin/" "id:1078,phase:1,deny,status:403"`

`+` is not decoded, and an escape that is not valid stays as written. The split at `?` is made before decoding, so `/a%3fb` is the path `/a?b`. The path is not normalised: apply `t:normalizePath` for that.

### REQUEST_HEADERS

The request headers.

**Type:** collection, keyed by header name. A header sent several times has several entries.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto nuclei" "id:1079,phase:1,deny,status:403"`

Names are as the server gives them, and values without the spaces and tabs around them (they are not part of the value of a field): `Content-Type:<TAB>text/xml` has the value `text/xml`, here and in everything read from a header (the body processor, the cookies, `AUTH_TYPE`, `SERVER_NAME`). `REQUEST_HEADERS:host` and `REQUEST_HEADERS:Host` select the same entries.

**Differs from libmodsecurity:** visited in the order the headers were sent. Up to 3.0.18, a value kept the blanks the server left around it.

### REQUEST_HEADERS_NAMES

The names of the request headers, as sent.

**Type:** collection; the key and the value of an entry are both the name.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_HEADERS_NAMES "@rx ^x-(?:original|rewrite)-url$" "id:1080,phase:1,t:lowercase,deny,status:400"`

### REQUEST_LINE

The request line: the method, the URI and the protocol, as `GET /index.html?a=1 HTTP/1.1`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_LINE "@rx ^(?:GET|HEAD) .*\.env " "id:1081,phase:1,deny,status:403"`

The engine builds it from the three parts the server gives, with one space between them; the URI is [REQUEST_URI_RAW](#request_uri_raw).

### REQUEST_METHOD

The method of the request, as sent: `GET`, `POST`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_METHOD "!@within GET HEAD POST OPTIONS" "id:1082,phase:1,deny,status:405"`

### REQUEST_PROTOCOL

The protocol of the request: `HTTP/` and the version the server reports, such as `HTTP/1.1` or `HTTP/2.0`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_PROTOCOL "!@within HTTP/1.1 HTTP/2 HTTP/2.0 HTTP/3 HTTP/3.0" "id:1083,phase:1,deny,status:505"`

### REQUEST_URI

The request URI with its query string, percent-decoded, without a fragment.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_URI "@contains /etc/passwd" "id:1084,phase:1,deny,status:403"`

`%XX` escapes are decoded in the path and in the query string; `+` stays, and an escape that is not valid stays as written. Use [REQUEST_URI_RAW](#request_uri_raw) for the target as sent.

The value is of the origin form of the request target, the path and the query a server serves, found before decoding:

| Request target | `REQUEST_URI` | `REQUEST_FILENAME` |
|---|---|---|
| `/a/b?c=d` | `/a/b?c=d` | `/a/b` |
| `http://host/a?c=d` | `/a?c=d` | `/a` |
| `http://host?c=d` | `/?c=d` | `/` |
| `http://host` with `OPTIONS` | `*` | `*` |
| `http:/admin` | `/admin` | `/admin` |
| `?c=d` | `?c=d` | (empty) |
| `*` | `*` | `*` |

[PATH_INFO](#path_info) and [REQUEST_BASENAME](#request_basename) follow `REQUEST_FILENAME`. nginx gives the engine the origin form itself.

**Differs from libmodsecurity:** up to 3.0.18, only `REQUEST_URI` left out the scheme and the host, from the first `/` after `://` wherever that was; `REQUEST_FILENAME` and `PATH_INFO` were the whole target.

### REQUEST_URI_RAW

The request URI as the client sent it: not decoded, with its fragment and, for an absolute URI, its scheme and host.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule REQUEST_URI_RAW "@rx (?i)%2e%2e(?:/|%2f)" "id:1085,phase:1,deny,status:400"`

### RESOURCE

The persistent collection for a resource of the site. The record is named with `setrsc:<key>` or `initcol:resource=<key>`. See [Persistent storage](#persistent-storage).

**Type:** collection, keyed by variable name.

**Available from:** the rule that names the record.

**Example:**

```apache
SecAction "id:1086,phase:1,pass,nolog,setrsc:%{REQUEST_FILENAME},setvar:resource.hits=+1"
SecRule RESOURCE:hits "@gt 1000" "id:1087,phase:1,pass,log,msg:'Busy resource: %{REQUEST_FILENAME}'"
```

### RESPONSE_BODY

The response body, up to `SecResponseBodyLimit`.

**Type:** single value.

**Available from:** phase 4.

**Example:** `SecRule RESPONSE_BODY "@rx (?i)you have an error in your sql syntax" "id:1088,phase:4,deny,status:500"`

The body is kept, and the variable set, only with `SecResponseBodyAccess On` and for a response whose content type `SecResponseBodyMimeType` lists (every type, when no such directive is given). Otherwise the rules of phase 4 run with an empty `RESPONSE_BODY`.

**Differs from libmodsecurity:** libmodsecurity up to 3.0.17 keeps the body whatever `SecResponseBodyAccess` says, and does not run the rules of phase 4 for a response it does not inspect.

### RESPONSE_CONTENT_LENGTH

The length in bytes of the response body that is kept ([RESPONSE_BODY](#response_body)). It is not the `Content-Length` header: read that as `RESPONSE_HEADERS:Content-Length`.

**Type:** single value.

**Available from:** phase 4, for a response whose body is inspected; empty otherwise.

**Example:** `SecRule RESPONSE_CONTENT_LENGTH "@eq 0" "id:1089,phase:4,pass,log,msg:'Empty response body'"`

### RESPONSE_CONTENT_TYPE

The media type of the response: its `Content-Type` header up to the first `;`, without the white space around it. `text/html; charset=utf-8` gives `text/html`.

**Type:** single value.

**Available from:** phase 3.

**Example:** `SecRule RESPONSE_CONTENT_TYPE "@streq application/octet-stream" "id:1090,phase:3,pass,nolog,setvar:tx.is_download=1"`

**Differs from libmodsecurity:** libmodsecurity keeps white space before the `;` (`text/html ` for `text/html ; charset=utf-8`), and then does not find the type in the list of `SecResponseBodyMimeType`.

### RESPONSE_HEADERS

The response headers.

**Type:** collection, keyed by header name. A header sent several times has several entries.

**Available from:** phase 3.

**Example:** `SecRule RESPONSE_HEADERS:X-Powered-By "@rx ." "id:1091,phase:3,pass,log,msg:'The backend discloses its software'"`

**Differs from libmodsecurity:** visited in the order of the response.

### RESPONSE_HEADERS_NAMES

The names of the response headers.

**Type:** collection; the key and the value of an entry are both the name.

**Available from:** phase 3.

**Example:** `SecRule &RESPONSE_HEADERS_NAMES "@gt 100" "id:1092,phase:3,pass,log,msg:'Many response headers'"`

### RESPONSE_PROTOCOL

The protocol of the response, as the server reports it: `HTTP/1.1`.

**Type:** single value.

**Available from:** phase 3.

**Example:** `SecRule RESPONSE_PROTOCOL "@streq HTTP/1.0" "id:1093,phase:3,pass,log,msg:'HTTP/1.0 response'"`

### RESPONSE_STATUS

The status code of the response, as a decimal number: `200`, `404`.

**Type:** single value.

**Available from:** phase 3.

**Example:** `SecRule RESPONSE_STATUS "@rx ^5\d\d$" "id:1094,phase:3,pass,log,msg:'Server error %{RESPONSE_STATUS}'"`

When a rule interrupts the transaction, the nginx connector sets the variable to the status of the intervention, which the rules of phase 5 then see.

### RULE

Properties of the rule being evaluated.

**Type:** collection with five keys, in lower case and compared exactly: `id`, `rev`, `severity` (as a number), `logdata` and `msg` (both with their macros expanded).

**Available from:** inside a rule.

**Example:** `SecRule ARGS "@detectSQLi" "id:1095,phase:2,deny,status:403,msg:'SQL injection',tag:'rule-%{rule.id}',setvar:tx.last_rule=%{rule.id}"`

A key is there only when the rule has the property. In a chain, a property the chained rule does not have is the one of the nearest rule of the chain before it, so `%{rule.id}` in a chained rule is the id of the chain. `RULE:/regex/` gives the first of the five properties whose name matches. Inside the expansion of the rule's own `msg` or `logdata`, `%{rule.msg}` and `%{rule.logdata}` give nothing.

**Differs from libmodsecurity:** the `RULE` macros give the properties in every string of a rule (`msg`, `logdata`, `tag`, the operator's parameter, `initcol`, ...) and in `SecAction` and `SecRuleScript` rules. In libmodsecurity they do so only in the `setvar` of a `SecRule`.

### SERVER_ADDR

The address of the server side of the connection.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule SERVER_ADDR "!@ipMatch 10.0.0.0/8" "id:1096,phase:1,pass,nolog,setvar:tx.public_listener=1"`

### SERVER_NAME

The host the request is for, as a server compares it when it chooses the virtual host: the host of the `Host` header without its port, in lower case (ASCII letters) and without a dot at its end. An IPv6 literal keeps its brackets (`[2001:db8::1]`). Empty without the header.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule SERVER_NAME "!@within www.example.com example.com" "id:1097,phase:1,deny,status:421"`

The value comes from the client and is not the name the server is configured with. `Host: ADMIN.Example.com.:8080` gives `admin.example.com`; [REQUEST_HEADERS](#request_headers)`:Host` has the header as sent.

With nginx it is the host nginx chose the server by (its `$host`, when the request names one). That is not always the `Host` header: for a request line with an absolute URI (`GET http://admin.test/ HTTP/1.1`) nginx takes the host of the request line and ignores the header.

**Differs from libmodsecurity:** up to 3.0.18, the header up to its first `:` as written; 3.0.19 reads it as described here. The host of the request line with nginx is of this engine's module.

### SERVER_PORT

The port of the server side of the connection, as a decimal number.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule SERVER_PORT "!@within 80 443" "id:1098,phase:1,deny,status:403"`

### SESSION

The persistent collection for a session of the application. The record is named with `setsid:<id>`. See [Persistent storage](#persistent-storage).

**Type:** collection, keyed by variable name.

**Available from:** the rule that names the record with `setsid`.

**Example:**

```apache
SecRule REQUEST_COOKIES:PHPSESSID "@rx ^[a-z0-9]{26,64}$" "id:1099,phase:1,pass,nolog,setsid:%{REQUEST_COOKIES.PHPSESSID}"
SecRule SESSION:failed_logins "@ge 5" "id:1100,phase:1,deny,status:403"
```

### SESSIONID

The session id the `setsid` action set in this transaction. Empty until then.

**Type:** single value.

**Available from:** the rule with the `setsid` action.

**Example:** `SecRule SESSIONID "@rx ^$" "id:1101,phase:2,pass,nolog,setvar:tx.anonymous=1"`

### STATUS

Another name of [RESPONSE_STATUS](#response_status). Logs and [MATCHED_VAR_NAME](#matched_var_name) say `RESPONSE_STATUS`.

**Type:** single value.

**Available from:** phase 3.

**Example:** `SecRule STATUS "@streq 401" "id:1102,phase:3,pass,nolog,setvar:tx.auth_failed=1"`

### STATUS_LINE

Another name of [RESPONSE_STATUS](#response_status): the status code alone, not the status line of the response.

**Type:** single value.

**Available from:** phase 3.

**Example:** `SecRule STATUS_LINE "@streq 500" "id:1103,phase:3,pass,log,msg:'Internal server error'"`

### TIME

The local time of the server when the variable is read, as `HH:MM:SS`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME "@rx ^0[0-5]:" "id:1104,phase:1,pass,nolog,setvar:tx.night=1"`

The `TIME*` variables read the clock each time they are evaluated, so two rules of one transaction can see different values. Except `TIME_EPOCH`, they are in the time zone of the process (`TZ`, or the system's).

### TIME_DAY

The day of the month, two digits: `01` to `31`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME_DAY "@eq 1" "id:1105,phase:1,pass,nolog,setvar:tx.first_of_month=1"`

### TIME_EPOCH

The time in seconds since 1970-01-01 00:00:00 UTC.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecAction "id:1106,phase:1,pass,nolog,setvar:tx.started=%{TIME_EPOCH}"`

### TIME_HOUR

The hour, two digits: `00` to `23`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME_HOUR "@rx ^(?:0[0-5]|23)$" "id:1107,phase:1,pass,nolog,setvar:tx.off_hours=1"`

### TIME_MIN

The minute, two digits: `00` to `59`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME_MIN "@eq 0" "id:1108,phase:1,pass,nolog,setvar:tx.top_of_hour=1"`

### TIME_MON

The month, `1` to `12`, without a leading zero.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME_MON "@eq 12" "id:1109,phase:1,pass,nolog,setvar:tx.december=1"`

### TIME_SEC

The second, two digits: `00` to `59`.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME_SEC "@lt 5" "id:1110,phase:1,pass,nolog,setvar:tx.sampled=1"`

### TIME_WDAY

The day of the week: `1` (Monday) to `7` (Sunday).

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME_WDAY "@ge 6" "id:1111,phase:1,pass,nolog,setvar:tx.weekend=1"`

### TIME_YEAR

The year, four digits.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule TIME_YEAR "@lt 2026" "id:1112,phase:1,pass,log,msg:'The clock of the server is wrong'"`

### TX

The variables of the transaction: what the rules set with `setvar`, for the rules after them. They are gone when the transaction ends.

**Type:** collection, keyed by variable name. A name has one value, and names ignore case: `setvar:tx.Score=1` and `TX:score` are the same variable.

**Available from:** phase 1.

**Example:**

```apache
SecRule ARGS "@detectXSS" "id:1113,phase:2,pass,nolog,setvar:tx.anomaly_score=+5"
SecRule TX:anomaly_score "@ge 5" "id:1114,phase:2,deny,status:403,msg:'Anomaly score %{tx.anomaly_score}'"
```

`setvar:tx.name=value` sets a variable, `=+N` and `=-N` add to and subtract from the integer its value starts with (0 without one), `setvar:tx.name` sets `1` and `setvar:!tx.name` removes it. Keys the engine and the server set:

| Key | Set by |
|---|---|
| `TX:0`, `TX:1`, ... | the operator of a rule with the `capture` action: `TX:0` is what matched, `TX:1` and up are the groups of an `@rx` expression |
| `TX:MSC_PCRE_ERROR`, `TX:MSC_PCRE_LIMITS_EXCEEDED` | a failed regular expression search, with [MSC_PCRE_ERROR](#msc_pcre_error) |
| `TX:challenge`, `TX:challenge_level` | the `challenge` action, when it answers with a challenge page: the token and the level (`pow` or `interactive`). See [the JavaScript challenge](challenge.md) |
| any key | the server: the `modsecurity_tx_var <key> <value>` directive of the [nginx connector](../connectors/nginx/README.md) sets `TX:<key>` before phase 1, for a TLS fingerprint (JA3, JA4) or any other nginx variable |

`TX`, `&TX` and `TX:/regex/` visit the variables in the order of their names, compared without case. A variable keeps the spelling it was first set with. `TX` has no expiry: `expirevar` is for the persistent collections.

**Differs from libmodsecurity:** libmodsecurity visits the collection in the order of a hash table. `setvar:tx.KEY=+N` reads the key it writes also when the key has a macro (`tx.%{rule.id}_hits`); in libmodsecurity it read another key.

### UNIQUE_ID

The id of the transaction: the one the server gave, or else one the engine makes of the time in seconds and random digits, such as `179800000042.000123456789012345`. The audit log names the transaction with it.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecAction "id:1115,phase:1,pass,nolog,setenv:request_id=%{UNIQUE_ID}"`

**Differs from libmodsecurity:** the value is named `UNIQUE_ID` in logs and in [MATCHED_VAR_NAME](#matched_var_name), where libmodsecurity names it `UNIQUEID`.

### URLENCODED_ERROR

`1` when the query string or a URL-encoded request body has a `%` that is not followed by two hexadecimal digits, in the name or the value of an argument; `0` otherwise.

**Type:** single value.

**Available from:** phase 1 for the query string, phase 2 for the body.

**Example:** `SecRule URLENCODED_ERROR "@eq 1" "id:1116,phase:2,deny,status:400,msg:'Invalid URL encoding'"`

**Differs from libmodsecurity:** a bad escape in the name of an argument (`a%zz=b`) sets it. libmodsecurity only counts the value.

### USER

The persistent collection for a user of the application. The record is named with `setuid:<id>`. See [Persistent storage](#persistent-storage).

**Type:** collection, keyed by variable name.

**Available from:** the rule that names the record with `setuid`.

**Example:**

```apache
SecRule ARGS_POST:username "@rx ^[\w.@-]{1,64}$" "id:1117,phase:2,pass,nolog,setuid:%{ARGS_POST.username}"
SecRule USER:locked "@eq 1" "id:1118,phase:2,deny,status:403"
```

### USERID

The user id the `setuid` action set in this transaction. Empty until then.

**Type:** single value.

**Available from:** the rule with the `setuid` action.

**Example:** `SecRule USERID "@streq admin" "id:1119,phase:2,pass,log,msg:'Request of the administrator'"`

### WEBAPPID

The value of `SecWebAppId`. Empty when the directive is not given.

**Type:** single value.

**Available from:** phase 1.

**Example:** `SecRule WEBAPPID "@streq shop" "id:1120,phase:1,pass,nolog,setvar:tx.paranoia=2"`

**Differs from libmodsecurity:** the value is named `WEBAPPID` in logs and in [MATCHED_VAR_NAME](#matched_var_name). In libmodsecurity its name is empty.

### WEBSERVER_ERROR_LOG

Not supported. A rule that names it refuses the configuration: "Variable VARIABLE_WEBSERVER_ERROR_LOG is not supported by libModSecurity".

### XML

The request body as an XML document, for the body the XML processor parsed. It needs the `libxml2` feature, which is in the default build.

**Type:** `XML:<XPath expression>` gives one value for each node the expression selects: the text content of the node. `XML` alone is a placeholder value, the target of the `@validateDTD` and `@validateSchema` operators.

**Available from:** phase 2.

**Example:**

```apache
SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application|text)/(?:[a-z0-9.-]+\+)?xml" "id:1121,phase:1,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule XML:/soap:Envelope/soap:Body//text() "@detectSQLi" "id:1122,phase:2,deny,status:403,xmlns:soap=http://schemas.xmlsoap.org/soap/envelope/"
```

The XML processor runs only when a rule chooses it with `ctl:requestBodyProcessor=XML`. Three kinds of body are refused, because an application could read them otherwise than the rules do. Each is a body error ([REQBODY_ERROR](#reqbody_error) is 1, with the reason in [REQBODY_ERROR_MSG](#reqbody_error_msg)), and `XML` then has nothing of the body, so a configuration must deny on `REQBODY_ERROR`, as rule 200002 of `modsecurity.conf-recommended` does:

- a document type declaration with an internal subset (`<!DOCTYPE r [...]>`, an empty one too), which could declare entities and attribute defaults; `<!DOCTYPE r>` and `<!DOCTYPE r SYSTEM "r.dtd">` are accepted, and the external subset is not loaded;
- an XML declaration with another version than `1.0`;
- an encoding in which an ASCII byte is not its ASCII character (EBCDIC, Shift_JIS, KOI-7, ISO646-DE and the like). UTF-8, US-ASCII, the ISO-8859 and windows-125x families, KOI8-R, KOI8-U, EUC-JP, EUC-KR, EUC-CN and GB2312 are accepted, and UTF-16 and UCS-4 for a body that starts in them.

The prefixes of an expression are declared with `xmlns` actions in the same rule. An expression that cannot be evaluated gives no value, and so does any expression when there is no document: the body was not XML, the rules have no access to it, or `SecParseXmlIntoArgs OnlyArgs` kept only the arguments. `XML:/text/` is not a regular expression selector: what follows `XML:` is always XPath.

**Differs from libmodsecurity:** `xmlns` takes any URI as a namespace (`urn:...`, `https://...`), not only one that starts with `http://`. Up to 3.0.18, libmodsecurity read the three kinds of body that are refused here; 3.0.19 refuses them too.

## Transformation functions

A transformation changes the copy of a value that the operator of a rule is given. The request, the response and the variable itself are not changed: another rule sees the original value again.

A transformation is written as an action, `t:` and its name, in any case (`t:lowercase`, `t:LowerCase`). A rule can have several. They run in the order written, each on the result of the one before it, on every value of the rule's variables separately:

```
SecRule ARGS "@contains <script" "id:100,phase:2,deny,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase"
```

A rule that names a transformation the engine does not have is not loaded.

**Which transformations a rule runs.** The list is built when the rules are loaded:

1. the transformations of the [SecDefaultAction](#secdefaultaction) of the rule's phase, unless the rule has a `t:none` anywhere in its actions;
2. the rule's own, starting after its last `t:none`;
3. the ones a [SecRuleUpdateActionById](#secruleupdateactionbyid) adds to the rule, starting after the last `t:none` of that directive.

So `t:none` changes no value. It discards the transformations written before it in the same rule and the ones of `SecDefaultAction`, and `t:none,t:lowercase` is the usual way to say "exactly these". `SecDefaultAction` itself cannot have `t:none`. Each rule of a chain has its own list, built the same way: a chained rule does not take over the transformations of the rule that starts the chain.

**What the operator sees.** The operator is given the value after the last transformation only. With [multiMatch](#multimatch) it is given the original value and the value after each transformation that changed it.

**Values are bytes.** No transformation assumes a character set, except where its entry says so, and none fails: input that cannot be decoded is left as the entry describes. In the examples a byte that is not printable is written `\x00` (two hexadecimal digits), a space at the end of a value `\x20`, and a value without bytes "(empty)".

| Transformation | What it does |
|---|---|
| [base64Decode](#base64decode) | Decodes the base64 digits of the value and skips every other byte |
| [base64DecodeExt](#base64decodeext) | The same, with the URL-safe alphabet too |
| [base64Encode](#base64encode) | Encodes as base64 |
| [cmdLine](#cmdline) | Removes what a shell ignores in a command line and lowercases it |
| [compressWhitespace](#compresswhitespace) | Replaces each run of white space with one space |
| [cssDecode](#cssdecode) | Decodes CSS escapes (`\41`) |
| [escapeSeqDecode](#escapeseqdecode) | Decodes C escape sequences (`\n`, `\x41`, `\101`) |
| [hexDecode](#hexdecode) | Decodes pairs of hexadecimal digits to bytes |
| [hexEncode](#hexencode) | Writes each byte as two hexadecimal digits |
| [htmlEntityDecode](#htmlentitydecode) | Decodes HTML character references (`&lt;`, `&#60;`, `&#x3c;`) |
| [jsDecode](#jsdecode) | Decodes JavaScript escapes (`\u0041`, `\x41`) |
| [length](#length) | Replaces the value with its length in bytes |
| [lowercase](#lowercase) | Lowercases ASCII letters |
| [lua](#lua) | Runs a Lua script on the value (`t:lua:script.lua`) |
| [md5](#md5) | Replaces the value with its MD5 digest (16 bytes) |
| [none](#none) | Changes nothing; discards the transformations before it |
| [normalisePath](#normalisepath) | Removes `.`, `..` and repeated `/` from a path |
| [normalisePathWin](#normalisepathwin) | The same, with `\` as a separator too |
| [normalizePath](#normalizepath) | Another spelling of `normalisePath` |
| [normalizePathWin](#normalizepathwin) | Another spelling of `normalisePathWin` |
| [parityEven7bit](#parityeven7bit) | Sets the high bit of each byte for even parity |
| [parityOdd7bit](#parityodd7bit) | Sets the high bit of each byte for odd parity |
| [parityZero7bit](#parityzero7bit) | Clears the high bit of each byte |
| [removeComments](#removecomments) | Removes `/* */` and `<!-- -->` comments; cuts the value at `--` or `#` |
| [removeCommentsChar](#removecommentschar) | Removes the comment marks only (`/*`, `*/`, `--`, `#`, ...) |
| [removeNulls](#removenulls) | Removes NUL bytes |
| [removeWhitespace](#removewhitespace) | Removes white space and the bytes of a non-breaking space |
| [replaceComments](#replacecomments) | Replaces each `/* */` comment with one space |
| [replaceNulls](#replacenulls) | Replaces NUL bytes with spaces |
| [sha1](#sha1) | Replaces the value with its SHA-1 digest (20 bytes) |
| [sha256](#sha256) | Replaces the value with its SHA-256 digest (32 bytes) |
| [sqlHexDecode](#sqlhexdecode) | Decodes SQL hexadecimal literals (`0x414243`) |
| [trim](#trim) | Removes white space at both ends |
| [trimLeft](#trimleft) | Removes white space at the start |
| [trimRight](#trimright) | Removes white space at the end |
| [uppercase](#uppercase) | Uppercases ASCII letters |
| [urlDecode](#urldecode) | Decodes `%XX` and `+` |
| [urlDecodeUni](#urldecodeuni) | Decodes `%XX`, `+` and `%uXXXX` |
| [urlEncode](#urlencode) | URL-encodes the value |
| [utf8toUnicode](#utf8tounicode) | Writes each UTF-8 character that is not ASCII as `%uXXXX` |

"White space" in the entries below is the six bytes space, tab (`\x09`), line feed (`\x0a`), vertical tab (`\x0b`), form feed (`\x0c`) and carriage return (`\x0d`).

### base64Decode

Decodes standard base64 (`A`-`Z`, `a`-`z`, `0`-`9`, `+`, `/`). The base64 digits of the whole value are decoded as one stream, and every other byte is skipped wherever it is: a line break, a space, a `=`, a NUL byte, and `-` and `_` (the URL-safe digits, which [base64DecodeExt](#base64decodeext) reads). Padding is not needed: of the digits left after the last group of four, one gives nothing, two give a byte and three give two.

No value is left as it is: one that is not base64 is decoded too (`!!!!` gives the empty value). A rule that must see the value both ways needs [multiMatch](#multimatch).

| Input | Output |
|---|---|
| `Zm9vYmFy` | `foobar` |
| `Zm9vYg==` | `foob` |
| `Zm9v\x0d\x0aYmFy` | `foobar` |
| `Zm9` | `fo` |
| `Zm9v\x00Zm9v` | `foofoo` |
| `Zm9v.Ym-Fy` | `foobar` |
| `!!!!` | (empty) |

**Differs from libmodsecurity:** up to 3.0.18, libmodsecurity read the value up to its first NUL byte and left it unchanged when it was not well-formed base64. 3.0.19 decodes as described here.

### base64DecodeExt

Decodes base64 as [base64Decode](#base64decode) does, and reads the digits of the URL-safe alphabet (`-` and `_`) too: the digits of the whole value are one stream, every other byte is skipped (a `=` as well), and padding is not needed. Use it for values such as the parts of a JWT.

| Input | Output |
|---|---|
| `Zm9vYg` | `foob` |
| `Zm9v.Ym Fy` | `foobar` |
| `-_8=` | `\xfb\xff` |
| `Zm9vY=` | `foo` |
| `PHNjc=mlwdD4=` | `<script>` |

**Differs from libmodsecurity:** up to 3.0.18, a `=` after the first digit of a group of four emptied the result. 3.0.19 decodes as described here.

### base64Encode

Encodes the value as standard base64 with `=` padding, on one line.

| Input | Output |
|---|---|
| `foobar` | `Zm9vYmFy` |
| `hello` | `aGVsbG8=` |
| `\x00\xff` | `AP8=` |

### cmdLine

Brings a command line to one form: removes every `"`, `'`, `\` and `^`; replaces each run of spaces, tabs, carriage returns, line feeds, `,` and `;` with one space; removes that space when a `/` or a `(` follows it; lowercases ASCII letters.

| Input | Output |
|---|---|
| `w\h"o'a^m\i` | `whoami` |
| `"Ca^t" /etc/pass'wd` | `cat/etc/passwd` |
| `CMD.EXE /C DIR` | `cmd.exe/c dir` |
| `cmd,/c DiR` | `cmd/c dir` |

### compressWhitespace

Replaces each run of white space with a single space. A non-breaking space (`\xa0`) is not white space.

| Input | Output |
|---|---|
| `a \x09\x0a b` | `a b` |
| `a\x0b\x0cb\x0dc` | `a b c` |
| `a\xa0b` | `a\xa0b` |

### cssDecode

Decodes the escapes of CSS. A backslash followed by one to six hexadecimal digits becomes one byte, the low byte of the number; one white space after the digits belongs to the escape and is removed (CR LF is one white space). With four digits or more, a full-width form of an ASCII character (U+FF01 to U+FF5E) becomes that ASCII character. A backslash before a newline of CSS (LF, CR, CR LF or FF), and a backslash at the end of the value, are removed with nothing in their place. A backslash before any other character is removed and the character kept.

In this table the backslashes of the input are part of the value.

| Input | Output |
|---|---|
| `\41 b` | `Ab` |
| `\0041` | `A` |
| `\ff21` | `A` |
| `\141` | `A` |
| `\zx` | `zx` |
| `a\` | `a` |
| `aler\<CR><LF>t` | `alert` |

### escapeSeqDecode

Decodes the escape sequences of C: `\a`, `\b`, `\f`, `\n`, `\r`, `\t`, `\v`, `\\`, `\?`, `\'`, `\"`, `\xHH` (two hexadecimal digits, `\X` too) and one to three octal digits (the low byte of a value above 255). A backslash before anything else is removed and the character after it kept. A backslash at the end of the value stays.

In this table the backslashes of the input are part of the value; `\x0a` in the output is one byte.

| Input | Output |
|---|---|
| `\n\x41\101` | `\x0aAA` |
| `\1234` | `S4` |
| `\x4` | `x4` |
| `\q\8` | `q8` |
| `abc\` | `abc\` |

### hexDecode

Reads the value as pairs of hexadecimal digits and gives the bytes. A last character without a partner is dropped. The digits are not checked: a pair with another character gives a byte too, by the same arithmetic.

| Input | Output |
|---|---|
| `414243` | `ABC` |
| `6a6B` | `jk` |
| `41a` | `A` |
| `0z` | `#` |

### hexEncode

Writes each byte as two hexadecimal digits, in lower case.

| Input | Output |
|---|---|
| `AB` | `4142` |
| `\x00\xff\x0a` | `00ff0a` |

### htmlEntityDecode

Decodes HTML character references, each to one byte: decimal (`&#65;`), hexadecimal (`&#x41;`, `&#X41;`) and named ones. The `;` at the end is optional. A number gives its low byte (`&#321;` is `A`). A name is the letters and digits after the `&`, compared whole and in any case: `&colonx` stays. Six names end where the name ends, also before a letter or a digit, as a browser reads them: `&lt`, `&gt`, `&amp`, `&quot`, `&nbsp` and `&shy` (`&ltimg` is `<img`). Anything else that starts with `&` stays as it is.

The names: `amp`, `apos`, `ast`, `bsol`, `colon`, `comma`, `commat`, `DiacriticalGrave`, `dollar`, `equals`, `excl`, `grave`, `gt`, `Hat`, `lbrace`, `lbrack`, `lcub`, `lowbar`, `lpar`, `lsqb`, `lt`, `midast`, `nbsp`, `NewLine`, `NonBreakingSpace`, `num`, `percnt`, `period`, `plus`, `quest`, `quot`, `rbrace`, `rbrack`, `rcub`, `rpar`, `rsqb`, `semi`, `shy`, `sol`, `Tab`, `UnderBar`, `verbar`, `vert`, `VerticalLine`. They are the names of HTML whose character is ASCII, and the non-breaking space (`\xa0`) and the soft hyphen (`\xad`).

| Input | Output |
|---|---|
| `&lt;&#65;&#x42&LT` | `<AB<` |
| `javascript&colon;alert&lpar;1&rpar;` | `javascript:alert(1)` |
| `&nbsp;` | `\xa0` |
| `&ltimg src=x&gt` | `<img src=x>` |
| `&colonx&nosuch;&#;` | `&colonx&nosuch;&#;` |

### jsDecode

Decodes the escapes of JavaScript strings. `\uHHHH` becomes one byte: the low byte of the code point, or the ASCII character for a full-width form (U+FF01 to U+FF5E). `\xHH` becomes its byte. Octal escapes take up to three digits and stay within a byte (`\377` at most; `\400` is `\40` followed by `0`). `\a`, `\b`, `\f`, `\n`, `\r`, `\t` and `\v` become their control characters. A backslash before any other character is removed and the character kept, also `\u` and `\x` without their digits. A backslash at the end of the value stays.

In this table the backslashes of the input are part of the value; `\x91` and `\xff` in the output are one byte each.

| Input | Output |
|---|---|
| `\u0041\uff21\x42` | `AAB` |
| `\101` | `A` |
| `\u0391` | `\x91` |
| `\377` | `\xff` |
| `\u12zz` | `u12zz` |

### length

Replaces the value with the number of its bytes, in decimal. Bytes are counted, not characters.

| Input | Output |
|---|---|
| `abcd` | `4` |
| (empty) | `0` |
| `é` in UTF-8 (`\xc3\xa9`) | `2` |

### lowercase

Changes the ASCII letters `A` to `Z` to lower case. Every other byte stays, also letters of ISO 8859-1 or UTF-8.

| Input | Output |
|---|---|
| `Hello WORLD` | `hello world` |
| `AbC-Z@[\xc4` | `abc-z@[\xc4` |

### lua

`t:lua:script.lua` runs the function `main(value)` of a Lua script; what it returns is the new value, and when it returns nothing the value stays. The script is looked for as written, from the working directory of the process, when the rules are loaded; a rule whose script is missing, does not compile or has no `main` is not loaded. A script that fails on a value leaves the value as it was. See [Lua transformations](lua-transformation.md).

Needs the `lua` feature (on by default). Without it a rule with `t:lua:` is not loaded ("Lua support was not enabled.").

**Differs from libmodsecurity:** Not in libmodsecurity.

### md5

Replaces the value with its MD5 digest, as 16 bytes. Add `t:hexEncode` for the digest in hexadecimal.

| Input | Output of `t:md5,t:hexEncode` |
|---|---|
| `abc` | `900150983cd24fb0d6963f7d28e17f72` |
| (empty) | `d41d8cd98f00b204e9800998ecf8427e` |

### none

Changes no value. It discards the transformations written before it in the rule, and the rule does not get the ones of `SecDefaultAction` (see the introduction). `SecDefaultAction "phase:2,pass,t:none"` is an error.

| Rule actions | Transformations that run |
|---|---|
| `t:lowercase,t:none` | none |
| `t:none,t:lowercase` | `lowercase` |
| `t:trim,t:none,t:urlDecode,t:length` | `urlDecode`, `length` |

### normalisePath

Normalises a path whose separator is `/`. Empty segments (repeated `/`) and `.` segments are removed. A `..` segment removes the segment before it; in a path that starts with `/` a `..` with nothing before it is dropped, in a relative path it is kept. Only a segment that is exactly `..` counts: `passwd..` is a name. The result starts with `/` when the input did, and ends with `/` when the input did and a segment is left. `normalizePath` is the same transformation.

| Input | Output |
|---|---|
| `/foo/./bar/../baz` | `/foo/baz` |
| `//a//b/` | `/a/b/` |
| `/a/..` | `/` |
| `../dir/../../secret` | `../../secret` |
| `/etc/passwd..` | `/etc/passwd..` |

**Differs from libmodsecurity:** the same as libmodsecurity 3.0.18. Up to 3.0.17 a segment that only ended in `..` was a back reference (`/etc/passwd..` became `/etc`).

### normalisePathWin

As [normalisePath](#normalisepath), with `\` as a separator too. Every `\` and `/` separates segments, and the result has `/` only. `normalizePathWin` is the same transformation.

| Input | Output |
|---|---|
| `a\b\..\c` | `a/c` |
| `C:\windows\win.ini..` | `C:/windows/win.ini..` |
| `..\\\..\\\windows` | `../../windows` |
| `\a\\\b\..\c` | `/a/c` |

**Differs from libmodsecurity:** libmodsecurity converts only some of the backslashes: a `\` reached while it skips repeated separators or a `.` segment stays and no longer separates segments (`..\\\..\\\windows` gives `..\..\windows`). Here no backslash is left in the result.

### normalizePath

Another spelling of [normalisePath](#normalisepath).

### normalizePathWin

Another spelling of [normalisePathWin](#normalisepathwin).

### parityEven7bit

Sets or clears the high bit of each byte so that the byte has an even number of 1 bits. The seven low bits decide and are not changed.

| Input | Output |
|---|---|
| `AB` | `AB` |
| `a` | `\xe1` |
| `\x01\x03` | `\x81\x03` |
| `\x80\x81\xff` | `\x00\x81\xff` |

**Differs from libmodsecurity:** libmodsecurity counts the high bit of the input too, so a byte above `\x7f` comes out with odd parity (`\x80` stays `\x80`). Bytes up to `\x7f` give the same result.

### parityOdd7bit

Sets or clears the high bit of each byte so that the byte has an odd number of 1 bits. The seven low bits decide and are not changed.

| Input | Output |
|---|---|
| `AB` | `\xc1\xc2` |
| `a` | `a` |
| `\x80\x81\xff` | `\x80\x01\x7f` |

**Differs from libmodsecurity:** libmodsecurity counts the high bit of the input too, so a byte above `\x7f` comes out with even parity. Bytes up to `\x7f` give the same result.

### parityZero7bit

Clears the high bit of each byte.

| Input | Output |
|---|---|
| `\x01\x83\x01` | `\x01\x03\x01` |
| `\xe1` | `a` |

### removeComments

Removes comments, with what is in them: from `/*` or `<!--` to the first `*/` or `-->` after it (either end closes either kind). A comment that is not closed becomes one space, and the value ends there. Outside such a comment, a `--` or a `#` starts a comment that ends at the next line feed: it is dropped up to the line feed, and the line feed and what follows it are kept. Without a line feed everything after it is dropped. A CR does not end the comment.

| Input | Output |
|---|---|
| `un/**/ion` | `union` |
| `a<!--x-->b` | `ab` |
| `a--b#c` | `a` |
| `a/*x*/b--c/*y*/d` | `ab` |
| `a -- x\x0ab` | `a \x0ab` |
| `a/*xyz` | `a\x20` |

**Differs from libmodsecurity:** up to 3.0.18, a `--` or a `#` ended the value, also when a line followed. 3.0.19 does as described here.

### removeCommentsChar

Removes the marks of comments and keeps the text between them: `/*`, `*/`, `<!--`, `-->`, `--` and `#`. A single `/`, `*`, `<` or `-` stays.

| Input | Output |
|---|---|
| `/*a*/` | `a` |
| `<!--a-->` | `a` |
| `a--b#c` | `abc` |
| `a-b/c*d` | `a-b/c*d` |

### removeNulls

Removes every NUL byte.

| Input | Output |
|---|---|
| `\x00a\x00\x00b\x00` | `ab` |
| `a b` | `a b` |

### removeWhitespace

Removes every white space byte, and every `\xa0` and `\xc2` byte: the non-breaking space of ISO 8859-1 and the two bytes of the one of UTF-8. The two bytes are removed wherever they are, also when they belong to another UTF-8 character.

| Input | Output |
|---|---|
| `a \x09b\x0d\x0ac` | `abc` |
| `a\xc2\xa0b\xa0c` | `abc` |
| `\xc2\xa9` (`©` in UTF-8) | `\xa9` |
| `Test\x00Case` | `Test\x00Case` |

### replaceComments

Replaces each comment from `/*` to the first `*/` after it with one space. A comment that is not closed becomes one space too, and the value ends there. `<!-- -->`, `--` and `#` are not comments for this transformation.

| Input | Output |
|---|---|
| `a/*x*/b` | `a b` |
| `a/**/b/**/c` | `a b c` |
| `a/*xyz` | `a\x20` |
| `a<!--x-->b--c#d` | `a<!--x-->b--c#d` |

### replaceNulls

Replaces every NUL byte with a space.

| Input | Output |
|---|---|
| `a\x00b` | `a b` |
| `ab` | `ab` |

### sha1

Replaces the value with its SHA-1 digest, as 20 bytes. Add `t:hexEncode` for the digest in hexadecimal.

| Input | Output of `t:sha1,t:hexEncode` |
|---|---|
| `abc` | `a9993e364706816aba3e25717850c26c9cd0d89d` |
| (empty) | `da39a3ee5e6b4b0d3255bfef95601890afd80709` |

### sha256

Replaces the value with its SHA-256 digest, as 32 bytes. Add `t:hexEncode` for the digest in hexadecimal.

| Input | Output of `t:sha256,t:hexEncode` |
|---|---|
| `abc` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |
| (empty) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

**Differs from libmodsecurity:** Not in libmodsecurity. A rule file that uses it loads here only.

### sqlHexDecode

Decodes SQL hexadecimal literals: `0x` or `0X` followed by hexadecimal digits is replaced by the bytes the digits spell. An odd number of digits has an implied leading zero, as MySQL reads it (`0x414` is `0x0414`). `0x` without a digit after it stays.

| Input | Output |
|---|---|
| `0x414243` | `ABC` |
| `SELECT 0x41,0x42` | `SELECT A,B` |
| `0x414` | `\x04\x14` |
| `0x9` | `\x09` |
| `0xZZ` | `0xZZ` |

**Differs from libmodsecurity:** up to 3.0.18, the digits were paired from the left and an odd last digit stayed (`0x414` gave `A4`). 3.0.19 does as described here.

### trim

Removes white space at the start and at the end of the value. A non-breaking space (`\xa0`) and a NUL byte are not white space.

| Input | Output |
|---|---|
| `\x09 a b \x0d\x0a` | `a b` |
| `\xa0a\xa0` | `\xa0a\xa0` |
| `\x09\x0d\x0a` | (empty) |

### trimLeft

Removes white space at the start of the value.

| Input | Output |
|---|---|
| `\x09 x\x20` | `x\x20` |
| `x` | `x` |

### trimRight

Removes white space at the end of the value.

| Input | Output |
|---|---|
| `x \x0d\x0a` | `x` |
| `x y` | `x y` |

### uppercase

Changes the ASCII letters `a` to `z` to upper case. Every other byte stays.

| Input | Output |
|---|---|
| `Hello world` | `HELLO WORLD` |
| `aBc-z{\xe4` | `ABC-Z{\xe4` |

### urlDecode

Decodes URL encoding: `%` and two hexadecimal digits become the byte, and `+` becomes a space. A `%` that is not followed by two hexadecimal digits stays as it is, with what follows it. `%uXXXX` is not decoded (see [urlDecodeUni](#urldecodeuni)).

| Input | Output |
|---|---|
| `a+b%2B` | `a b+` |
| `%3Cscript%3e` | `<script>` |
| `%00` | `\x00` |
| `%zz%4` | `%zz%4` |
| `%u0041` | `%u0041` |

### urlDecodeUni

As [urlDecode](#urldecode), and also decodes `%uXXXX` (four hexadecimal digits, `%U` too), each to one byte. With a map loaded by [SecUnicodeMapFile](#secunicodemapfile), a code point the map has becomes the byte the map gives it. Otherwise the result is the low byte of the code point, or the ASCII character for a full-width form (U+FF01 to U+FF5E). A `%u` without four hexadecimal digits stays as it is.

| Input | Output |
|---|---|
| `%41+%u0042%uff21` | `A BA` |
| `%u0391` without a map | `\x91` |
| `%u0391` with a map that has `0391:41` | `A` |
| `%u00` | `%u00` |

### urlEncode

URL-encodes the value. ASCII letters, digits and `*` stay, a space becomes `+`, and every other byte becomes `%` and two hexadecimal digits in lower case, also `-`, `.`, `_` and `~`.

| Input | Output |
|---|---|
| `a b` | `a+b` |
| `a/b?c=d&e` | `a%2fb%3fc%3dd%26e` |
| `-_.~` | `%2d%5f%2e%7e` |
| `\x00\xff` | `%00%ff` |

### utf8toUnicode

Replaces each UTF-8 sequence of two to four bytes with `%u` and its code point in lower-case hexadecimal, at least four digits. ASCII bytes stay. The result is meant for [urlDecodeUni](#urldecodeuni), which follows it in a rule.

Input that is not valid UTF-8 is not rejected. A lead byte without its continuation bytes is dropped. A continuation byte on its own, and the bytes `\xf8` to `\xff`, are copied. An overlong form and a surrogate are decoded to their `%u` form. The bytes of a sequence beyond U+10FFFF are copied. A NUL byte is dropped unless it is the last byte of the value.

| Input | Output |
|---|---|
| `aé€` in UTF-8 (`a\xc3\xa9\xe2\x82\xac`) | `a%u00e9%u20ac` |
| `\xf0\x9f\x98\x80` (U+1F600) | `%u1f600` |
| `\xc3(` | `(` |
| `\xc0\xaf` | `%u002f` |
| `a\x80b` | `a\x80b` |

## Actions

Actions say what a rule is and what happens when it matches. They are the last field of [SecRule](#secrule), [SecAction](#secaction), [SecRuleScript](#secrulescript), [SecDefaultAction](#secdefaultaction) and [SecRuleUpdateActionById](#secruleupdateactionbyid): one list in double quotes, the actions separated by commas.

```apache
SecRule ARGS "@detectSQLi" \
    "id:1400,phase:2,deny,status:403,t:none,t:urlDecodeUni,log,msg:'SQL injection in %{MATCHED_VAR_NAME}',tag:'attack-sqli',severity:CRITICAL"
```

- An action is `name` or `name:value`. Names are read in any case (`DENY`, `skipafter`).
- Spaces are allowed around the commas. A `\` at the end of a line continues the list on the next line.
- A value that has a comma is written in single quotes: `msg:'a, b'`. Each entry says whether its value takes quotes; some take none (`status:403`, `skip:2`, `skipAfter:NAME`).
- `%{VAR}` in a value is replaced when the action runs, in the actions whose entry says "takes macros" (see [Macro expansion](#macro-expansion)).
- A name the engine does not know, and a value written in a form the action does not take, refuse the configuration: `Expecting an action, got: ...`.

| Group | Actions | When they take effect |
|---|---|---|
| Metadata | [id](#id), [phase](#phase), [rev](#rev), [ver](#ver), [maturity](#maturity), [accuracy](#accuracy) | They describe the rule. They are read when the rule is loaded and never run. |
| Disruptive | [allow](#allow), [block](#block), [challenge](#challenge), [deny](#deny), [drop](#drop), [pass](#pass), [redirect](#redirect) | Once, when the rule (with its whole chain) matched, after all its other actions, and only with `SecRuleEngine On`. A rule has one: the last one written. |
| Flow | [chain](#chain), [skip](#skip), [skipAfter](#skipafter) | `chain` is read at load. The other two run once, when the rule matched. |
| Variable | [setvar](#setvar), [initcol](#initcol), [setsid](#setsid), [setuid](#setuid), [setrsc](#setrsc), [expirevar](#expirevar), [setenv](#setenv) | `setvar` and the four that name a record run at every match of the rule's operator, once per value that matches, whatever becomes of the chain. `expirevar` and `setenv` run once, when the rule matched. |
| Logging | [msg](#msg), [logdata](#logdata), [tag](#tag), [severity](#severity), [log](#log), [nolog](#nolog), [auditlog](#auditlog), [noauditlog](#noauditlog), [sanitizeArg](#sanitizearg), [sanitizeMatched](#sanitizematched), [sanitizeMatchedBytes](#sanitizematchedbytes), [sanitizeRequestHeader](#sanitizerequestheader), [sanitizeResponseHeader](#sanitizeresponseheader) | Once, when the rule matched: they make the message of the match and say which logs get it. |
| Miscellaneous | [capture](#capture), [multiMatch](#multimatch), [t](#t), [xmlns](#xmlns), [ctl](#ctl), [exec](#exec), [status](#status-action) | The first four change how the rule is evaluated and are read at load. `ctl`, `exec` and `status` run once, when the rule matched. |
| Not supported | [append](#append), [deprecatevar](#deprecatevar), [pause](#pause), [prepend](#prepend), [proxy](#proxy) | A rule with one of them is refused. |

**Order.** When a rule matched, its actions run in this order, however they are written: the `tag`s, `severity`, `logdata`, `msg`, the other actions in the order written, and the disruptive action last. So `deny,status:403` and `status:403,deny` are the same rule, and a `ctl:ruleEngine=DetectionOnly` applies to the `deny` of its own rule. What [SecDefaultAction](#secdefaultaction) gives the rules of the phase runs before the rule's own actions.

**`SecRuleEngine DetectionOnly`.** The disruptive actions and `block` do not run, and every other action does: variables are set, `skip` skips, `ctl` changes settings, the match is logged. `allow` is a disruptive action too: in this mode it does not run, and the rules after it are evaluated. This is also the mode when [SecRuleEngine](#secruleengine) is absent.

**Chains.** A rule with [chain](#chain) and the rules that continue it match as one rule:

- `id`, `phase` and the disruptive action belong on the first rule. A disruptive action on a later rule is a load error (`Disruptive actions can only be specified by chain starter rules.`); a `phase` there is replaced by the phase of the first rule.
- The chain writes one message, with the `id`, `rev`, `ver`, `maturity` and `accuracy` of the first rule. Put `msg`, `logdata` and `severity` on the first rule: the one of a later rule is used only when the first rule has none. The tags of all the rules are added.
- `t`, `capture`, `multiMatch` and `xmlns` are for the operator and the variables of the rule they are written in. Each rule of the chain has its own.
- `setvar`, `initcol`, `setsid`, `setuid` and `setrsc` run when their own rule matches, also when a later rule of the chain then does not. Every other action, of every rule of the chain, runs only when the last rule matched.

### accuracy

**Description:** How reliable the rule is, as a number the logs show.

**Group:** Metadata.

**Syntax:** `accuracy:N`, a number from 0 to 255, in quotes or not.

**Example:** `SecRule ARGS "@rx select.+from" "id:1401,phase:2,pass,accuracy:8"`

The engine does nothing with the value but write it in the rule's message (`[accuracy "8"]`). By convention it goes from 1 to 9, 9 for a rule with few false positives. A value that is not a number is a load error.

**Differs from libmodsecurity:** the value is decimal digits only; libmodsecurity reads a number as far as its digits go (`8x` is 8).

### allow

**Description:** Stops the evaluation of the rules that follow and lets the transaction go on.

**Group:** Disruptive.

**Syntax:** `allow`, `allow:phase` or `allow:request`

**Example:** `SecRule REMOTE_ADDR "@ipMatch 192.0.2.10" "id:1402,phase:1,allow,nolog"`

| Form | Rules that are skipped |
|---|---|
| `allow` | the rest of the phase, and every later phase but phase 5 |
| `allow:request` | the rest of the phase; in phase 1, also phase 2. Phases 3, 4 and 5 run. |
| `allow:phase` | the rest of the phase |

The rules of phase 5 always run, so the transaction is still logged. In phase 3 or 4, `allow:request` does what `allow:phase` does. Any other value is a load error (`Allow: if specified, the parameter must be: phase, request`).

`allow` is a disruptive action: with `SecRuleEngine DetectionOnly` it does not run, and the rules after it are evaluated and logged. The rule is logged like any other; add `nolog` to keep it quiet.

### append

Not supported: a rule with `append` is refused when it is loaded (`Action: Append is not yet supported.`; with a value, `Expecting an action, got: ...`).

### auditlog

**Description:** Keeps the match for the audit log.

**Group:** Logging.

**Syntax:** `auditlog`

**Example:** `SecRule ARGS "@rx attack" "id:1403,phase:2,pass,nolog,auditlog"`

The message of the rule is written in part H of the audit log entry, and with `SecAuditEngine RelevantOnly` the match makes the transaction relevant. This is already so for a rule without logging actions: `auditlog` is for turning the audit log on again after a `nolog`. See [log](#log) for the four logging actions together.

### block

**Description:** Does what the [SecDefaultAction](#secdefaultaction) of the rule's phase says to do with a request: runs its disruptive action.

**Group:** Disruptive.

**Syntax:** `block`

**Example:**

```apache
SecDefaultAction "phase:2,log,auditlog,deny,status:403"
SecRule ARGS "@detectXSS" "id:1404,phase:2,block,msg:'XSS'"
```

A rule set written with `block` leaves the decision to the configuration: `deny`, `redirect`, `pass` (log only) or another disruptive action of `SecDefaultAction`. In a phase without a `SecDefaultAction`, `block` does nothing and the transaction goes on.

`block` counts as a disruptive action: it does not run with `SecRuleEngine DetectionOnly`. A rule may have `block` and a disruptive action of its own; both run, the rule's own last. A disruptive action given by [SecRuleUpdateActionById](#secruleupdateactionbyid) replaces the rule's `block`.

**Differs from libmodsecurity:** `BLOCK` in capitals is the same action. In libmodsecurity it runs the default disruptive action also with `SecRuleEngine DetectionOnly`.

### capture

**Description:** Makes the operator of the rule store what it matched in `TX:0`, and the groups of a regular expression in `TX:1`, `TX:2`, ...

**Group:** Miscellaneous.

**Syntax:** `capture`

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@rx ^(\w+)/(\d+)" "id:1405,phase:1,pass,capture,setvar:tx.agent=%{TX.1}"`

Without `capture` the operator writes nothing to [TX](#tx). `TX:0`, `TX:1`, ... are `TX` variables like any other: the later rules of the transaction can read them, and the next capture writes over them. Which operators capture, and what, is in [Operators](#operators). `capture` is for the rule it is written in: in a `SecDefaultAction` or a `SecRuleUpdateActionById` it is accepted and has no effect.

### chain

**Description:** Joins the rule with the next `SecRule` or `SecRuleScript` of the configuration: the two match only when both do.

**Group:** Flow.

**Syntax:** `chain`

**Example:**

```apache
SecRule REQUEST_METHOD "@streq POST" "id:1406,phase:2,deny,status:403,chain,msg:'POST without a length'"
    SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "t:none"
```

The next rule is evaluated only when this one matched; it may have `chain` too, for a chain of any length. The actions of the chain run when its last rule matched (see "Chains" above for where each action belongs). The rules that continue a chain need no `id`.

For `skip`, the `SecRuleRemove...` directives and `ctl:ruleRemoveById`, a chain is one rule, named by its first rule. A rule with `chain` that no rule follows never matches. `chain` is refused in `SecDefaultAction` and in `SecRuleUpdateActionById`.

### challenge

**Description:** Lets a client that has passed a JavaScript challenge go on, answers a page load without one with the challenge page, and denies anything else.

**Group:** Disruptive.

**Syntax:** `challenge`, `challenge:pow` or `challenge:interactive`

**Example:** `SecRule REQUEST_URI "@beginsWith /login" "id:1407,phase:1,challenge,log,msg:'Challenge on the login page'"`

See [Challenge](challenge.md) for what the client gets, the levels `pow` and `interactive`, and the nginx configuration the page needs. The action is for phases 1 and 2: in a rule of a later phase, and in the `SecDefaultAction` of one, it is a load error. With `SecRuleEngine DetectionOnly` nothing is challenged, and the rule is logged only for the requests that would have been.

**Differs from libmodsecurity:** Not in libmodsecurity.

### ctl

**Description:** Changes a setting of the engine, or removes rules or targets, for the rest of the current transaction.

**Group:** Miscellaneous.

**Syntax:** `ctl:OPTION=VALUE`, not in quotes; no macros.

**Example:** `SecRule REQUEST_URI "@beginsWith /api/upload" "id:1408,phase:1,pass,nolog,ctl:ruleRemoveById=1404,ctl:requestBodyAccess=Off"`

| Option | Value | Effect |
|---|---|---|
| `auditEngine` | `On`, `Off`, `RelevantOnly` | [SecAuditEngine](#secauditengine) for this transaction. |
| `auditLogParts` | `+` or `-`, then part letters in capitals (`+E`, `-FH`) | Adds parts to, or removes parts from, [SecAuditLogParts](#secauditlogparts) for this transaction. |
| `forceRequestBodyVariable` | `On`, `Off` | Accepted, and does nothing. |
| `parseXmlIntoArgs` | `On`, `Off`, `OnlyArgs` | [SecParseXmlIntoArgs](#secparsexmlintoargs) for this transaction. |
| `requestBodyAccess` | `On`, `Off` | [SecRequestBodyAccess](#secrequestbodyaccess) for this transaction. |
| `requestBodyProcessor` | `JSON`, `XML`, `URLENCODED` | The processor that parses the request body; also sets [REQBODY_PROCESSOR](#reqbody_processor). |
| `ruleEngine` | `On`, `Off`, `DetectionOnly` | [SecRuleEngine](#secruleengine) for this transaction. |
| `ruleRemoveById` | one id, or one range `FIRST-LAST` | The rules with these ids do not run. |
| `ruleRemoveByTag` | a tag | The rules with this tag do not run. |
| `ruleRemoveTargetById` | `ID;TARGET` | The rule with this id does not inspect the target. |
| `ruleRemoveTargetByTag` | `TAG;TARGET` | The rules with this tag do not inspect the target. |
| `removeScoreById` | ids and ranges separated by `;` | The `setvar`s of these rules that set a score do not run. |

Option names and the words `On`, `JSON`, ... are read in any case. Any other option, and any other value, is a load error.

A `ctl` action acts from the moment it runs: on the rules after it in its phase, and on the later phases. It cannot reach a rule that has already run, so it is written in a rule that comes first, usually in phase 1.

- **`ruleEngine`.** `DetectionOnly` and `On` apply at once, also to the disruptive action of the rule that has the `ctl`. After `Off`, the remaining rules of the current phase are still evaluated, without their disruptive actions; from the next phase on no rule runs, and phase 5 and the audit log are left out too.
- **`requestBodyAccess`, `requestBodyProcessor`, `parseXmlIntoArgs`.** They take effect when the body is parsed, at the start of phase 2: write them in a rule of phase 1. `JSON` and `XML` are used whatever the `Content-Type` of the request says. `URLENCODED` replaces what the `Content-Type` says, but not a `JSON` or `XML` that an earlier `ctl` chose.
- **`ruleRemoveById`, `ruleRemoveByTag`.** A rule of any kind is removed, a chain with its first rule; the id or tag of a rule inside a chain removes nothing. The tag is compared with each tag of the rule after macro expansion, exactly.
- **`ruleRemoveTargetById`, `ruleRemoveTargetByTag`.** The target is a variable (`ARGS`, which removes the whole target) or one key of a collection (`ARGS:password`), compared ignoring case. A regular expression is not read as one. A key in single quotes is the key (`ARGS:'q'` is `ARGS:q`), but the value cannot hold a space. Only the collection that is named is affected: `ARGS:password` leaves `ARGS_POST:password` inspected. One action names one target; what follows a second `;` is ignored.
- **`removeScoreById`.** As [SecRemoveScoreById](#secremovescorebyid), for the rules after it: the rule matches and logs, and its `setvar`s whose variable name has `score` in it do not run.

The values of the removal options are made of letters, digits and `_ - . * / : ; $ @ = ( ) [ ] '`.

**Differs from libmodsecurity:** `ruleRemoveById` removes `SecAction` and `SecRuleScript` rules too, and never makes a chain match. Ids are decimal numbers of any size a rule id can have (libmodsecurity reads `12abc` as 12 and keeps 32 bits). Targets are compared ignoring case, and under the name a rule knows them by (`UNIQUE_ID`, `STATUS_LINE`). `removeScoreById` is not in libmodsecurity. A rule of phase 0 cannot turn the engine on when `SecRuleEngine` is `Off`.

### deny

**Description:** Interrupts the transaction: the server answers the client with an error status instead of serving the request or sending the response.

**Group:** Disruptive.

**Syntax:** `deny`

**Example:** `SecRule ARGS "@contains attack" "id:1409,phase:2,deny,status:403"`

The status is the one of a [status](#status-action) action, 403 without one. A `status:200` would let the request through and is answered 403 too. After a `deny` the remaining rules of the phase do not run.

What the client gets depends on the phase and on the server: see [Processing phases](#processing-phases). With `SecRuleEngine DetectionOnly` the rule matches and logs, and nothing is denied. The log line of the denial (`Access denied with code 403 (phase 2). ...`) is given to the server unless the rule has `nolog`.

### deprecatevar

Not supported: a rule with `deprecatevar` is refused when it is loaded (`Action: DeprecateVar is not yet supported.`; with a value, `Expecting an action, got: ...`).

### drop

**Description:** Interrupts the transaction as [deny](#deny) does.

**Group:** Disruptive.

**Syntax:** `drop`

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@pm nikto sqlmap" "id:1410,phase:1,drop"`

The engine does not close the connection: `drop` runs `deny`, with the status of a `status` action or 403. The debug log says so (`Running action drop [executing deny instead of drop.]`).

### exec

**Description:** Runs a Lua script when the rule matched.

**Group:** Miscellaneous.

**Syntax:** `exec:PATH`, in single quotes or not; no macros.

**Example:** `SecRule ARGS "@detectSQLi" "id:1411,phase:2,pass,exec:/etc/modsecurity/notify.lua"`

The path must end in `.lua`. The script is compiled when the rule is loaded: a file that is missing, has another extension or does not compile is a load error. A relative path is relative to the working directory of the process, not to the configuration file.

When the rule matched, the engine calls the script's `main` function, without arguments, and ignores what it returns. The script reads and writes variables with `m.getvar`, `m.getvars` and `m.setvar` and logs with `m.log`, as the script of a [SecRuleScript](#secrulescript). It runs with `SecRuleEngine DetectionOnly` too. A script that fails is reported in the debug log, and the rule goes on.

Only Lua scripts run: the engine starts no other program. Needs the `lua` feature (on by default); without it the action is a load error (`Lua support was not enabled.`).

### expirevar

**Description:** Gives a variable of a persistent collection a time to live.

**Group:** Variable.

**Syntax:** `expirevar:COLLECTION.NAME=SECONDS`, in single quotes or not; takes macros.

**Example:**

```apache
SecAction "id:1412,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"
SecRule REQUEST_FILENAME "@streq /login" "id:1413,phase:1,pass,nolog,setvar:ip.logins=+1,expirevar:ip.logins=60"
```

The collection is `ip`, `global`, `resource`, `session` or `user`, in any case. The variable is gone that many seconds after the action ran; a later `setvar` of the variable keeps this time. `expirevar:ip.logins=0`, and `expirevar:ip.logins` without a number, remove the variable at once. See [Persistent storage](#persistent-storage).

The action runs once, when the rule matched, after the rule's `setvar`s. The value is checked when it runs, not when it is loaded: a collection that is not persistent (`tx`), a missing collection, and seconds that are not a number do nothing, and the debug log says why. The text is split after macro expansion, at its first `=` and its first `.`.

**Differs from libmodsecurity:** the collection is named in any case; libmodsecurity knows the lower-case names only, and `expirevar:IP.x=60` does nothing there.

### id

**Description:** The number that identifies the rule.

**Group:** Metadata.

**Syntax:** `id:N`, a decimal number from 0 to 18446744073709551615, in single quotes or not.

**Example:** `SecRule ARGS "@contains attack" "id:1414,phase:2,deny"`

Every `SecRule` and `SecRuleScript` needs an id (`Rules must have an ID.`), except the rules that continue a chain. Two of them with the same id are a load error (`Rule id: N is duplicated`), also across the files and the nginx levels that make one rule set. A `SecAction` needs none, and the ids of `SecAction`s are not checked for duplicates.

The id is what the logs show (`[id "1414"]`), what [RULE](#rule) gives as `%{RULE.id}`, and what `SecRuleRemoveById`, `SecRuleUpdateActionById`, `SecRuleUpdateTargetById` and the `ctl` removals name. Leading zeros are ignored (`id:007` is 7). A sign, a decimal point or any other character is a load error.

**Differs from libmodsecurity:** `id:0` is a valid id (libmodsecurity refuses it), and every id up to the largest unsigned 64 bit integer is kept exactly.

### initcol

**Description:** Names the record of a persistent collection that the transaction reads and writes.

**Group:** Variable.

**Syntax:** `initcol:COLLECTION=KEY`; the key takes macros, in single quotes or not.

**Example:** `SecAction "id:1415,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"`

The collection is `ip`, `global` or `resource`, in any case; any other name is a load error (`session` and `user` are named with [setsid](#setsid) and [setuid](#setuid)). The action stores nothing: it says under which key the `IP:...` variables of this transaction are found. See [Persistent storage](#persistent-storage).

It runs at every match of its rule, before the rule's `setvar`s wherever it is written, so `initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1` counts in the record it names. In a chain it runs when its own rule matches.

**Differs from libmodsecurity:** the collection is named in any case. In libmodsecurity the action runs after the `setvar`s of its rule, which then write to the record named before.

### log

**Description:** Sends the match to the log of the server and keeps it for the audit log.

**Group:** Logging.

**Syntax:** `log`

**Example:** `SecRule ARGS "@contains attack" "id:1416,phase:2,pass,log,msg:'Attack word'"`

A match has two switches, and four actions set them:

| Action | Server log (the nginx error log) | Audit log (part H, and relevance) |
|---|---|---|
| `log` | on | on |
| `nolog` | off | off |
| `auditlog` | not changed | on |
| `noauditlog` | not changed | off |

A rule without any of them is logged in both. The actions apply in the order they run, those of [SecDefaultAction](#secdefaultaction) first: `nolog,auditlog` logs to the audit log only, `log,noauditlog` to the server log only. Until a `log` or a `nolog` has run, the server log follows the audit log switch, so `noauditlog` alone logs nowhere.

A matching `SecAction` writes a message only when it has a `msg` or a `block`. A rule that interrupts the transaction with the server log off gives the server no log line for the interruption.

**Differs from libmodsecurity:** libmodsecurity has one switch for both logs: there `log,noauditlog` writes nothing to the server log, `nolog,auditlog` writes to it, and a `deny,nolog` still writes its "Access denied" line.

### logdata

**Description:** A text logged with the match, usually the value that matched.

**Group:** Logging.

**Syntax:** `logdata:'TEXT'`, in single quotes or not; takes macros.

**Example:** `SecRule ARGS "@detectXSS" "id:1417,phase:2,deny,msg:'XSS',logdata:'Matched %{MATCHED_VAR_NAME}: %{MATCHED_VAR}'"`

The text is in the message of the rule as `[data "..."]`, and [RULE](#rule) gives it as `%{RULE.logdata}`. A rule has one `logdata`: the last one written. A `logdata` of [SecRuleUpdateActionById](#secruleupdateactionbyid) replaces the rule's. The values the `sanitize...` actions hide are written as `*` in it.

### maturity

**Description:** How well tested the rule is, as a number the logs show.

**Group:** Metadata.

**Syntax:** `maturity:N`, a number from 0 to 255, in quotes or not.

**Example:** `SecRule ARGS "@rx select.+from" "id:1418,phase:2,pass,maturity:9"`

The engine does nothing with the value but write it in the rule's message (`[maturity "9"]`). By convention it goes from 1 to 9. A value that is not a number is a load error.

**Differs from libmodsecurity:** the value is decimal digits only; libmodsecurity reads a number as far as its digits go.

### msg

**Description:** The message of the rule: what the logs say the match is.

**Group:** Logging.

**Syntax:** `msg:'TEXT'`, in single quotes or not; takes macros.

**Example:** `SecRule &REQUEST_HEADERS:Host "@eq 0" "id:1419,phase:1,pass,log,msg:'Request without a Host header'"`

The text is in the server log and the audit log as `[msg "..."]`; it is never sent to the client. [RULE](#rule) gives it as `%{RULE.msg}`, and [SecRuleRemoveByMsg](#secruleremovebymsg) and [SecRuleUpdateTargetByMsg](#secruleupdatetargetbymsg) name rules by it, as it is written (a macro counts as nothing there).

A rule has one `msg`: the last one written. A `msg` of [SecRuleUpdateActionById](#secruleupdateactionbyid) replaces the rule's. Inside single quotes, `\'` writes a quote, and the backslash stays in the text. An empty text (`msg:''`) is a load error.

**Differs from libmodsecurity:** `%{RULE.id}` and the other `RULE` macros expand in `msg`, `logdata` and `tag`; in libmodsecurity they give nothing there.

### multiMatch

**Description:** Runs the operator on the value before the transformations and after each transformation that changed it, not only on the final value.

**Group:** Miscellaneous.

**Syntax:** `multiMatch`

**Example:** `SecRule ARGS "@contains <script" "id:1420,phase:2,deny,multiMatch,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase"`

The rule matches when any of the values matches. Each of them that matches is a match of its own: the rule's `setvar`s run for it, and it writes a message of its own. A transformation that leaves the value as it was adds no value to test. A rule keeps and logs at most 100 messages in a transaction (the rules of a chain count together), then one that says `Further matches of this rule are not logged (100 messages per rule).`; its other actions still run for every match. On the first rule of a chain, each match writes its message when it happens, also when the chain then does not match. `multiMatch` is for the rule it is written in: in a `SecDefaultAction` or a `SecRuleUpdateActionById` it is accepted and has no effect.

**Differs from libmodsecurity:** the engine compares the value before and after each transformation itself. libmodsecurity trusts what the transformation reports, and misses a value such as the empty one `t:normalisePath` makes of `a/..`.

### noauditlog

**Description:** Keeps the match out of the audit log.

**Group:** Logging.

**Syntax:** `noauditlog`

**Example:** `SecRule REQUEST_URI "@beginsWith /health" "id:1421,phase:1,pass,log,noauditlog"`

The message of the rule is not written in part H, and the match does not make the transaction relevant for `SecAuditEngine RelevantOnly`. Without a `log` or a `nolog` in the rule (or in its `SecDefaultAction`), the server log is off too. See [log](#log).

### nolog

**Description:** Keeps the match out of the server log and of the audit log.

**Group:** Logging.

**Syntax:** `nolog`

**Example:** `SecAction "id:1422,phase:1,pass,nolog,setvar:tx.paranoia_level=1"`

The rule still matches and its other actions run. A rule with `deny,nolog` interrupts the transaction without a log line. `nolog,auditlog` keeps the match for the audit log only. See [log](#log).

### pass

**Description:** Lets the transaction go on to the next rule when the rule matched.

**Group:** Disruptive.

**Syntax:** `pass`

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@contains curl" "id:1423,phase:1,pass,log,msg:'curl client'"`

A rule without a disruptive action goes on to the next rule as well; `pass` says so in the rule, and is the disruptive action a [SecDefaultAction](#secdefaultaction) has when `block` is to log only. `pass` also drops a status that a [status](#status-action) action left pending.

### pause

Not supported: a rule with `pause` is refused when it is loaded (`Action: Pause is not yet supported.`; with a value, `Expecting an action, got: ...`).

### phase

**Description:** The phase the rule runs in.

**Group:** Metadata.

**Syntax:** `phase:N`, in single quotes or not.

**Example:** `SecRule REQUEST_HEADERS:Content-Type "@beginsWith text/xml" "id:1424,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"`

| Value | Phase |
|---|---|
| `1` | request headers |
| `2` or `request` | request body |
| `3` | response headers |
| `4` or `response` | response body |
| `5` or `logging` | logging |
| `0` | the connection, before the request line |

See [Processing phases](#processing-phases). A rule without `phase` is in phase 1. Any other value is a load error (`Unknown phase: ...`). In a `SecDefaultAction`, `phase` names the phase the directive is for. In a rule that continues a chain it is ignored.

**Differs from libmodsecurity:** an unknown phase is refused; libmodsecurity accepts any word, and the rule then never runs. `phase:'request'` in quotes is phase 2; libmodsecurity reads it as an `allow`.

### prepend

Not supported: a rule with `prepend` is refused when it is loaded (`Action: Prepend is not yet supported.`; with a value, `Expecting an action, got: ...`).

### proxy

Not supported: a rule with `proxy` is refused when it is loaded (`Action: Proxy is not yet supported.`; with a value, `Expecting an action, got: ...`).

### redirect

**Description:** Interrupts the transaction and sends the client to another URL.

**Group:** Disruptive.

**Syntax:** `redirect:URL`, in single quotes or not; takes macros.

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@contains BadBot" "id:1425,phase:1,redirect:'https://www.example.com/blocked?from=%{REQUEST_FILENAME}',status:301"`

The status is 302, or the one of a [status](#status-action) action when that is from 301 to 307; any other status is replaced by 302. The server sends the URL as the `Location` header, as the rule made it: macro values are not encoded. nginx refuses a URL that has a CR or LF in it and answers 500.

After a `redirect` the remaining rules of the phase do not run. With `SecRuleEngine DetectionOnly` nothing is redirected.

**Differs from libmodsecurity:** a later interruption of the transaction does not carry the URL of an earlier redirect. In libmodsecurity a `deny` in a later phase, after a redirect was given to the server, is answered as that redirect.

### rev

**Description:** The revision of the rule, as a text the logs show.

**Group:** Metadata.

**Syntax:** `rev:TEXT`, in single quotes or not; the text has no comma and no quote.

**Example:** `SecRule ARGS "@contains attack" "id:1426,phase:2,pass,rev:'2.1'"`

The text is in the rule's message (`[rev "2.1"]`), and [RULE](#rule) gives it as `%{RULE.rev}`. The engine does nothing else with it.

### sanitizeArg

**Description:** Hides the value of a request argument in the audit log.

**Group:** Logging.

**Syntax:** `sanitizeArg:NAME`, in single quotes or not; also spelled `sanitiseArg`.

**Example:** `SecAction "id:1427,phase:1,pass,nolog,sanitizeArg:password"`

The audit log writes `*` for each byte of the value of every argument of that name (compared ignoring case), in the query string and in the request body. Rules still see the value: it is hidden when the entry is written, so a rule of phase 1 also hides an argument of the body. The messages of the rules hide the same value, in `msg`, `logdata`, the tags and the description of the match; a message sent to the server log before the action ran is not changed.

**Differs from libmodsecurity:** libmodsecurity refuses the five `sanitize...` actions (`Action: SanitiseArg is not yet supported.`).

### sanitizeMatched

**Description:** Hides, in the audit log, the variables that the rule matched.

**Group:** Logging.

**Syntax:** `sanitizeMatched`; also spelled `sanitiseMatched`.

**Example:** `SecRule ARGS_NAMES "@rx (?i)passw|token|secret" "id:1428,phase:2,pass,nolog,sanitizeMatched"`

Every variable the rule and the rules of its chain matched is hidden as [sanitizeArg](#sanitizearg) hides an argument, when it is an argument (`ARGS`, `ARGS_GET`, `ARGS_POST`), a request header, a response header or a request cookie. A match on a name (`ARGS_NAMES`, `REQUEST_HEADERS_NAMES`, ...) hides the value that has the name. Any other variable cannot be hidden; the debug log says so.

**Differs from libmodsecurity:** not supported there (see [sanitizeArg](#sanitizearg)).

### sanitizeMatchedBytes

**Description:** Hides, in the audit log, the bytes that the operator of the rule matched, and not the rest of the value.

**Group:** Logging.

**Syntax:** `sanitizeMatchedBytes` or `sanitizeMatchedBytes:KEEP_START/KEEP_END`, in single quotes or not; also spelled `sanitiseMatchedBytes`.

**Example:** `SecRule ARGS "@verifyCC \d{13,16}" "id:1429,phase:2,pass,nolog,sanitizeMatchedBytes:0/4"`

The two numbers say how many bytes of the match stay readable, at its start and at its end: `0/4` on a card number leaves its last four digits. Without them the whole match is hidden. The variables are those [sanitizeMatched](#sanitizematched) can hide.

The whole value is hidden when the operator does not say where it matched (the operators that do are those that put the place of the match in the rule's message, such as `@rx` and `@verifyCC`), and when the match is not in the value as it was sent, after a transformation that changed it.

**Differs from libmodsecurity:** not supported there (see [sanitizeArg](#sanitizearg)).

### sanitizeRequestHeader

**Description:** Hides the value of a request header in the audit log.

**Group:** Logging.

**Syntax:** `sanitizeRequestHeader:NAME`, in single quotes or not; also spelled `sanitiseRequestHeader`.

**Example:** `SecAction "id:1430,phase:1,pass,nolog,sanitizeRequestHeader:Authorization"`

The audit log writes `*` for each byte of the value of the header, in the request headers of the entry (part B), and the messages of the rules hide it, as for [sanitizeArg](#sanitizearg). The name is compared ignoring case.

**Differs from libmodsecurity:** not supported there (see [sanitizeArg](#sanitizearg)).

### sanitizeResponseHeader

**Description:** Hides the value of a response header in the audit log.

**Group:** Logging.

**Syntax:** `sanitizeResponseHeader:NAME`, in single quotes or not; also spelled `sanitiseResponseHeader`.

**Example:** `SecAction "id:1431,phase:3,pass,nolog,sanitizeResponseHeader:Set-Cookie"`

The audit log writes `*` for each byte of the value of the header, in the response headers of the entry (part F), and the messages of the rules hide it, as for [sanitizeArg](#sanitizearg). The name is compared ignoring case.

**Differs from libmodsecurity:** not supported there (see [sanitizeArg](#sanitizearg)).

### setenv

**Description:** Sets a variable of the transaction's environment, which [ENV](#env) reads.

**Group:** Variable.

**Syntax:** `setenv:NAME=VALUE`, in single quotes or not; takes macros.

**Example:** `SecRule REQUEST_HEADERS:X-Forwarded-For "@rx ." "id:1432,phase:1,pass,nolog,setenv:forwarded_for=%{MATCHED_VAR}"`

The text is split at its first `=`, after macro expansion; without a `=` the value is empty. The variable belongs to the transaction: later rules read it as `ENV:forwarded_for`, and a program that [@inspectFile](#inspectfile) starts in this transaction has it in its environment. The environment of the server process is not changed, so the server, other transactions and `os.getenv` in a Lua script do not see it.

**Differs from libmodsecurity:** libmodsecurity sets the variable in the environment of the whole process, where every later transaction sees it.

### setrsc

**Description:** Names the record of the [RESOURCE](#resource) collection for the transaction.

**Group:** Variable.

**Syntax:** `setrsc:KEY`, in single quotes or not; takes macros.

**Example:** `SecAction "id:1433,phase:1,pass,nolog,setrsc:%{REQUEST_FILENAME}"`

The action stores nothing by itself: `setvar:resource.NAME=...` then writes to that record. `initcol:resource=KEY` names the same record. The action runs at every match of its rule, before the rule's `setvar`s. See [Persistent storage](#persistent-storage).

**Differs from libmodsecurity:** in libmodsecurity the action runs after the `setvar`s of its rule.

### setsid

**Description:** Names the session of the transaction: sets [SESSIONID](#sessionid) and the record of the [SESSION](#session) collection.

**Group:** Variable.

**Syntax:** `setsid:KEY`, in single quotes or not; takes macros.

**Example:** `SecRule REQUEST_COOKIES:PHPSESSID "@rx ^[a-z0-9]{16,64}$" "id:1434,phase:1,pass,nolog,setsid:%{MATCHED_VAR}"`

The engine does not know what a session of the application is: a rule tells it, usually with the value of the session cookie. After it, `setvar:session.NAME=...` writes to the record of that session and `SESSION:NAME` reads it. The key is compared exactly (`AbC` and `abc` are two sessions). The action runs at every match of its rule, before the rule's `setvar`s. See [Persistent storage](#persistent-storage).

**Differs from libmodsecurity:** in libmodsecurity the action runs after the `setvar`s of its rule.

### setuid

**Description:** Names the user of the transaction: sets [USERID](#userid) and the record of the [USER](#user) collection.

**Group:** Variable.

**Syntax:** `setuid:KEY`, in single quotes or not; takes macros.

**Example:** `SecRule ARGS:username "@rx ^\w{1,32}$" "id:1435,phase:2,pass,nolog,setuid:%{MATCHED_VAR}"`

After it, `setvar:user.NAME=...` writes to the record of that user and `USER:NAME` reads it. The action runs at every match of its rule, before the rule's `setvar`s. See [Persistent storage](#persistent-storage).

**Differs from libmodsecurity:** in libmodsecurity the action runs after the `setvar`s of its rule.

### setvar

**Description:** Creates, changes or removes a variable of [TX](#tx) or of a persistent collection.

**Group:** Variable.

**Syntax:** `setvar:COLLECTION.NAME=VALUE` and the forms below; the name and the value take macros.

**Example:**

```apache
SecRule ARGS "@detectSQLi" \
    "id:1436,phase:2,pass,setvar:tx.sqli_hits=+1,setvar:tx.last_match=%{MATCHED_VAR_NAME},setvar:'tx.anomaly_score=+%{tx.critical_score}'"
```

| Form | Effect |
|---|---|
| `setvar:tx.name=value` | sets the variable to the text |
| `setvar:tx.name=+N` | adds N to the variable |
| `setvar:tx.name=-N` | subtracts N from the variable |
| `setvar:tx.name` | sets the variable to `1` |
| `setvar:!tx.name` | removes the variable |

- **Collection.** `tx`, or a persistent collection: `ip`, `global`, `resource`, `session`, `user`, in any case. Any other name is a load error (`Expecting a variable, got: ...`). The collection and the name are separated by `.` or `:`. For a persistent collection, name the record first ([initcol](#initcol), [setsid](#setsid), [setuid](#setuid), [setrsc](#setrsc)).
- **Arithmetic.** The variable and N count as the integer they start with: `5abc` is 5, a text and a variable that is not set are 0. The result is a 64 bit integer and stops at the ends of its range. On a persistent collection the addition is one step of the storage: requests that run at the same time, also in other worker processes, are all counted.
- **Writing it.** The whole action may be in single quotes (`setvar:'tx.name=value'`). The value ends at a comma, and cannot hold a `=` or a `"`; `setvar:tx.name=` with nothing after the `=` is refused.
- **When it runs.** At every match of the rule's operator: a rule that matches three arguments adds three times. In a chain it runs when its own rule matches, also when the chain then does not. The `setvar`s of [SecDefaultAction](#secdefaultaction) run before the rule's own, those of [SecRuleUpdateActionById](#secruleupdateactionbyid) after them, at every match too.
- **Scores.** A `setvar` whose variable name has `score` in it does not run for a rule that [SecRemoveScoreById](#secremovescorebyid), [SecRemoveScoreByTag](#secremovescorebytag) or `ctl:removeScoreById` names.

**Differs from libmodsecurity:** arithmetic is in 64 bits (libmodsecurity computes in 32 bits and wraps around). `=+N` reads the variable it writes, also when the name has a macro. An addition to a persistent collection loses no concurrent update. `setvar:!session.name` removes the variable. A `setvar` of `SecDefaultAction` or `SecRuleUpdateActionById` runs at every match; in libmodsecurity it runs once per rule.

### severity

**Description:** How serious the match is.

**Group:** Logging.

**Syntax:** `severity:N` or `severity:NAME`, in single quotes or not.

**Example:** `SecRule ARGS "@detectSQLi" "id:1437,phase:2,block,severity:CRITICAL"`

| Number | Name |
|---|---|
| 0 | `EMERGENCY` |
| 1 | `ALERT` |
| 2 | `CRITICAL` |
| 3 | `ERROR` |
| 4 | `WARNING` |
| 5 | `NOTICE` |
| 6 | `INFO` |
| 7 | `DEBUG` |

Names are read in any case. The number is in the rule's message (`[severity "2"]`), [RULE](#rule) gives it as `%{RULE.severity}`, and the lowest number among the rules that matched is [HIGHEST_SEVERITY](#highest_severity). A number from 8 to 255 is accepted and has no name. A rule has one `severity`: the last one written; a `severity` of [SecRuleUpdateActionById](#secruleupdateactionbyid) replaces it. A rule without `severity` has none and leaves `HIGHEST_SEVERITY` as it is, though its message shows `[severity "0"]`.

**Differs from libmodsecurity:** the number is decimal digits only (libmodsecurity reads `2x` as 2).

### skip

**Description:** Skips the next rules of the phase when the rule matched.

**Group:** Flow.

**Syntax:** `skip:N`, a number without quotes.

**Example:**

```apache
SecRule REMOTE_ADDR "@ipMatch 192.0.2.0/24" "id:1438,phase:1,pass,nolog,skip:1"
SecRule REQUEST_HEADERS:User-Agent "@rx ^$" "id:1439,phase:1,deny,msg:'No User-Agent'"
```

The next N rules of the same phase are not evaluated. A chain counts as one rule, and so does a rule that a `SecRuleRemove...` directive or a `ctl:ruleRemoveById` removed; a [SecMarker](#secmarker) is not counted. The skip ends with the phase: a number larger than the rules that are left skips nothing of the next phase. `skip` runs with `SecRuleEngine DetectionOnly` too.

Counting rules breaks when a rule is added between the two; [skipAfter](#skipafter) names its target.

**Differs from libmodsecurity:** up to 3.0.18, what a `skip` had not skipped at the end of its phase was skipped at the start of the next one. The number is decimal digits only (`skip:+3` is refused).

### skipAfter

**Description:** Skips the rules up to a [SecMarker](#secmarker) when the rule matched.

**Group:** Flow.

**Syntax:** `skipAfter:NAME`, without quotes; no macros.

**Example:**

```apache
SecRule REQUEST_URI "@beginsWith /static/" "id:1440,phase:2,pass,nolog,skipAfter:END_STATIC"
SecRule ARGS "@detectSQLi" "id:1441,phase:2,deny,status:403"
SecMarker END_STATIC
```

The evaluation goes on with the first rule after the marker of that name. A marker stands at its place in every phase. The skip ends with the phase of its rule: when no marker of that name follows the rule in its phase (it is written before the rule, or not at all), the rest of that phase is skipped and the next phase starts with its first rule. The configuration still loads, and the debug log says so at level 4. `skipAfter` runs with `SecRuleEngine DetectionOnly` too.

**Differs from libmodsecurity:** up to 3.0.18, a `skipAfter` whose marker was not found skipped every later rule of every phase. 3.0.19 ends the skip with its phase, as here, and also returns a warning when the rules are loaded.

### status (action)

**Description:** The HTTP status with which a disruptive action answers.

**Group:** Miscellaneous.

**Syntax:** `status:N`, a number without quotes, from 0 to 65535.

**Example:** `SecRule ARGS "@contains attack" "id:1442,phase:2,deny,status:404"`

`deny`, `drop` and a `block` that denies answer with this status, 403 without it; `redirect` uses it when it is from 301 to 307. `status` interrupts nothing by itself.

The status is kept in the transaction, not in the rule. A `status` of [SecDefaultAction](#secdefaultaction) is the status of every `deny` of the phase that has none of its own. A `status` in a rule that does not interrupt stays for a later `deny` without one, until a rule with `pass` matches.

**Differs from libmodsecurity:** the number is decimal digits only (libmodsecurity accepts `status:-1`).

### t

**Description:** Applies a transformation to each value before the operator sees it.

**Group:** Miscellaneous.

**Syntax:** `t:NAME`, `t:none` or `t:lua:PATH`, without quotes.

**Example:** `SecRule ARGS "@contains <script" "id:1443,phase:2,deny,t:none,t:urlDecodeUni,t:lowercase"`

A rule can have several; they run in the order written. `t:none` discards the transformations written before it in the rule and the ones of [SecDefaultAction](#secdefaultaction). The names, and how the list of a rule is built, are in [Transformation functions](#transformation-functions). A name the engine does not have is a load error.

`t:lua:PATH` runs the `main(value)` function of a Lua script as a transformation: see [Lua transformations](lua-transformation.md). It needs the `lua` feature (on by default).

**Differs from libmodsecurity:** `t:lua:PATH` and `t:sha256` are not in libmodsecurity.

### tag

**Description:** A label of the rule, for sorting the logs and for naming groups of rules.

**Group:** Logging.

**Syntax:** `tag:'TEXT'`, in single quotes or not; takes macros.

**Example:** `SecRule ARGS "@detectSQLi" "id:1444,phase:2,block,tag:'attack-sqli',tag:'OWASP_CRS'"`

A rule can have several tags; each is in the rule's message as `[tag "..."]`. Rules are named by a tag in [SecRuleRemoveByTag](#secruleremovebytag), [SecRuleUpdateTargetByTag](#secruleupdatetargetbytag), [SecRemoveScoreByTag](#secremovescorebytag), `ctl:ruleRemoveByTag` and `ctl:ruleRemoveTargetByTag`. The directives compare the tag as it is written (a macro counts as nothing); the two `ctl` options compare it after macro expansion. Tags of `SecDefaultAction` and `SecRuleUpdateActionById` are added to the rule's own in the message.

### ver

**Description:** The version of the rule set the rule is from, as a text the logs show.

**Group:** Metadata.

**Syntax:** `ver:'TEXT'`; the single quotes are required.

**Example:** `SecRule ARGS "@contains attack" "id:1445,phase:2,pass,ver:'OWASP_CRS/4.8.0'"`

The text is in the rule's message (`[ver "OWASP_CRS/4.8.0"]`). The engine does nothing else with it.

### xmlns

**Description:** Declares a namespace prefix for the XPath expressions of the rule's [XML](#xml) targets.

**Group:** Miscellaneous.

**Syntax:** `xmlns:PREFIX=URI`; the URI in single quotes or not; no macros.

**Example:** `SecRule XML:/soap:Envelope/soap:Body//text() "@detectSQLi" "id:1446,phase:2,deny,xmlns:soap=http://schemas.xmlsoap.org/soap/envelope/"`

An XPath expression selects nothing in a document with namespaces unless it names them with a prefix declared this way. The action is for the rule it is written in, and a rule can have several. The URI is any text with a URI scheme (`http://...`, `https://...`, `urn:...`); a value without one, without a `=`, or with an empty prefix is a load error.

**Differs from libmodsecurity:** any URI is a namespace (libmodsecurity accepts only one that starts with `http://`), and `XMLNS` in capitals is the same action.

## Operators

The operator is the second part of a `SecRule`: the test applied to each value of the rule's variables, after the rule's [transformations](#transformation-functions). It is written between double quotes as `@`, the name, one space and the parameter:

```
SecRule REQUEST_URI "@beginsWith /admin" "id:200,phase:1,deny"
SecRule ARGS "@detectSQLi" "id:201,phase:2,deny"
```

- **Names** are read in any case (`@rx`, `@RX`). A name the engine does not have, a parameter given to an operator that takes none, and a missing parameter are errors when the rules are loaded.
- **The parameter** is everything after the one space that follows the name, up to the closing quote; more spaces are part of it. Inside the double quotes `\"` is a quote, except for `@rx` and `@rxGlobal`, whose parameter goes to the regular expression compiler as written.
- **Negation.** A `!` before the `@` turns the result around: `"!@streq GET"` matches every value that is not `GET`. Blanks after the `!` are skipped (`"! @streq GET"` is the same rule). A rule is evaluated on the values that exist, so a negated operator does not match a variable that has no value.
- **Without `@`** the text is a regular expression: `"^/admin"` is `"@rx ^/admin"`, and `"!^/admin"` its negation. A text that starts with `@` and a letter is always read as an operator name.

**Macros.** These operators expand macros (`%{TX.name}`, see [Macro expansion](#macro-expansion)) in their parameter, for each transaction: `@beginsWith`, `@contains`, `@containsWord`, `@endsWith`, `@eq`, `@ge`, `@gt`, `@le`, `@lt`, `@rx`, `@rxGlobal`, `@streq`, `@strmatch` and `@within`. A macro gives the first value of its variable, or nothing when there is none. The other operators build their parameter when the rules are loaded and do not expand macros: a macro written there gives nothing (`@ipMatch %{TX.ip}` is an empty list).

**Capture.** With the [capture](#capture) action, these operators store what they matched in `TX:0`: `@rx` and `@rxGlobal` (and their groups in `TX:1`, `TX:2`, ...), `@pm` and `@pmFromFile` (the phrase), `@detectSQLi` (the fingerprint), `@detectXSS` (the value), `@verifyCC`, `@verifyCPF`, `@verifySSN` and `@verifySVNR` (the number), and `@rbl` (the value looked up). The other operators store nothing.

**Files.** An operator that takes a file looks for it as written (a relative path is then relative to the working directory of the process), and then relative to the directory of the configuration file that has the rule. A file that is not found, or cannot be read, is an error when the rules are loaded.

| Purpose | Operators |
|---|---|
| String comparison | [beginsWith](#beginswith), [contains](#contains), [containsWord](#containsword), [endsWith](#endswith), [streq](#streq), [strmatch](#strmatch), [within](#within) |
| Regular expressions and phrase lists | [rx](#rx), [rxGlobal](#rxglobal), [pm](#pm), [pmFromFile](#pmfromfile) ([pmf](#pmf)) |
| Numeric comparison | [eq](#eq), [ge](#ge), [gt](#gt), [le](#le), [lt](#lt) |
| Detection (SQLi/XSS) | [detectSQLi](#detectsqli), [detectXSS](#detectxss) |
| Validation | [validateByteRange](#validatebyterange), [validateUrlEncoding](#validateurlencoding), [validateUtf8Encoding](#validateutf8encoding), [validateDTD](#validatedtd), [validateSchema](#validateschema), [verifyCC](#verifycc), [verifyCPF](#verifycpf), [verifySSN](#verifyssn), [verifySVNR](#verifysvnr) |
| IP and network | [ipMatch](#ipmatch), [ipMatchFromFile](#ipmatchfromfile) ([ipMatchF](#ipmatchf)), [geoLookup](#geolookup), [rbl](#rbl) |
| Files and external data | [inspectFile](#inspectfile), [fuzzyHash](#fuzzyhash) |
| Other | [unconditionalMatch](#unconditionalmatch), [verifyChallenge](#verifychallenge) |
| Not supported | [gsbLookup](#gsblookup), [rsub](#rsub), [validateHash](#validatehash) |

### beginsWith

**Description:** Matches when the value starts with the parameter.

**Parameter:** A string. Macros are expanded.

**Example:** `SecRule REQUEST_LINE "!@beginsWith GET" "id:1,phase:1,deny"`

The comparison is of bytes: it is case sensitive. A parameter that expands to nothing matches every value.

### contains

**Description:** Matches when the parameter occurs anywhere in the value.

**Parameter:** A string. Macros are expanded.

**Example:** `SecRule REQUEST_URI "@contains .php" "id:2,phase:1,deny"`

The comparison is of bytes: it is case sensitive (add `t:lowercase` to the rule to ignore case). A parameter that expands to nothing matches every value.

### containsWord

**Description:** Matches when the parameter occurs in the value as a whole word: at each of its ends there is the start or the end of the value, or a byte that is not an ASCII letter.

**Parameter:** A string. Macros are expanded.

**Example:** `SecRule ARGS "@containsWord select" "id:3,phase:2,deny,t:lowercase"`

Case sensitive. Only ASCII letters make a word longer: `select` is found in `1 select 2`, in `(select)` and in `1select2`, and not in `selected`. Digits and `_` next to the word do not prevent the match. A parameter that expands to nothing matches every value.

### detectSQLi

**Description:** Matches when the value is recognised as an SQL injection: it is cut into SQL tokens, and the sequence of their types (the fingerprint) is looked up in the list of known attacks, as libinjection does.

**Parameter:** None.

**Example:** `SecRule ARGS "@detectSQLi" "id:4,phase:2,deny,capture,msg:'SQL injection, fingerprint %{TX.0}'"`

With `capture`, `TX:0` is the fingerprint (`s&sc` for example). A value of ASCII letters and digits only never matches.

**Differs from libmodsecurity:** The detector is written in Rust after libinjection 4.0.3, a newer version than the one libmodsecurity includes: it also knows MySQL's newer character set introducers (`_utf8mb4'...'`). It gives the verdict of libinjection 4.0.3 except for a few inputs: a number followed by `,`, or by `-` or `/` and a letter, and then a comment (`1,1--`) and `NOT` alone between two strings are not attacks here; white space before a number and a comment (` 1 --`) is one.

### detectXSS

**Description:** Matches when the value has HTML that can run script: a tag such as `<script>`, an event handler attribute, a URL with a script scheme (`javascript:`), a `style` attribute with a construct that runs script, and similar.

**Parameter:** None.

**Example:** `SecRule ARGS "@detectXSS" "id:5,phase:2,deny"`

With `capture`, `TX:0` is the whole value. A value without a `<` and without a `=` never matches.

**Differs from libmodsecurity:** The detector is this project's own, not libinjection's algorithm. It does not match some values libinjection matches: a `style` attribute without a construct that runs script, a URL that only starts like a scheme (`href="data-sheet.pdf"`), an attribute that only starts like an event name (`onloadx`), an end tag. It matches some that libinjection does not: character references and control characters inside a scheme, a form that submits to another origin, the `srcdoc` attribute, and markup after `<%`, `<![CDATA[` or `<!-->`, which browsers of today read as HTML.

### endsWith

**Description:** Matches when the value ends with the parameter.

**Parameter:** A string. Macros are expanded.

**Example:** `SecRule REQUEST_FILENAME "@endsWith .bak" "id:6,phase:1,deny"`

The comparison is of bytes: it is case sensitive. A parameter that expands to nothing matches every value.

### eq

**Description:** Matches when the value and the parameter are the same number.

**Parameter:** An integer. Macros are expanded.

**Example:** `SecRule &REQUEST_HEADERS:Host "@eq 0" "id:7,phase:1,deny,msg:'No Host header'"`

Both sides are read as a 64 bit integer: white space, an optional sign, then decimal digits; what follows the digits is ignored (`15abc` is 15). A text that does not start that way is 0, so `@eq 0` matches `abc` and the empty value. A number beyond the 64 bit range is the largest or the smallest number of the range. The same reading applies to [ge](#ge), [gt](#gt), [le](#le) and [lt](#lt).

**Differs from libmodsecurity:** libmodsecurity reads both sides of `@eq` as 32 bit integers and takes a number that does not fit as 0, so there `@eq 0` matches `99999999999`. Here `@eq` reads numbers as the other comparisons do.

### fuzzyHash

**Description:** Matches when the ssdeep hash of the value is similar enough to one of the hashes in a file.

**Parameter:** A file and a threshold, separated by a space: `file threshold`. The threshold is a number in decimal digits; the similarity of two hashes is a score from 0 to 100. Macros are not expanded.

**Example:** `SecRule REQUEST_BODY "@fuzzyHash known-bad.ssdeep 80" "id:8,phase:2,deny"`

The file has one hash per line, in the form the `ssdeep` program prints: `blocksize:hash:hash`, optionally followed by `,"name"`. It is read when the rules are loaded. The operator matches at the first hash whose score is the threshold or more. Two hashes with nothing in common score 0, so a threshold of 0 matches every value.

Needs the `ssdeep` feature (on by default). Without it a rule with `@fuzzyHash` is not loaded ("SSDEEP support was not enabled during the compilation").

**Differs from libmodsecurity:** A threshold that is not a number (`10x`) and a file that cannot be read are errors when the rules are loaded; libmodsecurity reads `10x` as 10 and uses what it could read of the file.

### ge

**Description:** Matches when the value, as a number, is greater than or equal to the parameter.

**Parameter:** An integer. Macros are expanded.

**Example:** `SecRule TX:anomaly_score "@ge %{TX.threshold}" "id:9,phase:2,deny"`

Numbers are read as for [eq](#eq).

### geoLookup

**Description:** Looks the value, an IP address, up in the geolocation database of [SecGeoLookupDb](#secgeolookupdb) and in the autonomous systems database of [SecAsnLookupDb](#secasnlookupdb). Matches when one of them has a record for the address, and fills the `GEO` collection from it.

**Parameter:** None.

**Example:**

```
SecRule REMOTE_ADDR "@geoLookup" "id:10,phase:1,pass,nolog"
SecRule GEO:COUNTRY_CODE "@streq BR" "id:11,phase:1,deny"
```

The entries set, when the record has them: `GEO:COUNTRY_CODE`, `GEO:COUNTRY_NAME`, `GEO:COUNTRY_CONTINENT`, `GEO:CITY`, `GEO:POSTAL_CODE`, `GEO:LATITUDE` and `GEO:LONGITUDE` (six decimals), `GEO:ASN` (the number of the autonomous system, in decimal) and `GEO:ASN_ORG` (its organisation). Names are the English ones of the database.

The value must be an IPv4 address in dotted decimal or an IPv6 address, and nothing else; any other value is not looked up and does not match. Without a database the operator never matches, and the debug log says "Database is not open" (level 4). The databases are MaxMind DB files (GeoLite2, GeoIP2). Each rule set has its own.

Needs the `maxmind` feature (on by default). Without it a rule with `@geoLookup` is not loaded ("This version of ModSecurity was not compiled with GeoIP or MaxMind support.").

**Differs from libmodsecurity:** `SecAsnLookupDb`, `GEO:ASN` and `GEO:ASN_ORG` are not in libmodsecurity. libmodsecurity keeps one database for the whole process, and also reads the short and hexadecimal forms of an IPv4 address (`1.2.3`, `0x7f.1`). The legacy GeoIP format is not supported.

### gsbLookup

Not supported: a rule with `@gsbLookup` is not loaded ("Operator: GsbLookup is not yet supported.").

### gt

**Description:** Matches when the value, as a number, is greater than the parameter.

**Parameter:** An integer. Macros are expanded.

**Example:** `SecRule ARGS_COMBINED_SIZE "@gt 64000" "id:12,phase:2,deny"`

Numbers are read as for [eq](#eq).

### inspectFile

**Description:** Asks a program or a Lua script about the value, which is normally the name of a file (an upload in `FILES_TMPNAMES`). Matches when the program or the script says so.

**Parameter:** The path of a program, or of a Lua script when it ends in `.lua`. Macros are not expanded.

**Example:** `SecRule FILES_TMPNAMES "@inspectFile scan.sh" "id:13,phase:2,deny"`

*A program* (the approver) is run once per value, with the value as its only argument, the environment of the process and the variables the `setenv` action set in the transaction. No shell is involved and `PATH` is not searched. The first byte it prints to its standard output is its verdict, whatever its exit status: `1` approves the value, and anything else is a match. So a scanner prints `1 clean` for a file that is fine and `0 infected` for one that is not.

Without a verdict the operator matches: an approver that cannot be started or prints nothing has approved nothing, and a value with a NUL byte matches without the approver being run (a program argument ends at a NUL byte). The debug log says so at level 4. Under a `deny` rule, a scanner that is down blocks every upload.

*A Lua script* is compiled when the rules are loaded. Its function `main` is called with the value (without an argument when the value is empty), and the operator matches when `main` returns a string that is not empty, or a number. The script has the `m` functions of [SecRuleScript](#secrulescript).

The file must exist when the rules are loaded. A `.lua` file needs the `lua` feature (on by default); without it the rule is not loaded.

**Differs from libmodsecurity:** A `.lua` file that does not compile, or any `.lua` file in a build without Lua, is an error when the rules are loaded; libmodsecurity runs such a file as a program. A variable set with `setenv` is given to the program without changing the environment of the server process. Up to 3.0.18, libmodsecurity let a value through when the approver gave no verdict or exited with a status other than 0, and gave it a value up to its first NUL byte; 3.0.19 does as described here.

### ipMatch

**Description:** Matches when the value is an IP address that is one of the listed addresses or inside one of the listed networks.

**Parameter:** A list of IPv4 and IPv6 addresses and networks, separated by commas. A network is `address/length`, with a length from 0 to 32 (IPv4) or 0 to 128 (IPv6). Macros are not expanded.

**Example:** `SecRule REMOTE_ADDR "@ipMatch 192.168.1.0/24,10.0.0.1,2001:db8::/32" "id:14,phase:1,deny"`

White space around an entry is ignored. An entry that is not an address or a network is an error when the rules are loaded: an address with leading zeros or in a short form (`10.1`), a netmask written as an address (`/255.0.0.0`), a length with anything but digits. `/0` is every address of its family.

The value must be exactly one address, in the same syntax: `10.0.0.1:80`, ` 10.0.0.1` and a host name are in no list. IPv4 and IPv6 lists are separate: an IPv4-mapped IPv6 address (`::ffff:10.0.0.1`) is looked up among the IPv6 entries. The list is kept in a prefix tree, so the time of a lookup does not grow with the number of entries.

A value with a NUL byte is not an address. `@ipMatch` looks up the part before the NUL byte, so a list of refused addresses still refuses `10.0.0.1\x00x`; `!@ipMatch` matches every value with a NUL byte, so a list of allowed addresses does not let it through. Both write a line in the debug log (level 1).

**Differs from libmodsecurity:** An address inside a listed network always matches; libmodsecurity misses some when overlapping networks are listed together (`@ipMatch 10.0.49.87/16,10.0.42.94/18` does not match `10.0.70.67` there). Entries are read strictly: `/0` and `::1/128` are accepted, `1.2.3.4/24abc` is refused (libmodsecurity: the opposite). Spaces around entries are allowed. A value with a NUL byte is handled as in libmodsecurity 3.0.18; up to 3.0.17 the value ended at the NUL byte.

### ipMatchF

Another name of [ipMatchFromFile](#ipmatchfromfile).

### ipMatchFromFile

**Description:** As [ipMatch](#ipmatch), with the list read from a file or from an `https://` URL.

**Parameter:** One file path, or one URL that starts with `https://`. Macros are not expanded.

**Example:** `SecRule REMOTE_ADDR "@ipMatchFromFile blocked-ips.txt" "id:15,phase:1,deny"`

Each line of the file has any number of entries separated by commas, with or without spaces around them. A `#` starts a comment that runs to the end of the line, and empty lines are ignored. Lines may end with CRLF. An invalid entry is an error that names it.

```
# blocked-ips.txt
192.0.2.10
198.51.100.0/24, 203.0.113.7   # two entries on a line
2001:db8::/32
```

The file or the URL is read once, when the rules are loaded; a change needs the rules to be loaded again. A URL needs the `https-client` feature (on by default); without it the rule is not loaded.

**Differs from libmodsecurity:** As for [ipMatch](#ipmatch). A comment after an entry on the same line and CRLF line ends are accepted, and a file that cannot be read whole is an error, not a shorter list.

### le

**Description:** Matches when the value, as a number, is less than or equal to the parameter.

**Parameter:** An integer. Macros are expanded.

**Example:** `SecRule REQUEST_HEADERS:Content-Length "!@le 1048576" "id:16,phase:1,deny"`

Numbers are read as for [eq](#eq).

### lt

**Description:** Matches when the value, as a number, is less than the parameter.

**Parameter:** An integer. Macros are expanded.

**Example:** `SecRule TX:score "@lt 5" "id:17,phase:2,pass,nolog,skipAfter:END_CHECKS"`

Numbers are read as for [eq](#eq).

### pm

**Description:** Matches when the value contains one of the phrases of the parameter.

**Parameter:** Phrases separated by white space. Macros are not expanded.

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto nessus" "id:18,phase:1,deny,capture"`

ASCII letters match in either case; other bytes are compared as they are. All phrases are searched in one pass over the value, whatever their number (an Aho-Corasick automaton). The match reported is the one that ends first in the value; with `capture`, `TX:0` is the phrase of the list that matched, as the list has it.

A phrase cannot contain white space: use [pmFromFile](#pmfromfile) for those. Between two `|`, pairs of hexadecimal digits are bytes (`a|3c|b` is the phrase `a<b`), and `\:`, `\;`, `\\` and `\"` are the character after the backslash. When the parameter has an invalid hexadecimal digit or another backslash escape, it is used as written.

**Differs from libmodsecurity:** The matcher is the `aho-corasick` crate, not the automaton of libmodsecurity: every occurrence of a phrase is found, and the phrase reported is one of the list. The automaton of libmodsecurity up to 3.0.17 misses some occurrences (`@pm aaBa B bcbA ccc` does not match `AAAb` there), can report a text that is not a phrase of the list, and on some platforms never matches bytes above `\x7f` (its advisory GHSA-j87m-vm3f-93p4).

### pmf

Another name of [pmFromFile](#pmfromfile).

### pmFromFile

**Description:** As [pm](#pm), with the phrases read from files or `https://` URLs, one phrase per line.

**Parameter:** One or more file paths or URLs that start with `https://`, separated by a space. Macros are not expanded.

**Example:** `SecRule REQUEST_URI|ARGS "@pmFromFile bad-paths.txt scanners.txt" "id:19,phase:2,deny,capture"`

A line is a phrase, whole: it can contain spaces, and it is not trimmed. White space at the start or the end of a line is part of the phrase, and so is the carriage return of a CRLF line end, so save the file with LF line ends. Empty lines are ignored, and so are lines whose first character that is not white space is `#`.

```
# bad-paths.txt
/etc/passwd
/etc/shadow
cmd.exe /c
```

The files and URLs are read once, when the rules are loaded. A URL needs the `https-client` feature (on by default); without it the rule is not loaded. The `|hex|` and backslash forms of `@pm` are not read in a file.

**Differs from libmodsecurity:** As for [pm](#pm). A file that cannot be read whole is an error, not a shorter list.

### rbl

**Description:** Looks the value, an IP address or a host name, up in a DNS block list. Matches when the list has it.

**Parameter:** The DNS zone of the list. Macros are not expanded.

**Example:** `SecRule REMOTE_ADDR "@rbl sbl-xbl.spamhaus.org" "id:20,phase:1,deny,capture"`

The name queried is, for an IPv4 address, its four numbers in reverse order before the zone (`4.3.2.1.sbl-xbl.spamhaus.org`); for an IPv6 address, its 32 hexadecimal digits in reverse order; an IPv4-mapped IPv6 address is queried as the IPv4 address. A value that is not exactly an address is queried as a name: `value.zone`.

The operator matches when the name resolves to an IPv4 address in 127.0.0.0/8. Answers outside it, and the codes with which uribl.com (`127.0.0.1`, `127.0.0.255`) and spamhaus.org (`127.255.255.x`) refuse a query, are failed lookups: no match, and the debug log says why. With `capture`, `TX:0` is the value looked up.

A zone with `httpbl.org` in its name needs the access key of [SecHttpBlKey](#sechttpblkey), which is put before the name queried; without the key nothing is looked up and the operator does not match. httpbl.org has IPv4 addresses only: an IPv6 address is not looked up.

Each evaluation is a DNS query made with the resolver of the system, and the request waits for the answer.

**Differs from libmodsecurity:** IPv6 addresses are looked up as block lists define it; libmodsecurity queries them as host names, which no list has. Only a value that is exactly an address is one (`1.2.3.4:80` is a name here). libmodsecurity takes any address a list's name resolves to as a listing, so a list that refuses the queries of a public resolver matches every value there.

### rsub

Not supported: a rule with `@rsub` is not loaded ("Operator: Rsub is not yet supported.").

### rx

**Description:** Matches when the regular expression of the parameter finds a match in the value. It is the operator of a rule that names none.

**Parameter:** A regular expression in the syntax of PCRE2. Macros are expanded.

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@rx (?i)\b(?:curl|wget)/(\d+)" "id:21,phase:1,deny,capture,msg:'Tool, version %{TX.1}'"`

The expression is case sensitive (start it with `(?i)` to ignore case), `.` matches every byte including line breaks, and `^` and `$` also match after and before a line break inside the value (use `\A` and `\z` for the ends of the value). Values are bytes: there is no UTF-8 mode. A build with the `regex-dollar-endonly` feature (off by default) changes the anchors: `^` matches at the start of the value only and `$` at its very end only.

With `capture`, `TX:0` is the text of the first match and `TX:1`, `TX:2`, ... the text of its groups; there is no limit of nine groups. A group that took no part in the match is not written.

An expression that does not compile is an error when the rules are loaded. An expression with a macro is compiled at each evaluation, from the expanded text: the value of the macro is read as an expression, not as plain text, so do not build one from a value the client controls. When that expression does not compile the rule does not match, and `MSC_PCRE_ERROR` and `TX:MSC_PCRE_ERROR` are set to 1.

[SecPcreMatchLimit](#secpcrematchlimit) bounds the work of one search; without it PCRE2's own default applies. A search that hits the limit, or fails otherwise, is not a match and not a mismatch: the rule does not match, also when it is negated (`!@rx`). `MSC_PCRE_ERROR` and `TX:MSC_PCRE_ERROR` are set to 1, with `MSC_PCRE_LIMITS_EXCEEDED` and `TX:MSC_PCRE_LIMITS_EXCEEDED` for the limit, and the debug log has a line at level 1.

### rxGlobal

**Description:** As [rx](#rx), but the search goes on after each match to the end of the value: every match is found, not only the first.

**Parameter:** A regular expression in the syntax of PCRE2. Macros are expanded.

**Example:** `SecRule ARGS "@rxGlobal \b(\d{4})\b" "id:22,phase:2,pass,capture,nolog"`

The rule matches when there is at least one match, as with `@rx`. The difference is in what is recorded: with `capture`, the matches and their groups are numbered one after the other in `TX`. For the example and the value `1999 or 2024`, `TX:0` is `1999`, `TX:1` is `1999` (the group), `TX:2` is `2024` and `TX:3` is `2024`. The places of all matches go to the rule's message. A match is reported once; after an empty match the search moves one character on. Everything else is as for `@rx`, including `SecPcreMatchLimit`, which applies to each search.

### streq

**Description:** Matches when the value is equal to the parameter, byte for byte.

**Parameter:** A string. Macros are expanded.

**Example:** `SecRule REQUEST_HEADERS:X-Api-Key "!@streq %{TX.api_key}" "id:23,phase:1,deny"`

Case sensitive. A parameter that expands to nothing matches the empty value only.

### strmatch

**Description:** Matches when the parameter occurs anywhere in the value. It is the same test as [contains](#contains).

**Parameter:** A string. Macros are expanded.

**Example:** `SecRule REQUEST_HEADERS:User-Agent "@strmatch WebZIP" "id:24,phase:1,deny"`

Case sensitive.

### unconditionalMatch

**Description:** Matches every value.

**Parameter:** None.

**Example:** `SecRule REMOTE_ADDR "@unconditionalMatch" "id:25,phase:1,pass,nolog,setvar:tx.seen=1"`

The rule still needs a variable with a value to be evaluated on. For actions that must always run, `SecAction` does the same without a variable.

### validateByteRange

**Description:** Matches when the value has a byte that is not in the list of the parameter.

**Parameter:** A list of byte values (0 to 255, in decimal) and ranges `first-last`, separated by commas. White space around a number is allowed. Macros are not expanded.

**Example:** `SecRule ARGS "@validateByteRange 9,10,13,32-126,128-255" "id:26,phase:2,deny"`

An empty value never matches. The place of each byte outside the list goes to the rule's message. A parameter with something that is not a number, a number above 255, a range whose first value is greater than its last, or an empty item (a comma at the end) is an error when the rules are loaded.

**Differs from libmodsecurity:** Numbers are decimal digits only; libmodsecurity reads `10x` as 10.

### validateDTD

**Description:** Validates the XML document of the request body against a DTD. Matches when the document is not valid.

**Parameter:** The path of a DTD file. Macros are not expanded.

**Example:** `SecRule XML "@validateDTD order.dtd" "id:27,phase:2,deny,msg:'XML does not follow the DTD'"`

The operator does not look at the value it is given: it validates the document that the XML request body processor parsed (`ctl:requestBodyProcessor=XML`), so the rule names the variable `XML` and runs in phase 2 or later. It also matches when it cannot validate: there is no XML document, the document is not well formed, or the DTD cannot be loaded. The messages of the validator are in the debug log (level 4).

The file must exist when the rules are loaded. It is parsed at the first evaluation and kept: a file changed later is not read again until the rules are loaded again. The DTD is loaded only with [SecXMLExternalEntity](#secxmlexternalentity) `On`; with `Off`, which is the default, the load fails and the operator matches every request with an XML body.

Needs the `libxml2` feature (on by default). Without it the rule is loaded, the file is not looked for, and the operator matches every time (debug log, level 2: "Operator: ValidateDTD is not implemented or malfunctioning.").

**Differs from libmodsecurity:** The DTD is parsed once; libmodsecurity reads the file at every evaluation.

### validateHash

Not supported: a rule with `@validateHash` is not loaded ("Operator: ValidateHash is not yet supported.").

### validateSchema

**Description:** Validates the XML document of the request body against an XML Schema. Matches when the document is not valid.

**Parameter:** The path of an XML Schema file (`.xsd`). Macros are not expanded.

**Example:** `SecRule XML "@validateSchema order.xsd" "id:28,phase:2,deny,msg:'XML does not follow the schema'"`

Everything said of [validateDTD](#validatedtd) applies: the operator validates the document of the XML request body processor and not its value, it matches when there is no document, when the document is not well formed and when the schema cannot be loaded, the schema is parsed once, and it is loaded only with `SecXMLExternalEntity On`. Without the `libxml2` feature it matches every time.

**Differs from libmodsecurity:** The schema is parsed once; libmodsecurity reads the file at every evaluation.

### validateUrlEncoding

**Description:** Matches when the value has a `%` that is not followed by two hexadecimal digits.

**Parameter:** None.

**Example:** `SecRule REQUEST_URI_RAW "@validateUrlEncoding" "id:29,phase:1,deny,msg:'Invalid URL encoding'"`

Use it on a value that is still encoded (`REQUEST_URI_RAW`, or a variable in a rule with `t:none`): a decoded value can have a `%` of its own. `%u0041` is not valid for this operator. An empty value never matches.

### validateUtf8Encoding

**Description:** Matches when the value is not valid UTF-8.

**Parameter:** None.

**Example:** `SecRule ARGS "@validateUtf8Encoding" "id:30,phase:2,deny,msg:'Invalid UTF-8'"`

What is valid is UTF-8 as RFC 3629 defines it. The operator matches at the first of: a character cut short at the end of the value, a byte that cannot be where it is (a continuation byte without a lead byte, `\xf8` to `\xff`), an overlong form (`\xc0\xaf`), a surrogate (U+D800 to U+DFFF), a code point above U+10FFFF. A value of ASCII bytes is valid, also with NUL bytes.

**Differs from libmodsecurity:** Code points from U+110000 to U+13FFFF (the lead byte `\xf4` followed by `\x90` to `\xbf`) are refused; libmodsecurity accepts them.

### verifyCC

**Description:** Looks for credit card numbers: matches when a part of the value that the regular expression finds passes the Luhn check.

**Parameter:** A regular expression in the syntax of PCRE2, compiled as [rx](#rx) compiles its own. Macros are not expanded.

**Example:** `SecRule ARGS "@verifyCC \d{13,16}" "id:31,phase:2,deny,capture,msg:'Credit card number'"`

The expression is searched through the value from one candidate to the next. Only the digits of a candidate count for the check, so the expression may allow spaces or dashes (`(?:\d{4}[ -]?){3}\d{4}`). After a candidate that fails the check, the search goes on one byte after its start, so candidates may overlap. The operator stops at the first number that passes. With `capture`, `TX:0` is that match; its place goes to the rule's message, which `sanitizeMatchedBytes` uses.

An expression that does not compile is an error when the rules are loaded. `SecPcreMatchLimit` applies, and a search that hits it is reported as for `@rx`: the rule does not match, negated (`!@verifyCC`) or not. An expression with `\K`, `\G` or a backtracking verb (`(*COMMIT)`, `(*SKIP)`, `(*PRUNE)`, `(*THEN)`) is searched again from every byte of the value, because one search of it can pass over a number.

**Differs from libmodsecurity:** The value is searched once, where libmodsecurity up to 3.0.18 starts a search at every byte, without `SecPcreMatchLimit`, and takes a failed search for no match. The place of the match is recorded.

### verifyChallenge

**Description:** Matches when the value is a challenge token that the client of the transaction solved, or a pass that a challenge provider issued to it, and it has not expired.

**Parameter:** None.

**Example:**

```
SecRule REQUEST_COOKIES:msc_pass "@verifyChallenge" "id:32,phase:1,pass,nolog,skipAfter:END_CHALLENGE"
SecAction "id:33,phase:1,deny,status:403,setvar:tx.challenge=%{CHALLENGE_TOKEN}"
SecMarker END_CHALLENGE
```

A token is made by the variable `CHALLENGE_TOKEN` for the address and the `User-Agent` of the client, and signed with the key of [SecChallengeKey](#secchallengekey). The browser adds a proof of work and sends both back, usually in the cookie `msc_pass`. The operator checks that the signature is right for this client, that the token is not older than [SecChallengeLifetime](#secchallengelifetime), and that the work is done. A value copied to another address or browser does not match. The reason of a refusal is in the debug log (level 4). Nothing is stored on the server.

Write the rule as in the example and not as `!@verifyChallenge` on the cookie: a request without the cookie has no value for a negated rule to match. The [challenge](#challenge) action does the whole exchange; see [challenge.md](challenge.md).

**Differs from libmodsecurity:** Not in libmodsecurity.

### verifyCPF

**Description:** Looks for Brazilian CPF numbers: matches when a part of the value that the regular expression finds is a CPF with valid check digits.

**Parameter:** A regular expression in the syntax of PCRE2, compiled as [rx](#rx) compiles its own. Macros are not expanded.

**Example:** `SecRule ARGS "@verifyCPF (?:\d{3}\.){2}\d{3}-\d{2}" "id:34,phase:2,deny,capture,msg:'CPF number'"`

The search is the one of [verifyCC](#verifycc). A candidate is valid when its first 11 digits (other characters are skipped) are not one digit repeated or `01234567890`, and the two check digits are right. The capture groups of a match are candidates too, the last one first: `x(\d{11})` finds the number in its group. With `capture`, `TX:0` is the match.

**Differs from libmodsecurity:** The expression is searched once through the value, with `SecPcreMatchLimit`; libmodsecurity up to 3.0.18 starts a search at every byte, in time quadratic in the length of the value. An expression anchored with `^` therefore finds a number at the start of a line only. An expression that does not compile is an error; libmodsecurity loads the rule, and it never matches.

### verifySSN

**Description:** Looks for US social security numbers: matches when a part of the value that the regular expression finds is a plausible SSN.

**Parameter:** A regular expression in the syntax of PCRE2, compiled as [rx](#rx) compiles its own. Macros are not expanded.

**Example:** `SecRule ARGS "@verifySSN \d{3}-?\d{2}-?\d{4}" "id:35,phase:2,deny,capture,msg:'Social security number'"`

The search is the one of [verifyCC](#verifycc). A candidate is valid when it has exactly nine digits (other characters are skipped), they are not one digit repeated and not a run such as `123456789`, the area (the first three) is not `000`, not `666` and below 740, the group (the next two) is not `00`, and the serial (the last four) is not `0000`. With `capture`, `TX:0` is the match.

**Differs from libmodsecurity:** As for [verifyCPF](#verifycpf).

### verifySVNR

**Description:** Looks for Austrian social security numbers (Sozialversicherungsnummer): matches when a part of the value that the regular expression finds is one with a valid check digit.

**Parameter:** A regular expression in the syntax of PCRE2, compiled as [rx](#rx) compiles its own. Macros are not expanded.

**Example:** `SecRule ARGS "@verifySVNR \d{4} ?\d{6}" "id:36,phase:2,deny,capture,msg:'Austrian social security number'"`

The search is the one of [verifyCC](#verifycc). A candidate is valid when its first 10 digits (other characters are skipped) are not one digit repeated, `0123456789` or `1234567890`, and the fourth digit is the check digit of the others. With `capture`, `TX:0` is the match.

**Differs from libmodsecurity:** As for [verifyCPF](#verifycpf). `8888888888` and `9999999999` are refused as the other repeated digits are; libmodsecurity accepts those two.

### within

**Description:** Matches when the value occurs anywhere in the parameter: the reverse of [contains](#contains).

**Parameter:** A string. Macros are expanded.

**Example:** `SecRule REQUEST_METHOD "!@within GET HEAD POST OPTIONS" "id:37,phase:1,deny,msg:'Method not allowed'"`

The parameter is one string, not a list: the value is searched in it as a whole, so with the example `GET` matches, and so do `ET`, `T HEAD` and `POST OPT`. To accept the items of a list only, put a separator around each item and around the value, or use `@rx ^(?:GET|HEAD|POST|OPTIONS)$`. Case sensitive. An empty value always matches.

## Macro expansion

A string of a rule can hold variables as `%{VAR}`, `%{COLLECTION.key}` or `%{COLLECTION:key}`. The engine replaces each with a value of the variable when the string is used in a transaction. The variable is written as a target is, without `&` and `!`; its name and key follow the same rules of case.

Macros are expanded in:

- the actions `msg`, `logdata`, `tag`, `setenv`, `setsid`, `setuid`, `setrsc`, `initcol` (the key), `expirevar`, `redirect` and `setvar` (the name of the variable and its value);
- the parameter of the operators `@rx`, `@rxGlobal`, `@streq`, `@strmatch`, `@contains`, `@containsWord`, `@beginsWith`, `@endsWith`, `@within`, `@eq`, `@ge`, `@gt`, `@le` and `@lt`.

The other [Actions](#actions) and [Operators](#operators) read their text when the configuration is loaded, when no transaction exists. A macro in the parameter of one of the other operators is not expanded: the operator gets the parameter without it.

What a macro gives:

- **A single value:** the value, or nothing when it is empty.
- **A collection with a key** (`%{ARGS.id}`, `%{REQUEST_HEADERS.Host}`, `%{TX.score}`): the most recent value under the key, or nothing when the key is not there.
- **A collection without a key** (`%{ARGS}`) or with a regular expression (`%{TX:/^score_/}`): the first of the values a rule would visit.
- **`%{RULE.id}`** and the other keys of [`RULE`](#rule): the property of the rule the string is in.
- **A name the engine does not know** refuses the configuration, as in a target: "Expecting a variable, got: ...".

A macro is expanded once: a value that has `%{...}` in it is not expanded again. An `@rx` whose expression has a macro is compiled for every evaluation; when the result does not compile, the rule does not match and [MSC_PCRE_ERROR](#msc_pcre_error) is 1.

```apache
# The value that matched, and where, in the log line of the rule.
SecRule ARGS "@detectSQLi" \
    "id:1200,phase:2,deny,status:403,msg:'SQL injection in %{MATCHED_VAR_NAME}',logdata:'%{MATCHED_VAR}'"

# A macro in a setvar value and in the parameter of an operator.
SecAction "id:1201,phase:1,pass,nolog,setvar:tx.allowed_host=www.example.com,setvar:tx.limit=%{tx.default_limit}"
SecRule REQUEST_HEADERS:Host "!@streq %{tx.allowed_host}" "id:1202,phase:1,deny,status:421"
```

**Differs from libmodsecurity:** the `RULE` macros work in every string of every kind of rule (see [`RULE`](#rule)).

## Persistent storage

Five collections keep their variables from one transaction to the next: [`IP`](#ip), [`GLOBAL`](#global), [`RESOURCE`](#resource), [`SESSION`](#session) and [`USER`](#user). Each holds records, and a record holds variables. The names say what the collections are meant for; the engine treats the five alike and never shares a record between two of them.

**Opening a record.** A transaction reads and writes one record of each collection, named by a rule:

| Collection | Action |
|---|---|
| `IP` | [`initcol:ip=<key>`](#initcol), usually `initcol:ip=%{REMOTE_ADDR}` |
| `GLOBAL` | [`initcol:global=<key>`](#initcol) |
| `RESOURCE` | [`initcol:resource=<key>`](#initcol) or [`setrsc:<key>`](#setrsc) |
| `SESSION` | [`setsid:<key>`](#setsid), which also sets [SESSIONID](#sessionid) |
| `USER` | [`setuid:<key>`](#setuid), which also sets [USERID](#userid) |

The action only names the record: nothing is stored until a variable is set. `initcol` does not take `session` or `user`. Until a rule names a record, the key is empty, and every transaction that writes to the collection writes to that one record: name the record first. In a rule with one of these actions and a `setvar`, the record is named before the `setvar` runs. The record key is compared exactly (`AbC` and `abc` are two sessions), and with [`SecWebAppId`](#secwebappid) each application has records of its own.

**Variables.** They are read as `IP:name`, `IP:/regex/` and `IP` (every variable of the record; `&IP` counts them), and written with [`setvar`](#setvar): `setvar:ip.name=value`, `=+N`, `=-N`, `setvar:ip.name` (sets `1`) and `setvar:!ip.name` (removes). Names ignore case. An addition or a subtraction is one step of the storage, so concurrent requests, also in different worker processes, are all counted. The engine adds no variable of its own to a record: there is no `KEY`, `CREATE_TIME`, `UPDATE_COUNTER` or `IS_NEW`.

```apache
SecAction "id:1300,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"
SecRule REQUEST_FILENAME "@streq /login" \
    "id:1301,phase:1,pass,nolog,setvar:ip.logins=+1,expirevar:ip.logins=60"
SecRule IP:logins "@gt 10" "id:1302,phase:1,deny,status:429,msg:'Too many logins from %{REMOTE_ADDR}'"
```

**Expiry.** A variable is gone at the earlier of two times:

- the one [`expirevar:ip.name=<seconds>`](#expirevar) gave it, counted from when the action ran; a later `setvar` keeps that time, and it is not renewed unless `expirevar` runs again;
- its last write plus [`SecCollectionTimeout`](#seccollectiontimeout): 3600 seconds when the directive is not given, at most 2592000, and `0` for no timeout. Every `setvar` and `expirevar` starts it again; reading does not.

A variable that is gone reads as absent, and an addition to it starts from 0. The timeout is per variable, not per record.

**Where the data is.** That depends on how the engine was built:

| Build | Storage |
|---|---|
| default (`lmdb` feature) | an LMDB file, `modsec-shared-collections`, shared by every process that uses the engine (all nginx workers) |
| `redb` feature | a redb file, `modsec-shared-collections.redb`, shared in the same way |
| neither feature | the memory of each process: every nginx worker has its own counters, and they are lost when it exits |

The file is in the directory of [`SecDataDir`](#secdatadir), or in the working directory of the server without it. The directory must exist and be writable by the worker processes. The file is opened once per process, by the first request that uses a collection. A file survives a reload and a restart of the server. On Linux the LMDB file is written without waiting for the disk and is good for one boot of the system: after a reboot the first process starts an empty file. The LMDB file holds up to 1 GiB, and one variable (key and value together) up to 511 bytes, which leaves about 470 for the value.

When the storage fails (the directory is not writable, the file is full), the rules go on without it: nothing is stored and nothing is found. The failure is written to the debug log at level 1 and to the error log of the server, at most once a minute.

**Differs from libmodsecurity:** `SecCollectionTimeout` and `SecDataDir` take effect (libmodsecurity reads and ignores them). `IP`, `&IP`, `IP:/regex/` and `!IP:name` work on the variables of the transaction's own record. The five collections have separate records in the file, so the file cannot be shared with a C++ libmodsecurity. An addition is one step of the storage, and the record is named before the `setvar` of the same rule runs. `setvar:!session.name` removes the variable. Collection names are read in any case in every action.
