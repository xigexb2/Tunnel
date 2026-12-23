# Audit log encryption

The audit log holds what the clients sent: cookies, authorization headers,
passwords in form fields, personal data in bodies. Whoever can read the log
(the log pipeline, the SIEM, an operator on the web server) can read all of
it. With audit log encryption, chosen parts of each entry are encrypted to
a public key, and only the holder of the matching private key can read
them. The web server never has the private key.

The log stays useful without the key: the entry still says which rules
matched, with their ids, messages, severities and tags, which status was
returned and which client sent the request. The request data in it is
what is hidden.

Only the JSON format (`SecAuditLogFormat JSON`) is supported.

## Setting it up

Make a key pair, keep the private key away from the web server, and give
ModSecurity the public key:

```sh
openssl genpkey -algorithm X25519 -out audit-log-private.pem
openssl pkey -in audit-log-private.pem -pubout -out audit-log-public.pem
```

(`-algorithm EC -pkeyopt ec_paramgen_curve:P-256` makes a P-256 key, for
deployments that require a NIST curve.)

```apache
SecAuditEngine RelevantOnly
SecAuditLogFormat JSON
SecAuditLogParts ABIEFHZ
SecAuditLogEncryptionKey /etc/modsecurity/audit-log-public.pem
SecAuditLogEncryptedParts BIEFH
```

### `SecAuditLogEncryptionKey`

The PEM public key (`-----BEGIN PUBLIC KEY-----`) to encrypt to: an X25519
or a P-256 key. A relative path is relative to the file of the directive.
The file is read when the configuration is loaded; a missing file, a
private key or a key of another kind is a configuration error.

### `SecAuditLogEncryptedParts`

The parts to encrypt, letters as in `SecAuditLogParts` (`B`, `C`, `D`, `E`,
`F`, `G`, `H`, `I`, `J`, `K`). A and Z cannot be encrypted (A has what
places the entry: time, client and server addresses, unique id): naming
them is a configuration error. A part that is not in `SecAuditLogParts`
is not written at all, encrypted or not.

### `SecAuditLogEncryptionCipher`

The authenticated cipher: `AES-128-GCM` (the default), `AES-256-GCM` or
`ChaCha20-Poly1305`.

The three directives can be set at any level. When an inner
configuration (an nginx `location`) and the outer one both set one, the
outer value is used, as for the other audit log directives.

## What the entry looks like

The entry written is the entry without the encrypted parts, plus
`transaction.encrypted`:

```json
{"transaction":{"client_ip":"192.0.2.7","time_stamp":"2026-12-09T10:15:30Z",
 "server_id":"...","client_port":51234,"host_ip":"198.51.100.1","host_port":443,
 "unique_id":"176531253012.345678",
 "request":{"method":"POST","http_version":"1.1","hostname":"www.example.com","uri":"/login"},
 "response":{"http_code":403},
 "producer":{...},
 "messages":[{"message":"SQL Injection Attack Detected via libinjection",
   "details":{"match":"[encrypted]","reference":"[encrypted]",
   "ruleId":"942100","data":"[encrypted]","severity":"2","tags":["attack-sqli", ...], ...}}],
 "encrypted":{"version":1,"key":"5c1f0a9e2b7d4e31","kem":"X25519","cipher":"AES-128-GCM",
   "parts":"BEFHI","enc":"...","data":"..."}}}
```

`request` and `response` are still there, with what says what the request
was without carrying its data: the method, the HTTP version, the host
name, the path (without its query string, when B is encrypted) and the
status. Their headers and bodies are only in `encrypted`.

What changes when a part is encrypted:

| Part | Left out of the clear entry |
|---|---|
| B | `request.headers`; `request.uri` loses its query string (also when part B is not among the parts logged) |
| C, I | `request.body`; C and I are both the request body, so either one encrypts both |
| E | `response.body` |
| F | `response.headers` |
| H | in each message, the request data: `match`, `reference` and `data` become `[encrypted]`, and so do the values that macros put in the message (`msg:'... %{MATCHED_VAR}'`). The rule id, file, line, severity, tags, maturity and accuracy stay. |

`match` is masked whole, not only the value in it: it names the variable
(`ARGS:name`, where the name is the client's) and the operator's parameter,
which gives the value away when the rule tests for one value (`@streq 1`)
and is request data when a macro made it (`@streq %{ARGS.token}`). The
reference gives where the matched values are in the request and how long
they are.

The JSON format does not write parts D, G, J and K, encrypted or not.

The error log of the server (nginx's `error.log`) follows part H: when H
is encrypted, the "ModSecurity: Warning. ..." lines mask the same values.
With part B encrypted, the index line of the Concurrent log masks the
referer, the user agent, the remote user and the query string.

`transaction.encrypted` is the whole entry as it would have been written
without encryption (every part, H unmasked), sealed with HPKE (RFC 9180):

- `key`: the id of the public key, the first 8 bytes of the SHA-256 of
  the public key file's DER, in hex (`openssl pkey -pubin -in
  audit-log-public.pem -outform DER | sha256sum | cut -c1-16`). It says
  which private key opens the entry, when keys are rotated.
- `kem`, `cipher`: the HPKE suite: DHKEM(X25519 or P-256, HKDF-SHA256),
  HKDF-SHA256 and the cipher.
- `parts`: the letters encrypted, of the parts the entry has.
- `enc`, `data`: the encapsulated key and the ciphertext, in base64.

The info string is `ModSecurity audit log entry, version 1`, and the
associated data is the entry's unique id, a zero byte and the part
letters, so that a sealed entry cannot be moved into another entry or
its parts relabelled without the opening failing.

## Reading it

`modsec-audit-decrypt` writes the entries back as they would have been
written without encryption, byte for byte:

```sh
modsec-audit-decrypt -k audit-log-private.pem /var/log/modsec_audit.log
cat entry.json | modsec-audit-decrypt -k audit-log-private.pem
```

It reads serial logs, Concurrent entry files or the standard input, one
entry per line. Entries with nothing encrypted pass through unchanged; an
entry that does not open (another key, a damaged line) is written as it
is and reported on the standard error, and the exit status is 1. The tool
is built with the `modsecurity` crate (`cargo build --release --bin
modsec-audit-decrypt`).

Any HPKE implementation can open the entries with the parameters above.

## When an entry cannot be encrypted

Encrypted parts are never written in clear:

- `SecAuditLogEncryptedParts` without `SecAuditLogEncryptionKey`, or with
  the native format: the parts are left out of the entry, and the debug
  log (level 1) says so.
- An error while sealing: the entry is not written, and the debug log
  (level 1) says why.
- A build without the `audit-log-encryption` feature refuses
  `SecAuditLogEncryptionKey` and `SecAuditLogEncryptionCipher` ("This
  version of ModSecurity was not compiled with audit log encryption
  support.").

## What it does not protect

- The debug log (`SecDebugLog`) writes request data at levels 4 and above,
  in clear. Do not run a high debug level on a server whose log must be
  protected.
- Values that rules copy elsewhere (`setvar` into a persistent collection,
  `exec` scripts) are not touched.
- The clear part of the entry still shows the client and server addresses,
  the path of the request, the status, and which rules matched. Which
  rule matched is itself a fact about the request: whoever has the rules
  can tell, from rule `1` matching, that `ARGS:pin` was what its
  `@streq 4321` tests for.
- nginx adds the request line (`request: "GET /path?query HTTP/1.1"`) to
  every error log line it writes, the ModSecurity lines included: with
  part B encrypted, the query string is still in nginx's `error.log`.
- Encryption is per entry, not per log: entries can still be deleted or
  reordered by whoever can write the log.
