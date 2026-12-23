# libinjection

Injection detection over raw request bytes, with no dependencies. Both
detectors return a finding that says why the input matched, so the reason
can be logged.

## XSS

`detect_xss` answers one question: would these bytes become active content if
a page reflected them into HTML? It tokenizes the input as HTML in each
context a page might reflect it into (text, and attribute values with each
kind of quoting) and checks the tokens against blocklists of tags, attributes,
URL schemes and style constructs that execute.

```rust
if let Some(finding) = libinjection::detect_xss(b"<img src=x onerror=alert(1)>") {
    println!("{finding}"); // onerror attribute in text context
}
```

There is no JavaScript parsing and no scoring: inline styles, unknown tags
and plain text are never flagged, and payloads that only work in a
JavaScript string context are out of scope.

## SQLi

`detect_sqli` answers: would these bytes change the meaning of an SQL query
they were spliced into? It follows libinjection's method. The input is
tokenized as SQL, accepting the string, number and comment syntaxes of
MySQL, PostgreSQL, SQL Server and Oracle at once; the tokens are folded down
to the few that carry structure; and the sequence of their kinds, the
fingerprint, is looked up in a database of 8367 sequences seen in attacks.
The input is scanned as is, as if it started inside a single-quoted string,
and as if it started inside a double-quoted string, and inputs with `#` or
`--x` comments are scanned again under MySQL's comment rules.

```rust
if let Some(finding) = libinjection::detect_sqli(b"1' OR '1'='1") {
    println!("{finding}"); // s&sos fingerprint in single-quoted context
}
```

The fingerprint notation is libinjection's: `s` string, `1` number, `n`
bare word, `o` operator, `&` logic operator, `c` comment, `U` union, `E`
`SELECT`-like expression, `T` statement keyword such as `DROP`, and so on.

## Differences from libinjection

The XSS detector keeps libinjection's model, an HTML tokenizer run in five
reflection contexts over blocklists, and departs from it where the corpora
under `testdata/` showed a better trade-off: fewer false positives (inline
styles, URL schemes, event handler names, end tags) and more attacks
caught (markup that old browsers read their own way, named character
references, dangling markup). The SQLi detector keeps libinjection's
tokenizer, folding, keyword table and fingerprint database, and changes
four rules. Each difference, with what it lets through or adds, is in the
project's `MIGRATION.md` (the `@detectXSS` and `@detectSQLi` entries); the
samples a detector misses or flags on purpose are listed with the reason
in `testdata/*/exceptions/`, and the libinjection commit the data and the
suites come from is in `UPSTREAM.md`.

## Testing

- `cargo test -p libinjection` runs the unit tests, libinjection's
  conformance suites (HTML5 tokenizer, SQL tokenizer, folding and verdicts)
  and the corpus tests under `testdata/`. Every positive sample must be
  detected unless it is listed in that detector's
  `exceptions/positive-exceptions.txt`, and every negative must be clean
  unless listed in `exceptions/negative-exceptions.txt`; stale entries fail
  the test, so the lists only shrink.
- `cargo bench -p libinjection` measures both detectors on values shaped
  like a request's (short values, headers, prose, JSON) and on the corpora.
- The fuzz target `libinjection` (`fuzz/README.md`) runs both detectors on
  generated values.

## License

The SQL keyword table, the fingerprint database, the event handler list and
the test corpora under `testdata/` are derived from
[libinjection](https://github.com/libinjection/libinjection), BSD 3-clause;
see `LICENSE-libinjection`.
