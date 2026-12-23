# A lighter CRS: inventory of paranoia level 1

A first step toward a rule set that protects like the OWASP CRS at
paranoia level 1 (PL1) and costs much less per request. The note starts
with the analysis: what PL1 contains, what each part costs in this
engine, and what a lighter form of each part could be. "Results" says
what was built since: step A in `crs-light/build.py`, and the first part
of step C in the engine.

CRS checkout: `21a3cd813` (4 Dec 2026). Engine: `7ca658c`.

## What PL1 is

355 `SecRule`s are active at PL1 (chained rules counted). By job:

| Job | Rules | What they are |
|---|---|---|
| Setup, scoring, reporting (901, 905, 949, 959, 980) | about 150 | numeric and string comparisons on `TX` variables |
| Protocol checks (911, 913, 920, 921, 922) | about 95 | header and request-line checks; 56 of them regexes |
| Request attack detection (930 to 944) | about 115 | 95 regexes, 9 phrase lists, libinjection twice |
| Response checks (950 to 956) | about 60 | 48 regexes and 7 phrase lists on the response body |

The regexes: 200 in all, 106,000 characters of pattern. 17 of them are
over 1,000 characters and hold 85,000 of those characters; the largest
is 10,877.

## What it costs

Library benchmark, one pinned CPU, median of five interleaved runs. Two
workloads: `upstream` (one benign GET with two arguments and a cookie)
and `corpus` (the 60 mixed requests of `test/differential`). The cost of
a group is the time saved by removing it. The runs were noisy (a spread
of 5 to 20 µs on some rows), so read the figures as sizes, not as exact
numbers; a row under about 3% is not distinguishable from zero.

| | upstream | corpus |
|---|---|---|
| Whole transaction | 141 µs | 174 µs |
| Engine with no CRS | 7 µs | 9 µs |
| CRS setup, scoring and reporting only | 17 µs | 19 µs |

By rule file:

| File | upstream | corpus |
|---|---|---|
| 920 protocol enforcement | 25 µs (18%) | 24 µs (14%) |
| 941 XSS | 23 µs (16%) | 34 µs (20%) |
| 932 command injection | 17 µs (12%) | 21 µs (12%) |
| 942 SQL injection | 12 µs (8%) | 20 µs (12%) |
| 950 to 956 response checks | 17 µs (12%) | 2 µs (1%) |
| 934 generic (Node, SSRF, SSTI) | 8 µs (6%) | 8 µs (5%) |
| 930 file access | 7 µs (5%) | 8 µs (5%) |
| 933 PHP | 7 µs (5%) | 8 µs (5%) |
| 944 Java | 6 µs (4%) | 6 µs (4%) |
| 921 protocol attack | 6 µs (4%) | 5 µs (3%) |
| 911, 913, 922, 931, 943 | noise | noise |

(The corpus has almost no response bodies, which is why the response
checks cost nothing there.)

By specific group:

| Group | upstream | corpus |
|---|---|---|
| The 17 regexes over 1,000 characters | 17 µs (12%) | 24 µs (14%) |
| Six "capture, then compare" rules of 920 | 16 µs (11%) | 15 µs (9%) |
| The 24 XSS regex rules (941110 to 941400) | 18 µs (13%) | 25 µs (15%) |
| The 19 SQLi regex rules (942140 to 942560) | 8 µs (6%) | 15 µs (8%) |
| libinjection XSS (941100) | 2 µs | 3 µs |
| libinjection SQLi (942100) | 4 µs | 7 µs |

## Why it costs that

Three patterns explain most of the time. None of them is "a regex is
slow": a single short regex on a short value is cheap.

**1. Every rule visits every value again.** The benign request has
about seven values worth inspecting (two arguments, two names, a cookie
and its name, the file name). The attack rules look at them 880 times:
130 times for command injection, 184 for XSS, 128 for SQL injection, and
so on. On the corpus it is 1,500 times per request. The work is rules
multiplied by values, and the rule count is what CRS keeps growing.

**2. The same decoding is redone by each rule.** The XSS rules all
start with the same six transformations. On the benign request that is
951 transformation steps for seven values (1,691 per request on the
corpus), because each of the 24 rules decodes each value for itself.
Across all families it is about 1,500 steps per request, for perhaps 30
distinct (value, decoding) results.

**3. Rules that match on every request.** A rule that matches costs
several times one that does not: it records the match, runs actions,
expands macros. Six rules in 920 match on every request by design. They
capture a value with a regex like `^.*$`, store it in `TX`, and a
chained rule compares it with a configured list:

- 920430 (protocol version allowed), 920440 (file extension restricted),
  920450 (header name restricted, once per header)
- 920170, 920171, 920180 (method against body headers)

These six cost about as much as all the SQL injection regexes.

The 17 giant regexes are a fourth, smaller pattern. They are word lists
with a little context, generated from lists in `regex-assembly/`:

| Rules | What the regex really is |
|---|---|
| 932230, 932235, 932250, 932260, 932340 | about 750 Unix command names, each letter allowed to be split by quoting tricks, after an optional prefix (`;`, `|`, `$(`, `env`, `sudo` ...) |
| 932370, 932380, 932120, 932125 | about 310 Windows commands and PowerShell cmdlets, same shape |
| 932180 | restricted upload file names |
| 933120 | 574 PHP configuration names followed by `=` |
| 942151 | 282 SQL function names followed by `(` |
| 941160, 941210 | HTML tag and attribute names with separators allowed between letters |
| 934100, 942290, 942360 | keyword alternations (Node.js, MongoDB operators, SQL verbs) |

## Lighter forms

In order of how much they change.

### A. Protocol policy as direct checks

*Targets pattern 3. About 10% of a request. Small, low risk.*

The six "capture, then compare" rules ask simple questions: is this
protocol version in the list, is this extension in the list, is any
header name in the list. Each can be one rule with one operator that
does not match on a normal request, for example a negated `@within` on
the variable itself, or a phrase match of the header names against the
restricted list. No capture, no `TX` round trip, no match on benign
traffic.

The other protocol rules (Content-Length is numeric, Host is not an IP
address, Content-Type syntax, Range values) are small regexes on one
header each and cost little. They could become typed checks later, for
clarity more than for speed.

### B. Word lists as word lists

*Targets the giants. About 12% of a request, and most of the 85,000
characters. Medium size.*

The generated regexes exist because SecLang has no operator that says
"one of these words, with this in front and this behind, tolerant of
shell quoting". The source lists already exist in the CRS repository.
A lighter form keeps the list as data and matches in two steps:

1. Normalize the value once for the evasion in question (drop the
   quoting characters a shell ignores: this is what `t:cmdLine` does).
2. One multi-pattern search for the words; for each hit, check the
   context before and after it with a few lines of code or a very small
   regex.

CRS already does this where it could: 932160, 933150 and 930120 are
`@pmFromFile` on such lists. The proposal is to make the remaining
giants the same kind of rule, which needs one new operator in the
engine: a phrase match with boundary conditions.

### C. One decoding and one scan per value

*Targets patterns 1 and 2. This is the large one: the attack rules are
about 60% of a request. Large, and it changes how rules are written.*

Turn the loop around. Today it is: for each rule, for each value,
decode, then search. The lighter form is: for each value, decode once
per decoding family, scan once, then run only the rules that the scan
says could match.

- **Decoding families.** PL1 uses about ten distinct transformation
  chains. They reduce to a handful of canonical forms: raw; URL-decoded;
  URL, HTML-entity, JavaScript and CSS decoded (the XSS form);
  shell-normalized; path-normalized. A light rule set declares which
  form a rule reads, and the form is computed once per value.
- **One scan.** Every attack rule needs something to be present before
  it can match: a character (`<`, `'`, `(`, `;`, `$`, `/`, `=`, `%`) or
  a word (`select`, `script`, `eval`, `passwd`). A value like `test2`
  or a session id has none of them. One pass over the value finds which
  characters and words are present, and each rule lists what it needs.
  A plain value is then finished after that one pass, instead of after
  130 regex searches.
- **The regexes that remain** run only on values that passed their
  precondition, so they can stay as precise as they are today.

This is not the transformation cache that was tried and always
regressed. A cache stores results and looks them up, and pays for that
on every value. Here nothing is stored or looked up: the rule set is
arranged so that the decoding is done once in the first place. It still
has to be measured before it is believed.

The precondition of each rule must be derived safely (a rule must never
be skipped when it could have matched). For word-list rules it falls
out of form B. For hand-written regexes it has to be extracted from the
pattern or written beside it and checked against the CRS tests.

### D. Fewer rules where they overlap

*Unmeasured. Needs a decision per rule, because it can change
detection.*

- **XSS:** 24 regex rules beside libinjection. Ten of them are "IE XSS
  filter" rules (941190 to 941300) from Internet Explorer's filter,
  each a small pattern on the same decoded value; they could be one
  rule with one multi-pattern search.
- **SQL injection:** 19 regex rules beside libinjection, which costs a
  quarter of what they cost together. Which regexes catch what
  libinjection misses is a question the CRS test suite can answer rule
  by rule.
- **Response checks:** 23 web-shell rules and 16 database-error rules
  are each a signature on the response body. They are one phrase list
  each in spirit; 951100 already gates the SQL error rules with a
  phrase list, and the web-shell rules have no such gate.

### E. Setup and scoring

*About 10 µs of the 17 µs floor. Mostly an engine matter.*

150 rules set defaults, check the paranoia level and add up scores.
The engine does not evaluate a paranoia check that does not match when
the debug log is off (it folded most of these rules away at load time
when this note was written). A light rule set could state its configuration as settings
instead of rules, but the gain left here is small.

## Decisions

- **It may need this engine.** Rewrites that only rearrange rules (A)
  still load in any ModSecurity engine; B and C will use operators that
  exist only here.
- **It is generated, not forked.** `crs-light/build.py CRS_DIR OUT_DIR`
  writes the light rule set from a CRS checkout. Rule ids, messages,
  tags, scores and the settings of `crs-setup.conf` stay, so
  configurations, exclusions and the CRS tests apply unchanged. Each
  rewrite names the rule text it expects, and the build stops when the
  CRS changed it.
- **The bar.** The CRS regression suite gives the same result for the
  light rule set as for the CRS it was built from. A lighter form that
  would catch less goes to the owner first.
- **Order.** A, then C (see "What the measurements changed"); B is
  postponed.

## Results

### Step A: protocol policy (done)

Eight rules rewritten (911100, 920170, 920171, 920180, 920430, 920440,
920450, 920451):

- *Allowed method and protocol version* (911100, 920430): the list is
  the target and the delimited value the parameter
  (`TX:allowed_methods "!@contains |%{REQUEST_METHOD}|"`). One rule, no
  capture, no copy in `TX`, no match on a request that follows the
  policy.
- *Method against body headers* (920170, 920171, 920180): the same
  conditions with the rare one first.
- *Restricted extension* (920440): the extension is looked for in the
  list straight from the capture.
- *Restricted header names* (920450, 920451): a header whose lowercase
  name is not even a substring of the list cannot be on it, so that is
  asked first; the CRS's own rule runs as its chain for what gets past.

What changes for a user: the `logdata` of 911100 and 920430 is the
method or protocol itself, and `TX:request_method`,
`TX:request_protocol` and `TX:extension` are no longer set (nothing in
the CRS reads them).

| | CRS | light | |
|---|---|---|---|
| upstream, mean per transaction | 140.6 µs | 125.0 µs | -11% |
| corpus, mean per transaction | 173.8 µs | 164.6 µs | -5% |

(Seven interleaved runs, medians; the ranges of the two do not
overlap.)

CRS regression suite through nginx, 5,292 tests: the same 5,288 pass
and the same 4 fail with the CRS and with the light rule set. The 65
tests of the rewritten rules and of the plugin additions to their lists
are among those that pass. The 4 that fail on both are not about the
rule set: 980170-1 and -2 expect the C++ library's behavior of not
logging a `noauditlog` rule (which this engine changed on purpose),
920100-4 is a CONNECT request, and 920390-1 is the large POST that the
test backend drops.

### What the measurements changed

The cost of one rule looking at one value is nearly flat: 60 to 125 ns
whatever the size of the regex. The 17 giants cost about twice a small
regex per look, which is 6% of a request, not the 12% their removal
saves (the rest is the look itself: resolving the target, the
transformations, the call). So replacing them with word lists (form B)
would make the rule set smaller and quicker to load, but not much
faster. What a request pays for is the number of looks, which is form
C. B is postponed.

### Step C, first part: plain values (done, in the engine)

A sound version of "one scan, then only the rules that could match"
turned out to be possible without rewriting any rule. When a rule is
loaded, the engine proves from its regex (or its phrase list) that a
value of ASCII letters and digits only cannot match it; such a value is
then skipped by that rule before any transformation. 252 of the 715
rules of the CRS get the proof. See "A plain value is not given to a
rule that cannot match one" in `DESIGN.md`.

It applies to the CRS as it is, and to the light rule set on top of
step A:

| mean per transaction (CRS 4.32-dev) | upstream | corpus |
|---|---|---|
| CRS, engine before | 138.7 µs | 160.3 µs |
| light rules (A), engine before | 123.3 µs | 149.9 µs |
| CRS, engine with the skip | 121.0 µs | 139.2 µs |
| light rules (A), engine with the skip | 107.5 µs | 130.5 µs |
| both, against the start | -22% | -19% |

(Five interleaved runs, medians.) CRS regression suite through nginx
with the new engine: the same 5,288 of 5,292 for both rule sets on
4.32-dev, and 3,876 of 3,876 on 4.8.

### Next

- **Widen "plain".** `/index.html`, `en-US`, `a@b.c` and `1.5` are not
  plain today. The same proof works for any set of bytes: a few more
  classes (`.`, `-`, `_`, `/`, space) would cover most of a benign
  request, each rule keeping the classes it needs.
- **Skip before resolving the targets.** The skip is per value, after
  the rule has collected its targets. A flag per collection ("every
  value of ARGS is plain") would let a rule be skipped whole.
- **The XSS decoding**, repeated by 24 rules, for the values that are
  not skipped.

## Not measured

- The gain of any proposal: every percentage above is the cost of what
  exists, not the saving of a replacement.
- How many values pass the "nothing suspicious here" scan in real
  traffic. The benign request and the test corpus are small samples.
- Per-rule cost inside a family, except for the groups listed.
- False positives and detection of any lighter form.
- Request bodies (JSON, XML, multipart) and large responses, which
  change the balance between families.
