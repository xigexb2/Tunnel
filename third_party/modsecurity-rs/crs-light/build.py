#!/usr/bin/env python3
"""Builds the light rule set from an OWASP CRS checkout.

    crs-light/build.py CRS_DIR OUT_DIR

OUT_DIR gets the layout of a CRS checkout (`crs-setup.conf.example`,
`rules/`), with the rules listed in REWRITES replaced by a lighter form
that detects the same thing. Everything else is copied as it is, so a
configuration, an exclusion or a test written for the CRS applies to the
light rule set unchanged: the rule ids, messages, tags and scores stay.

A rewrite names the text it expects in the rule. When the CRS changes
that rule, the build stops instead of producing a rule nobody looked at.
See `docs/crs-light.md` for what each rewrite is for and what it costs.
"""

import re
import shutil
import sys
from pathlib import Path


def rule_block(text, rule_id):
    """The span of the rule with this id: from its `SecRule` to the blank
    line after its chain."""
    at = text.index(f"id:{rule_id},")
    start = text.rindex("\nSecRule ", 0, at) + 1
    end = text.find("\n\n", at)
    return start, len(text) if end < 0 else end


def swap(block, old, new):
    """Replaces `old`, which must be in the rule exactly once."""
    if block.count(old) != 1:
        raise SystemExit(f"the CRS rule changed: expected once: {old!r}\n{block}")
    return block.replace(old, new)


def drop_line(block, line):
    return swap(block, line + "\\\n", "")


# The allowed-value policies (method, protocol version). The CRS copies
# the value into TX between two `|` with a regex that matches every
# request, and a chained rule looks for it in the list. Here the list is
# the target and the delimited value the parameter: one rule, which does
# not match a request that follows the policy.
def allowed_value(variable, tx_name, tx_list):
    def rewrite(block):
        head, chained = block.split("\n    SecRule ", 1)
        head = swap(head, f'SecRule {variable} "@rx ^.*$"', f'SecRule TX:{tx_list} "!@contains |%{{{variable}}}|"')
        head = drop_line(head, "    capture,")
        head = swap(head, "logdata:'%{MATCHED_VAR}'", f"logdata:'%{{{variable}}}'")
        head = drop_line(head, f"    setvar:'tx.{tx_name}=|%{{tx.0}}|',")
        swap(chained, f'TX:{tx_name} "!@within %{{tx.{tx_list}}}"', "")
        score = re.search(r"setvar:'tx\.inbound_anomaly_score_pl\d=\+%\{tx\.\w+\}'", chained).group(0)
        return swap(head, 'chain"', score + '"')

    return rewrite


# GET or HEAD with a body: the CRS asks for the method first, which
# matches most requests, and then for the header. The header first: a
# request without it is done after one lookup.
def header_before_method(block):
    head, chained = block.split("\n    SecRule ", 1)
    method = 'REQUEST_METHOD "@rx ^(?:GET|HEAD)$"'
    header = re.match(r'(\S+ "[^"]*")', chained).group(1)
    return swap(head, method, header) + "\n    SecRule " + swap(chained, header, method)


# POST without a length: the method before the protocol version, which
# is "not HTTP/2 or 3" for most requests.
def method_before_protocol(block):
    protocol = 'REQUEST_PROTOCOL "!@within HTTP/2 HTTP/2.0 HTTP/3 HTTP/3.0"'
    method = 'REQUEST_METHOD "@streq POST"'
    block = swap(block, protocol, "\0")
    return swap(block, method, protocol).replace("\0", method)


# The file extension policy: the extension is looked for in the list
# from the capture, without a copy in TX.
def restricted_extension(block):
    block = swap(block, "t:none,t:urlDecodeUni,", "t:none,t:urlDecodeUni,t:lowercase,")
    block = drop_line(block, "    setvar:'tx.extension=.%{tx.1}/',")
    block = swap(
        block, 'SecRule TX:EXTENSION "@within %{tx.restricted_extensions}"', 'SecRule TX:restricted_extensions "@contains .%{tx.1}/"'
    )
    return swap(block, '"t:none,t:lowercase,', '"t:none,')


# The header name policy: the CRS writes a TX variable for every header
# of every request. A header whose name is not even part of the list
# cannot be on it, so that is asked first, and the CRS's own rule runs
# as its chain for the few requests that get past.
def restricted_header(tx_list):
    def rewrite(block):
        names = 'SecRule REQUEST_HEADERS_NAMES "@rx ^.*$"'
        head, chained = block.split("\n    SecRule ", 1)
        setvar = re.search(r"    setvar:'tx\.header_name_\d+_%\{tx\.0\}=/%\{tx\.0\}/',\\\n", head).group(0)
        head = swap(head, names, f'SecRule REQUEST_HEADERS_NAMES "@within %{{tx.{tx_list}}}"')
        head = drop_line(head, "    capture,")
        head = swap(head, setvar, "")
        setvar = setvar.strip().rstrip("\\").rstrip(",")
        middle = f'{names[8:]} \\\n        "capture,\\\n        t:none,t:lowercase,\\\n        {setvar},\\\n        chain"'
        chained = "\n".join("    " + line if line else line for line in chained.split("\n"))
        return head + "\n    SecRule " + middle + "\n        SecRule " + chained.lstrip()

    return rewrite


REWRITES = {
    911100: allowed_value("REQUEST_METHOD", "request_method", "allowed_methods"),
    920170: header_before_method,
    920171: header_before_method,
    920180: method_before_protocol,
    920430: allowed_value("REQUEST_PROTOCOL", "request_protocol", "allowed_http_versions"),
    920440: restricted_extension,
    920450: restricted_header("restricted_headers_basic"),
    920451: restricted_header("restricted_headers_extended"),
}


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    crs, out = Path(sys.argv[1]), Path(sys.argv[2])
    (out / "rules").mkdir(parents=True, exist_ok=True)
    shutil.copy(crs / "crs-setup.conf.example", out)
    pending = dict(REWRITES)
    for source in sorted((crs / "rules").iterdir()):
        if source.suffix != ".conf":
            shutil.copy(source, out / "rules")
            continue
        text = source.read_text()
        for rule_id in [i for i in pending if f"id:{i}," in text]:
            start, end = rule_block(text, rule_id)
            text = text[:start] + pending.pop(rule_id)(text[start:end]) + text[end:]
        (out / "rules" / source.name).write_text(text)
    if pending:
        raise SystemExit(f"rules not found in {crs}: {sorted(pending)}")
    print(f"{out}: {len(REWRITES)} rules rewritten")


if __name__ == "__main__":
    main()
