//! The multipart parser alone, against a recording context: for each of
//! the bodies of `support::cases`, everything the parser reports
//! (variables with where their values are in the body, debug log lines,
//! results, temporary files) must be what `tests/data/multipart.trace`
//! says. `UPDATE_TRACE=1 cargo test -p modsecurity-body --test multipart`
//! rewrites that file, for a deliberate change.

mod support;

use modsecurity_body::multipart::{Entries, Flag, PART_HEADER_NAMES_LIMIT, Settings, Uploads};
use support::{Added, CONTENT_TYPE, Recorder, cases, parse, parse_with, trace};

/// The cases with a different mistake in the headers of each part. Such
/// a mistake ends the parsing, so each part is parsed as a body of its
/// own.
const A_PART_AT_A_TIME: [&str; 4] =
    ["filename star errors", "quoting", "content-disposition errors", "part header errors"];

/// The parts of `body`, each as a whole body.
fn one_body_for_each_part(body: &[u8]) -> Vec<Vec<u8>> {
    let text = std::str::from_utf8(body).expect("a body of text");
    let parts = text.strip_prefix("--XyZ\r\n").and_then(|text| text.strip_suffix("--XyZ--\r\n")).expect("boundaries");
    parts.split("--XyZ\r\n").map(|part| format!("--XyZ\r\n{part}--XyZ--\r\n").into_bytes()).collect()
}

#[test]
fn traces() {
    let mut text = String::new();
    for (name, header, body, uploads) in cases() {
        text.push_str(&format!("=== {name}\n"));
        if A_PART_AT_A_TIME.contains(&name) {
            for (n, body) in one_body_for_each_part(&body).iter().enumerate() {
                text.push_str(&format!("--- part {}\n{}", n + 1, trace(&header, body, uploads, false)));
            }
        } else {
            text.push_str(&trace(&header, &body, uploads, name == "broken upload directory"));
        }
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/multipart.trace");
    if std::env::var_os("UPDATE_TRACE").is_some() {
        std::fs::write(path, &text).expect("writing the trace");
    }
    let expected = std::fs::read_to_string(path).expect("tests/data/multipart.trace");
    for (n, (got, want)) in text.lines().zip(expected.lines()).enumerate() {
        assert_eq!(got, want, "line {} of the trace", n + 1);
    }
    assert_eq!(text.lines().count(), expected.lines().count(), "length of the trace");
}

/// The entries of `entries` with `key`, as (value, what the body has at
/// their origin).
fn origins<'a>(added: &'a [Added], body: &'a [u8], entries: Entries, key: &str) -> Vec<(&'a str, &'a str)> {
    let text = |bytes: &'a [u8]| std::str::from_utf8(bytes).expect("text");
    added
        .iter()
        .filter(|a| a.entries == entries && a.key == key.as_bytes())
        .map(|a| (text(&a.value), text(&body[a.at.clone()])))
        .collect()
}

/// The origin of a value is where the value is in the body: for a value
/// that is in the body as it is, the body has the value there.
#[test]
fn an_origin_is_where_the_value_is() {
    let long = "z".repeat(5000);
    let body = [
        "--XyZ\r\nContent-Disposition: form-data; name=\"quoted\"\r\n\r\none\r\ntwo\r\n",
        "--XyZ\r\nContent-Disposition: form-data; name=bare\r\nX-Folded: a\r\n b\r\n\r\n",
        &long,
        "\r\n--XyZ\r\nContent-Disposition: form-data; name=\"up\"; filename=\"x.txt\"\r\n\r\nfile\r\nbody\r\n",
        "--XyZ\r\nContent-Disposition: form-data; name=\"star\"; filename=\"plain\"; filename*=UTF-8'en'%41b\r\n\r\ns\r\n",
        "--XyZ--\r\n",
    ]
    .concat();
    let body = body.as_bytes();
    let uploads = Uploads { tmp_save_files: Some(true), ..Uploads::default() };
    let cx = parse(CONTENT_TYPE, body, uploads, false);
    let at = |entries, key| origins(&cx.added, body, entries, key);

    // A value of two lines, and one longer than the parser's buffer.
    // Each is given with where its name and its value start.
    for (name, value) in [("quoted", "one\r\ntwo"), ("bare", &long[..])] {
        let field = cx.fields.iter().find(|field| field.name == name.as_bytes()).expect("the field");
        assert_eq!(field.value, value.as_bytes(), "{name}");
        assert!(body[field.name_at..].starts_with(name.as_bytes()), "{name}");
        assert!(body[field.value_at..].starts_with(value.as_bytes()), "{name}");
    }

    // A name in quotes and one without.
    assert_eq!(at(Entries::MultipartName, "quoted"), [("quoted", "quoted")]);
    assert_eq!(at(Entries::MultipartName, "bare"), [("bare", "bare")]);

    // A header line, and one with a line folded into it: the origin is
    // the lines as they are in the body.
    let line = "Content-Disposition: form-data; name=bare";
    assert_eq!(at(Entries::MultipartPartHeaders, "bare"), [(line, line), ("X-Folded: a b", "X-Folded: a\r\n b")]);

    // A file that is saved.
    assert_eq!(at(Entries::Files, "up"), [("x.txt", "x.txt")]);
    assert_eq!(at(Entries::MultipartFileName, "up"), [("x.txt", "x.txt")]);
    assert_eq!(at(Entries::FilesNames, "up"), [("up", "up")]);
    assert_eq!(at(Entries::FilesSizes, "up"), [("10", "file\r\nbody")]);
    assert_eq!(at(Entries::FilesTmpContent, "up"), [("file\r\nbody", "file\r\nbody")]);
    // The file it is saved to, under the name of the part.
    let [(path, file_name)] = at(Entries::FilesTmpNames, "up")[..] else { panic!("one file is saved for the part") };
    assert!(path.contains("/upload-file-"), "{path}");
    assert_eq!(file_name, "x.txt");

    // `filename*`: the charset and the language are where they are. The
    // name is not in the body as it is (it is percent-decoded), and its
    // origin starts at the quote before it, as long as the decoded name:
    // what `offset-variable.json` of the regression suite expects.
    assert_eq!(at(Entries::MultipartFileNameCharset, "star"), [("UTF-8", "UTF-8")]);
    assert_eq!(at(Entries::MultipartFileNameLanguage, "star"), [("en", "en")]);
    assert_eq!(at(Entries::Files, "star"), [("Ab", "'%"), ("plain", "plain")]);
}

/// In every body of the cases: the value of a form field and the content
/// of a saved file are what the body has at their origin, and the size of
/// a file is the length of its origin.
#[test]
fn the_content_of_a_part_is_at_its_origin() {
    let mut checked = 0;
    for (name, header, body, uploads) in cases() {
        let cx = parse(&header, &body, uploads, false);
        for field in &cx.fields {
            assert!(body[field.value_at..].starts_with(&field.value), "{name}: {field:?}");
            checked += 1;
        }
        for added in &cx.added {
            let there = &body[added.at.clone()];
            match added.entries {
                Entries::FilesTmpContent => assert_eq!(added.value, there, "{name}: {added:?}"),
                Entries::FilesSizes => assert_eq!(added.value, there.len().to_string().as_bytes(), "{name}: {added:?}"),
                _ => continue,
            }
            checked += 1;
        }
    }
    assert!(checked > 40, "{checked}");
}

/// What the parser reports for a body of one part with the
/// Content-Disposition header `disposition` and the content `x`.
fn part_with(disposition: &str) -> Recorder {
    let body = format!("--XyZ\r\nContent-Disposition: {disposition}\r\n\r\nx\r\n--XyZ--\r\n");
    parse(CONTENT_TYPE, body.as_bytes(), Uploads::default(), false)
}

/// A flag as the value of its variable.
fn bit(on: bool) -> &'static [u8] {
    if on { b"1" } else { b"0" }
}

/// The value of the flag `flag`.
fn flag(cx: &Recorder, flag: Flag) -> &[u8] {
    let (_, value) = cx.flags.iter().rfind(|(f, _)| *f == flag).expect("the flag is set");
    value
}

/// A parameter given twice is refused, and so it is when the first one
/// is empty: a server that takes the first reads `filename=""` (a form
/// field, whose content is an argument) where this parser, taking the
/// second, would read a file (whose content is in no argument).
#[test]
fn a_parameter_given_twice_is_refused_also_after_an_empty_one() {
    for disposition in [
        "form-data; name=\"a\"; name=\"b\"",
        "form-data; name=\"\"; name=\"b\"",
        "form-data; name=\"a\"; filename=\"x\"; filename=\"y.php\"",
        "form-data; name=\"a\"; filename=\"\"; filename=\"y.php\"",
        "form-data; name=\"a\"; filename*=UTF-8''x; filename*=UTF-8''y.php",
        "form-data; name=\"a\"; filename*=UTF-8''; filename*=UTF-8''y.php",
    ] {
        let cx = part_with(disposition);
        let error = cx.error.as_deref().unwrap_or_default();
        assert!(error.contains("Invalid Content-Disposition header"), "{disposition}: {error}");
        assert_eq!(flag(&cx, Flag::MultipartDuplicatePartHeader), b"1", "{disposition}");
        assert!(cx.fields.is_empty() && values(&cx, Entries::Files).is_empty(), "{disposition}");
    }

    // One of each is a part as any other: `filename` and `filename*` are
    // two parameters, and an empty file name is a form field (what a
    // browser sends for a file input nothing was chosen for).
    let cx = part_with("form-data; name=\"a\"; filename=\"x\"; filename*=UTF-8''y");
    assert_eq!((cx.error.as_deref(), flag(&cx, Flag::MultipartDuplicatePartHeader)), (None, &b"0"[..]));
    let cx = part_with("form-data; name=\"a\"; filename=\"\"");
    assert_eq!((cx.error.as_deref(), flag(&cx, Flag::MultipartDuplicatePartHeader)), (None, &b"0"[..]));
    assert_eq!(field_values(&cx), ["x"]);
}

/// `form-data` and the names of its parameters are read in lower case
/// only. Written in another case (which RFC 7578 allows, and PHP reads)
/// they are refused, not ignored: the body is in error.
#[test]
fn the_disposition_and_its_parameters_are_read_in_lower_case() {
    for disposition in ["Form-Data; name=\"a\"", "form-data; Name=\"a\"", "form-data; name=\"a\"; FileName=\"x.php\""] {
        let cx = part_with(disposition);
        let error = cx.error.as_deref().unwrap_or_default();
        assert!(error.contains("Invalid Content-Disposition header"), "{disposition}: {error}");
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"1", "{disposition}");
        assert!(cx.fields.is_empty() && values(&cx, Entries::Files).is_empty(), "{disposition}");
    }
}

/// A part with `filename*` and no `filename` that is not empty is a form
/// field, as it is for a server that does not know `filename*`: its
/// content is an argument, and the part is flagged as invalid. The name
/// of `filename*` is still a file name of the body.
#[test]
fn filename_star_alone_does_not_make_a_file() {
    for disposition in [
        "form-data; name=\"a\"; filename*=UTF-8''x.php",
        "form-data; name=\"a\"; filename=\"\"; filename*=UTF-8''x.php",
        "form-data; name=\"a\"; filename*=UTF-8''x.php; filename=\"\"",
        "form-data; name=\"a\"; filename*=UTF-8''",
        "form-data; name=\"a\"; filename=\"\"; filename*=UTF-8''",
    ] {
        let cx = part_with(disposition);
        assert_eq!(cx.error, None, "{disposition}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidPart), b"1", "{disposition}");
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"1", "{disposition}");
        assert_eq!((&cx.fields[0].name[..], &cx.fields[0].value[..]), (&b"a"[..], &b"x"[..]), "{disposition}");
        assert!(!cx.added.iter().any(|a| a.entries == Entries::Files), "{disposition}");
        let file_names: Vec<_> = cx.added.iter().filter(|a| a.entries == Entries::MultipartFileName).collect();
        assert_eq!(file_names.len(), usize::from(disposition.contains("x.php")), "{disposition}");
        assert!(cx.text().contains("filename* without a non-empty filename in Content-Disposition, part \"a\"."));
    }

    // With a `filename`, the part is a file and nothing is wrong with it.
    let cx = part_with("form-data; name=\"a\"; filename=\"x.php\"; filename*=UTF-8''x.php");
    assert_eq!(flag(&cx, Flag::MultipartInvalidPart), b"0");
    assert!(cx.added.iter().any(|a| a.entries == Entries::Files && a.key == b"a"));
    assert!(cx.fields.is_empty());
}

/// The values of the form fields that `cx` was given, as text.
fn field_values(cx: &Recorder) -> Vec<String> {
    cx.fields.iter().map(|field| String::from_utf8_lossy(&field.value).into_owned()).collect()
}

/// The entries of `entries` that `cx` has, as text.
fn values(cx: &Recorder, entries: Entries) -> Vec<String> {
    let added = cx.added.iter().filter(|a| a.entries == entries);
    added.map(|a| String::from_utf8_lossy(&a.value).into_owned()).collect()
}

/// A part with a `filename` and a `filename*`: servers do not agree on
/// which names the file, so both are file names of the body, and that
/// they are not the same is reported.
#[test]
fn both_file_names_of_a_part_are_reported() {
    for disposition in [
        "form-data; name=\"a\"; filename=\"x.php\"; filename*=UTF-8''safe.jpg",
        "form-data; name=\"a\"; filename*=UTF-8''safe.jpg; filename=\"x.php\"",
    ] {
        let cx = part_with(disposition);
        assert_eq!(values(&cx, Entries::Files), ["safe.jpg", "x.php"], "{disposition}");
        assert_eq!(values(&cx, Entries::MultipartFileName), ["safe.jpg", "x.php"], "{disposition}");
        assert_eq!(values(&cx, Entries::FilesNames), ["a"], "{disposition}");
        assert!(cx.text().contains("file names differ"), "{disposition}");
        // Not a strict error: a rule on the difference refuses it.
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"0", "{disposition}");
    }

    // The same name twice is one name, and no difference.
    let cx = part_with("form-data; name=\"a\"; filename=\"x.txt\"; filename*=UTF-8''x%2Etxt");
    assert_eq!(values(&cx, Entries::Files), ["x.txt"]);
    assert_eq!(values(&cx, Entries::MultipartFileName), ["x.txt"]);
    assert!(!cx.text().contains("file names differ"));

    // An empty name is not a file name, and differs from one that is not
    // empty.
    let cx = part_with("form-data; name=\"a\"; filename=\"\"; filename*=UTF-8''x.php");
    assert_eq!(values(&cx, Entries::MultipartFileName), ["x.php"]);
    assert!(cx.text().contains("file names differ"));
    let cx = part_with("form-data; name=\"a\"; filename=\"\"; filename*=UTF-8''");
    assert!(!cx.text().contains("file names differ"));
}

/// An empty `filename*` next to a `filename`, and a control character in
/// a file name, make the part invalid.
#[test]
fn file_names_no_client_sends_are_invalid() {
    for disposition in [
        "form-data; name=\"a\"; filename=\"x.php\"; filename*=UTF-8''",
        "form-data; name=\"a\"; filename=\"x\ty.jpg\"",
        "form-data; name=\"a\"; filename=\"x\x7f.jpg\"",
        "form-data; name=\"a\"; filename=\"x.jpg\"; filename*=UTF-8''x.jpg%00.php",
        "form-data; name=\"a\"; filename*=UTF-8''x%0a.php",
    ] {
        let cx = part_with(disposition);
        assert_eq!(cx.error, None, "{disposition}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidPart), b"1", "{disposition}");
    }
    let cx = part_with("form-data; name=\"a\"; filename=\"x y.jpg\"; filename*=UTF-8''x%20y.jpg");
    assert_eq!(flag(&cx, Flag::MultipartInvalidPart), b"0");
    // A name past a NUL byte is a name as it is.
    let cx = part_with("form-data; name=\"a\"; filename=\"x.jpg\"; filename*=UTF-8''x.jpg%00.php");
    assert_eq!(values(&cx, Entries::Files), ["x.jpg\0.php", "x.jpg"]);
}

/// The name of `filename*` is accepted under three charsets; another
/// charset, or a byte the charset does not have, makes the part invalid.
/// The file names are still reported.
#[test]
fn the_charset_of_filename_star_is_checked() {
    for (star, warning) in [
        ("utf-8''a%C3%A9.txt", None),
        ("ISO-8859-1''a%E9.txt", None),
        ("us-ascii''a.txt", None),
        ("utf-7''a.+AHA-hp", Some("filename* charset not allowed: utf-7.")),
        ("windows-1252''a.txt", Some("filename* charset not allowed: windows-1252.")),
        ("ISO-8859-1''a%80.txt", Some("filename* byte not allowed under charset ISO-8859-1.")),
        ("us-ascii''a%E9.txt", Some("filename* byte not allowed under charset us-ascii.")),
    ] {
        let cx = part_with(&format!("form-data; name=\"a\"; filename=\"a.txt\"; filename*={star}"));
        assert_eq!(cx.error, None, "{star}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidPart), bit(warning.is_some()), "{star}");
        assert_eq!(flag(&cx, Flag::MultipartStrictError), bit(warning.is_some()), "{star}");
        assert!(warning.is_none_or(|warning| cx.text().contains(warning)), "{star}");
        assert_eq!(values(&cx, Entries::MultipartFileNameCharset).len(), 1, "{star}");
        assert!(!values(&cx, Entries::Files).is_empty(), "{star}");
    }
}

/// The language of `filename*` is a language tag or nothing: with any
/// other character before its closing quote, the header is refused. In
/// `filename*=UTF-8'; filename="x.php"; y='a.txt` the "language" holds a
/// parameter that a parser without `filename*` reads.
#[test]
fn the_language_of_filename_star_is_a_language_tag() {
    for language in ["\"", "\\", "; filename=\"x.php\"; y=", "en US", "en\tUS", "en_US", "\u{e9}", "en;", "a=b"] {
        let cx = part_with(&format!("form-data; name=\"a\"; filename=\"a.txt\"; filename*=UTF-8'{language}'a.txt"));
        let error = cx.error.as_deref().unwrap_or_default();
        assert!(error.contains("(-17): filename*: invalid language or closing quote not found"), "{language}: {error}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidQuoting), b"1", "{language}");
        assert!(values(&cx, Entries::Files).is_empty() && cx.fields.is_empty(), "{language}");
    }
    for language in ["", "en", "de-CH-1996", "zh-Hant-TW", "x-1"] {
        let cx = part_with(&format!("form-data; name=\"a\"; filename=\"a.txt\"; filename*=UTF-8'{language}'a.txt"));
        assert_eq!(cx.error, None, "{language}");
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"0", "{language}");
        assert_eq!(
            values(&cx, Entries::MultipartFileNameLanguage),
            Vec::from_iter((!language.is_empty()).then_some(language))
        );
    }
}

/// A part whose Content-Type is a multipart media type is an invalid
/// part, a field or a file: what is in it is not parsed. Its content is
/// still the value of the field, or the file.
#[test]
fn a_part_that_is_a_multipart_body_is_invalid() {
    let nested = "--in\r\nContent-Disposition: attachment; filename=\"shell.php\"\r\n\r\nx\r\n--in--";
    let body = |disposition: &str, content_type: &str| {
        format!("--XyZ\r\nContent-Disposition: {disposition}\r\n{content_type}\r\n\r\n{nested}\r\n--XyZ--\r\n")
    };
    let field = "form-data; name=\"up\"";
    let file = "form-data; name=\"up\"; filename=\"page.mht\"";
    for (disposition, content_type) in [
        (field, "Content-Type: multipart/mixed; boundary=in"),
        (file, "Content-Type: multipart/related; boundary=in"),
        (field, "content-type: MULTIPART/Mixed; boundary=in"),
        (field, "Content-Type:\r\n multipart/mixed; boundary=in"),
        (file, "Content-Type: \u{a0}multipart; boundary=in"),
    ] {
        let cx = parse(CONTENT_TYPE, body(disposition, content_type).as_bytes(), Uploads::default(), false);
        assert_eq!(cx.error, None, "{content_type}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidPart), b"1", "{content_type}");
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"1", "{content_type}");
        let text = cx.text();
        assert!(
            text.contains("debug[3] Multipart: Invalid part (nested multipart body is not inspected): name \"up\","),
            "{text}"
        );
        assert!(text.contains("debug[4] Multipart: Warning: nested multipart part not inspected."), "{text}");
        let (files, fields) = if disposition == file { (1, 0) } else { (0, 1) };
        assert_eq!((values(&cx, Entries::FilesSizes).len(), cx.fields.len()), (files, fields), "{content_type}");
    }

    for content_type in ["Content-Type: text/plain", "Content-Type: application/x-multipart", "Content-Type:"] {
        let cx = parse(CONTENT_TYPE, body(file, content_type).as_bytes(), Uploads::default(), false);
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"0", "{content_type}");
    }
}

/// A boundary without quotes that has a character servers read in more
/// than one way (it ends the value for some, or is a quote for others)
/// is flagged; the body is parsed with the boundary as it is written.
#[test]
fn a_boundary_without_quotes_has_plain_characters_only() {
    let parse_with = |header: &str, boundary: &str| {
        let body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--{boundary}--\r\n");
        parse(header.as_bytes(), body.as_bytes(), Uploads::default(), false)
    };
    for boundary in ["ab,cd", "ab'cd", "'abc'", "ab cd", "ab(cd", "ab)cd", "ab/cd", "ab:cd", "ab=cd", "ab?cd", ",b"] {
        let cx = parse_with(&format!("multipart/form-data; boundary={boundary}"), boundary);
        assert_eq!(cx.error, None, "{boundary}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidQuoting), b"1", "{boundary}");
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"1", "{boundary}");
        assert_eq!(field_values(&cx), ["1"], "{boundary}");
        assert!(cx.text().contains("Multipart: Invalid boundary in C-T (character that needs quoting)."));
    }
    // In quotes, they are characters of the boundary.
    let cx = parse_with("multipart/form-data; boundary=\"a,b c\"", "a,b c");
    assert_eq!((cx.error.as_deref(), flag(&cx, Flag::MultipartInvalidQuoting)), (None, &b"0"[..]));
    // The characters that need no quotes, and a parameter after the
    // boundary, which is not part of it.
    for (header, boundary) in [
        ("multipart/form-data; boundary=AZaz09+_-.b", "AZaz09+_-.b"),
        ("multipart/form-data; boundary=abc; charset=utf-8", "abc"),
    ] {
        let cx = parse_with(header, boundary);
        assert_eq!((cx.error.as_deref(), flag(&cx, Flag::MultipartStrictError)), (None, &b"0"[..]), "{header}");
    }
}

/// A line that starts with `--` looks like a boundary however short it
/// is: `--` alone, which a server that reads any line of two dashes as a
/// delimiter ends the part at, counts for `MULTIPART_UNMATCHED_BOUNDARY`
/// as a longer one does. It is data all the same (an SQL dump, the
/// separator of a signature), and no strict error.
#[test]
fn a_short_line_of_dashes_looks_like_a_boundary() {
    let part = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n";
    let unmatched = |body: String| {
        let cx = parse(CONTENT_TYPE, body.as_bytes(), Uploads::default(), false);
        (String::from_utf8_lossy(flag(&cx, Flag::MultipartUnmatchedBoundary)).into_owned(), cx.error.clone())
    };
    for line in ["--\n", "--\r\n", "-- \n", "--\t\r\n", "--x\n", "--\tx\r\n", "-----BEGIN\r\n"] {
        // In a part, with a boundary after it.
        assert_eq!(unmatched(format!("{part}data\r\n{line}more\r\n--XyZ--\r\n")), ("2".into(), None), "{line:?}");
        assert_eq!(unmatched(format!("{part}{line}more\r\n--XyZ--")), ("2".into(), None), "{line:?}");
        // Before the first boundary.
        assert_eq!(unmatched(format!("{line}{part}data\r\n--XyZ--\r\n")), ("1".into(), None), "{line:?}");
    }
    for line in ["-\n", "-\r\n", "- -\n", "\n"] {
        assert_eq!(unmatched(format!("{part}data\r\n{line}more\r\n--XyZ--\r\n")), ("0".into(), None), "{line:?}");
    }

    let cx =
        parse(CONTENT_TYPE, format!("{part}data\r\n--\nmore\r\n--XyZ--\r\n").as_bytes(), Uploads::default(), false);
    assert_eq!(flag(&cx, Flag::MultipartStrictError), b"0");
    assert_eq!(values(&cx, Entries::FilesSizes), ["13"]);
}

/// `--` and the boundary inside a line, wherever in the line: a server
/// that does not ask for a line break before a boundary ends the part
/// there. The part is invalid, and the line counts as an unmatched
/// boundary. A line is searched whole, however long it is.
#[test]
fn the_boundary_inside_a_line_is_an_invalid_part() {
    let file = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n";
    let hidden = "\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1\r\n--XyZ--\r\n";
    let flags = |body: &str| {
        let cx = parse(CONTENT_TYPE, body.as_bytes(), Uploads::default(), false);
        let text = |flag_: Flag| String::from_utf8_lossy(flag(&cx, flag_)).into_owned();
        let logged = cx.text().contains("debug[3] Multipart: Invalid part (boundary inside a line).");
        assert_eq!(logged, text(Flag::MultipartInvalidPart) == "1");
        (text(Flag::MultipartInvalidPart), text(Flag::MultipartUnmatchedBoundary))
    };
    let found_in_a_part = ("1".to_string(), "2".to_string());

    // After any number of bytes of the line: within the first piece the
    // parser looks at, at the end of it, across two pieces, and further.
    for before in [1, 100, 4086, 4087, 4090, 4093, 4094, 4095, 4096, 4097, 8200, 20000] {
        let body = format!("{file}{}--XyZ{hidden}", "x".repeat(before));
        assert_eq!(flags(&body), found_in_a_part, "after {before} bytes");
    }
    // In a line that starts with `--`, in a form field, in a part header.
    assert_eq!(flags(&format!("{file}--zz--XyZ{hidden}")), found_in_a_part);
    let field = "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n";
    assert_eq!(flags(&format!("{field}\r\n{}--XyZ{hidden}", "y".repeat(5000))), found_in_a_part);
    assert_eq!(flags(&format!("{field}X-Note: a--XyZ\r\n\r\n1\r\n--XyZ--\r\n")), found_in_a_part);
    // Before the first boundary.
    let preamble = format!("{}--XyZ\r\n{field}\r\n1\r\n--XyZ--\r\n", "p".repeat(5000));
    assert_eq!(flags(&preamble), ("1".to_string(), "1".to_string()));

    // Not the boundary: a part of it, at the end of a long line and at
    // the end of a piece, and another one.
    let not_found = ("0".to_string(), "0".to_string());
    for line in [format!("{}--Xy", "x".repeat(5000)), format!("{}--Xy", "x".repeat(4092)), "a--XyY".to_string()] {
        assert_eq!(flags(&format!("{file}{line}\r\n--XyZ--\r\n")), not_found, "{}", &line[line.len() - 8..]);
    }

    // A boundary line is not a line with the boundary inside it, also
    // when the boundary is in it twice (the boundary `-`, whose final line
    // is five dashes).
    let cx = parse(
        b"multipart/form-data; boundary=-",
        b"---\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n-----\r\n",
        Uploads::default(),
        false,
    );
    assert_eq!((cx.error.as_deref(), flag(&cx, Flag::MultipartStrictError)), (None, &b"0"[..]));
    assert_eq!(field_values(&cx), ["b"]);
}

/// Blanks before or after the `=` of `name`, `filename` or `filename*`
/// refuse the header: a parser that looks for `name="` or `filename=`
/// does not see the parameter.
#[test]
fn blanks_around_the_equals_sign_of_a_parameter_refuse_the_header() {
    for (disposition, parameter) in [
        ("form-data; name= \"a\"", "name"),
        ("form-data; name =\"a\"", "name"),
        ("form-data; name\t=\ta", "name"),
        ("form-data; name=\"a\"; filename= \"a.txt\"", "filename"),
        ("form-data; name=\"a\"; filename\t=\"a.txt\"", "filename"),
        ("form-data; name=\"a\"; filename=\"a.txt\"; filename*= UTF-8''a.txt", "filename"),
        // Both: the one of the file name is the one named.
        ("form-data; name = \"a\"; filename = \"a.txt\"", "filename"),
    ] {
        let cx = part_with(disposition);
        let expected = format!("Multipart: Invalid Content-Disposition header ({parameter}).");
        assert_eq!(cx.error.as_deref(), Some(&expected[..]), "{disposition}");
    }
    // A header without a name is refused for that.
    let cx = part_with("form-data; filename= \"a.txt\"");
    assert_eq!(cx.error.as_deref(), Some("Multipart: Content-Disposition header missing name field."));
}

/// The invalid quoting of a Content-Disposition header that is read to
/// its end: the value of `MULTIPART_INVALID_QUOTING`, and the body is in
/// no error.
fn invalid_quoting_of(disposition: &str) -> bool {
    let cx = part_with(disposition);
    assert_eq!(cx.error, None, "{disposition}");
    flag(&cx, Flag::MultipartInvalidQuoting) == b"1"
}

#[test]
fn a_value_without_quotes_has_plain_characters_only() {
    for value in ["a*b", "a{b", "a}b", "*", "a'b"] {
        for disposition in [format!("form-data; name={value}"), format!("form-data; name=\"a\"; filename={value}")] {
            let cx = part_with(&disposition);
            assert_eq!(cx.error, None, "{disposition}");
            assert_eq!(flag(&cx, Flag::MultipartInvalidQuoting), b"1", "{disposition}");
            let parameter = if disposition.contains("filename") { "filename" } else { "name" };
            let line = format!("unquoted {parameter} value with a character that needs quoting: {value}\n");
            assert!(cx.text().contains(&line), "{disposition}: {}", cx.text());
        }
        // In double quotes, they are characters of the value.
        assert!(!invalid_quoting_of(&format!("form-data; name=\"{}\"", value.replace('\'', ""))), "{value}");
    }
    assert!(!invalid_quoting_of("form-data; name=AZaz09!#$%&+-.^_`|~"));
    assert!(!invalid_quoting_of("form-data; name=\"a\"; filename=AZaz09!#$%&+-.^_`|~"));
}

/// After the value of `name` or `filename` comes the end of the header,
/// or `;` and another parameter; after the one of `filename`, `; ` and no
/// other blanks.
#[test]
fn what_follows_a_value_is_the_end_or_another_parameter() {
    for (disposition, invalid) in [
        // The last value, with something after it.
        ("form-data; name=\"a\";", true),
        ("form-data; name=\"a\" ", true),
        ("form-data; name=\"a\"\t;", true),
        ("form-data; name=a;", true),
        ("form-data; name=\"a\"; filename=\"a.txt\";", true),
        ("form-data; name=\"a\"; filename=\"a.txt\" ", true),
        ("form-data; name=\"a\"; filename=\"a.txt\"\t", true),
        ("form-data; name=\"a\"; filename=\"a.txt\" ;", true),
        ("form-data; name=\"a\"; filename=a.txt;", true),
        ("form-data; filename=\"a.txt\"; name=\"a\" ", true),
        // A value without quotes ends at the blank for some, at the `;`
        // for others.
        ("form-data; name=a ; filename=\"a.txt\"", true),
        ("form-data; name=a\t; filename=\"a.txt\"", true),
        ("form-data; name=a; filename=\"a.txt\"", false),
        ("form-data; name=\"a\" ; filename=\"a.txt\"", false),
        ("form-data; name=\"a\";filename=\"a.txt\"", false),
        ("form-data; name=\"a\";\tfilename=\"a.txt\"", false),
        // After a file name: `; ` only.
        ("form-data; filename=\"a.txt\"; name=\"a\"", false),
        ("form-data; filename=a.txt; name=a", false),
        ("form-data; filename=\"a.txt\";name=\"a\"", true),
        ("form-data; filename=a.txt;name=a", true),
        ("form-data; filename=\"a.txt\";\tname=\"a\"", true),
        ("form-data; filename=\"a.txt\" ; name=\"a\"", true),
        ("form-data; name=\"a\"; filename=\"a.txt\";filename*=UTF-8''a.txt", true),
        ("form-data; name=\"a\"; filename=\"a.txt\"; filename*=UTF-8''a.txt", false),
        // `filename*` is not looked at: its value ends at the `;`.
        ("form-data; name=\"a\"; filename=\"a.txt\"; filename*=UTF-8''a.txt;", false),
    ] {
        assert_eq!(invalid_quoting_of(disposition), invalid, "{disposition}");
    }
    // `; ` and nothing after it is a header without the parameter it
    // announces, as before.
    let cx = part_with("form-data; name=\"a\"; filename=\"a.txt\"; ");
    assert!(cx.error.as_deref().is_some_and(|error| error.contains("(-3): missing parameter after ';'")));
    assert_eq!(flag(&cx, Flag::MultipartInvalidQuoting), b"1");
}

/// An RFC 2047 encoded-word in the name of a part in quotes: a server
/// that decodes it has another name.
#[test]
fn an_encoded_word_in_a_quoted_name_is_invalid_quoting() {
    for disposition in [
        "form-data; name=\"=?UTF-8?Q?id?=\"",
        "form-data; name='=?utf-8?b?aWQ=?='",
        "form-data; name=\"user=?utf-8?Q?id?=x\"; filename=\"a.txt\"",
    ] {
        let cx = part_with(disposition);
        assert_eq!(cx.error, None, "{disposition}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidQuoting), b"1", "{disposition}");
        assert!(cx.text().contains("RFC 2047 encoded-word in a quoted Content-Disposition name: "), "{disposition}");
        // The name is the one written.
        assert!(values(&cx, Entries::MultipartName)[0].contains("=?"), "{disposition}");
    }
    // What is not one, and one in a file name (as .NET writes a name
    // that is not ASCII).
    for disposition in [
        "form-data; name=\"=?x?=\"",
        "form-data; name=\"=?utf-8?Q?id\"",
        "form-data; name=\"f\"; filename=\"=?utf-8?B?w6lhLnR4dA==?=\"",
    ] {
        assert!(!invalid_quoting_of(disposition), "{disposition}");
    }
    // Without quotes the value ends before the `=`: the header is refused.
    let cx = part_with("form-data; name==?UTF-8?Q?id?=");
    assert!(cx.error.as_deref().is_some_and(|error| error.contains("(-12): expected ';' after parameter value")));
}

/// A backslash in the name of a part in quotes: servers do not agree on
/// the name it makes.
#[test]
fn a_backslash_in_a_quoted_name_is_invalid_quoting() {
    for (disposition, name) in [
        ("form-data; name=\"i\\d\"", "i\\d"),
        ("form-data; name=\"a\\\"b\"", "a\"b"),
        ("form-data; name=\"user[name]\\\\\"; filename=\"a.txt\"", "user[name]\\"),
        ("form-data; name='a\\'b'", "a'b"),
    ] {
        let cx = part_with(disposition);
        assert_eq!(cx.error, None, "{disposition}");
        assert_eq!(flag(&cx, Flag::MultipartInvalidQuoting), b"1", "{disposition}");
        assert!(cx.text().contains("Multipart: Invalid quoting detected: backslash in a quoted name\n"));
        // The name is read as before.
        assert_eq!(values(&cx, Entries::MultipartName), [name], "{disposition}");
    }
    // In a file name it is accepted.
    assert!(!invalid_quoting_of("form-data; name=\"f\"; filename=\"C:\\\\dir\\file.txt\""));
}

/// A CR in a part header line that is not the one of its CRLF: a server
/// that ends the line there reads other headers.
#[test]
fn a_cr_alone_in_a_part_header_line_is_an_invalid_part() {
    let parse_headers = |headers: &str| {
        let body = format!("--XyZ\r\n{headers}\r\nx\r\n--XyZ--\r\n");
        parse(CONTENT_TYPE, body.as_bytes(), Uploads::default(), false)
    };
    for headers in [
        // In a value, where a file name would start for such a server.
        "Content-Disposition: form-data; name=\"a\"\rX: ; filename=\"a.php\"\r\n",
        "Content-Disposition: form-data; name=\"a\"\r\r\n",
        "Content-Disposition: form-data;\r\n name=\"a\"\rb\r\n",
        "Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\r\n",
        "Content-Disposition: form-data; name=\"a\"\r\nX\r: y\n",
    ] {
        let cx = parse_headers(headers);
        assert_eq!(flag(&cx, Flag::MultipartInvalidPart), b"1", "{headers:?}");
        assert_eq!(flag(&cx, Flag::MultipartStrictError), b"1", "{headers:?}");
        assert!(cx.text().contains("Multipart: Warning: CR not followed by LF in a part header line.\n"));
    }
    // Lines that end with CRLF or with LF have none.
    for headers in [
        "Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain\r\n",
        "Content-Disposition: form-data;\r\n name=\"a\"\r\n",
        "Content-Disposition: form-data; name=\"a\"\n",
    ] {
        let cx = parse_headers(headers);
        assert_eq!((cx.error.as_deref(), flag(&cx, Flag::MultipartInvalidPart)), (None, &b"0"[..]), "{headers:?}");
    }
}

/// Each entry of `MULTIPART_PART_HEADERS` has the name of its part, so
/// the names count as the body without its files does: from the line
/// whose name goes over the limit, no line is added.
#[test]
fn the_part_names_of_the_header_lines_count_in_the_body_without_files() {
    let name = "n".repeat(100);
    let body = format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"{name}\"\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\nvalue\r\n--XyZ--\r\n"
    );
    let header_lines = |cx: &Recorder| values(cx, Entries::MultipartPartHeaders).len();
    let reached = "Multipart: MULTIPART_PART_HEADERS reached SecRequestBodyNoFilesLimit";

    // Without a limit the names are not in the size.
    let cx = parse(CONTENT_TYPE, body.as_bytes(), Uploads::default(), false);
    let plain = cx.no_files_length;
    assert_eq!((header_lines(&cx), cx.text().contains(reached)), (4, false));

    // (the limit, the lines added, the names counted)
    for (limit, lines, names) in [
        (plain + 400, 4, 4),
        // The fourth name goes over: it is counted, so the body is over.
        (plain + 399, 3, 4),
        (plain + 100, 1, 2),
        (plain + 99, 0, 1),
        // A body that is over without the names: none is counted.
        (plain - 1, 0, 0),
    ] {
        let settings = Settings { uploads: Uploads::default(), no_files_limit: Some(limit) };
        let cx = parse_with(CONTENT_TYPE, body.as_bytes(), settings, false);
        assert_eq!(cx.error, None, "{limit}");
        assert_eq!((header_lines(&cx), cx.no_files_length), (lines, plain + 100 * names), "{limit}");
        let over = cx.no_files_length > limit;
        assert_eq!(over, lines < 4, "{limit}");
        assert_eq!(cx.text().contains(reached), over && names > 0, "{limit}");
        // The form field is given all the same.
        assert_eq!(field_values(&cx), ["value"], "{limit}");
    }
}

/// Without `SecRequestBodyNoFilesLimit` the names of the parts in
/// `MULTIPART_PART_HEADERS` have 1 MiB, over the parts of the body.
#[test]
fn the_part_names_of_the_header_lines_have_a_limit_of_their_own() {
    let name = "n".repeat(4000);
    let lines = |from: usize, to: usize| String::from_iter((from..to).map(|n| format!("H{n}: v\r\n")));
    let part = |lines: &str| format!("--XyZ\r\nContent-Disposition: form-data; name=\"{name}\"\r\n{lines}\r\nv\r\n");
    let said = "part header names over the limit\n";
    // 262 names are under the limit, 263 are over.
    assert_eq!((PART_HEADER_NAMES_LIMIT / 4000, PART_HEADER_NAMES_LIMIT), (262, 1 << 20));

    // Two parts of 131 header lines each.
    let body = format!("{}{}--XyZ--\r\n", part(&lines(0, 130)), part(&lines(0, 130)));
    let cx = parse(CONTENT_TYPE, body.as_bytes(), Uploads::default(), false);
    assert_eq!(values(&cx, Entries::MultipartPartHeaders).len(), 262);
    assert!(!cx.text().contains(said));

    // One line more, and a third part: the variable stops at 262.
    let body = format!("{}{}{}--XyZ--\r\n", part(&lines(0, 130)), part(&lines(0, 131)), part(""));
    let cx = parse(CONTENT_TYPE, body.as_bytes(), Uploads::default(), false);
    assert_eq!(cx.error, None);
    assert_eq!(values(&cx, Entries::MultipartPartHeaders).len(), 262);
    assert!(cx.text().contains(said));
    let reached = "debug[4] Multipart: MULTIPART_PART_HEADERS reached the default SecRequestBodyNoFilesLimit \
                   (1048576), remaining part header lines are not stored.\n";
    assert_eq!(cx.text().matches(reached).count(), 1);
    // The names are not in the size of the body without its files.
    assert!(cx.no_files_length < body.len());
    assert_eq!(field_values(&cx), ["v", "v", "v"]);
}
