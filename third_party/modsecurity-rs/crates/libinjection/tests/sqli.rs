//! What `detect_sqli` does with inputs that were once read wrongly or
//! slowly. (libinjection's own suites are unit tests: `sqli::suite_tests`.)

/// A word that is a keyword at every fourth byte is read in the time its
/// length takes. (Each keyword read to the end of the word first: 128 KB
/// took 0.7 s in a release build, and four times that for twice as much.)
#[test]
fn a_long_word_of_keywords() {
    for unit in ["NOT.", "NOT`"] {
        let input = unit.repeat(256 * 1024);
        let start = std::time::Instant::now();
        assert!(libinjection::detect_sqli(input.as_bytes()).is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{unit}: {:?}", start.elapsed());
    }
}

/// A NUL ends the name of a variable, as white space does (and as in C).
/// (It was part of the name: `@a\0UNION` was one variable, and the
/// statement after it was not seen.)
#[test]
fn a_nul_ends_a_variable_name() {
    for (with_nul, with_space) in
        [(&b"@a\0UNION SELECT 1"[..], &b"@a UNION SELECT 1"[..]), (b"@@a\0UNION SELECT 1", b"@@a UNION SELECT 1")]
    {
        let fingerprint = |input| libinjection::detect_sqli(input).map(|found| found.fingerprint.to_string());
        assert_eq!(fingerprint(with_space).as_deref(), Some("vUE1"));
        assert_eq!(fingerprint(with_nul), fingerprint(with_space));
    }
}

/// A NUL inside a hexadecimal, binary or money literal, or inside the tag
/// of a `$tag$` string, is part of it, as in C (`Tokenizer::span_of_set`).
/// (It ended the literal, as white space does: the statement had one
/// number more than any known fingerprint, and was not detected.)
#[test]
fn a_nul_is_part_of_a_literal() {
    let fingerprint = |input: &[u8]| libinjection::detect_sqli(input).map(|found| found.fingerprint.to_string());
    for (input, expected) in [
        (&b"1 UNION SELECT 0x31\x0032--"[..], "1UE1c"),
        (b"1 UNION SELECT 0b1\x0001--", "1UE1c"),
        (b"1 UNION SELECT x'31\x0032'--", "1UE1c"),
        (b"1 UNION SELECT b'1\x0001'--", "1UE1c"),
        (b"1 UNION SELECT $1\x0032--", "1UE1c"),
        (b"0x31\x0033 union select 1,2,3/*", "1UE1c"),
        (b"1 UNION SELECT $a\x00b$x$a\x00b$--", "1UEsc"),
    ] {
        assert_eq!(fingerprint(input).as_deref(), Some(expected), "{}", input.escape_ascii());
    }
    // A decimal number is not written as a set in C: a NUL ends it.
    assert_eq!(fingerprint(b"1 UNION SELECT 1\x002--"), None);
}

/// A number is judged the same whatever its length. (The byte after it
/// was looked for at the length of the text a token keeps, 31 bytes: a
/// number of 32 digits and a comment was let through, here and in C,
/// where `1 --` is an attack.)
#[test]
fn a_long_number_is_judged_as_a_short_one() {
    let verdict =
        |input: String| libinjection::detect_sqli(input.as_bytes()).map(|found| found.fingerprint.to_string());
    assert_eq!(verdict(format!("{} --", "1".repeat(32))).as_deref(), Some("1c"));
    for after in [" --", "--", " -- x", "/**/--", "/*x*/", "-ABCDEF--", ",1--", "*1--", " union select 1"] {
        for long in [32, 33, 64, 200] {
            let (short, long) = (format!("{}{after}", "1".repeat(5)), format!("{}{after}", "1".repeat(long)));
            assert_eq!(verdict(long), verdict(short), "{after}");
        }
    }
}
