//! The setting directives (`SecRuleEngine On`, `SecAuditLog
//! /var/log/audit.log`, `SecMarker "END"`): every directive that is a
//! keyword and a value, and how its value is written.
//!
//! The grammar reads a setting as its keyword and the rest of its line.
//! How that rest is read depends on the directive ([`SETTINGS`]): either
//! one of a choice of words ([`Form::Words`]), or a value in one of some
//! forms ([`Form::Value`]), each a [`Pattern`] (how the value is written,
//! and where the value is in it) and the [`Quotes`] around the value that
//! are not part of it. The form with the longest match is read (the first
//! one among those of the same length). The syntax tree has the value
//! read ([`SettingValue`]), or why the rest of the line is not one
//! ([`Refused`]).

use crate::Text;
use Class::*;
use Pattern::*;
use Quotes::*;

/// How the value of a setting directive is written.
#[derive(Debug, Clone, Copy)]
pub enum Form {
    /// In one of these forms (their order breaks ties).
    Value(&'static [(Pattern, Quotes)]),
    /// One of these words, in any case; none for a directive without a
    /// value.
    Words(&'static [&'static str]),
}

const ON_OFF: Form = Form::Words(&["On", "Off"]);
const NOTHING: Form = Form::Words(&[]);
const PATH: Form = Form::Value(&[(Sep(Path), Double), (SepQuoted(Path), Double)]);
const NUMBER: Form = Form::Value(&[(Sep(Number), Double)]);
const FREE_TEXT_LINE: Form = Form::Value(&[(Sep(FreeTextNewLine), Double)]);
/// Free text, also in quotes, double or single.
const CLEAN_TEXT: Form =
    Form::Value(&[(Sep(FreeTextNewLine), DoubleAndSingle), (SepQuoted(FreeTextNewLine), DoubleAndSingle)]);
/// Text right after the keyword.
const DIRECT: Form = Form::Value(&[(Direct(FreeTextNewLine), Double)]);
const QUOTED_TEXT: Form = Form::Value(&[(SepQuoted(FreeText), DoubleAndSingle)]);
const AUDIT_PARTS: Form = Form::Value(&[(Sep(AuditParts), Double), (SepQuoted(AuditParts), Double)]);
const WORD: Form = Form::Value(&[(SepQuoted(Word), DoubleAndSingle), (Sep(Word), DoubleAndSingle)]);
const ID_LIST: Form = Form::Value(&[(Sep(FreeTextNewLine), DoubleAndSingle)]);
const BODY_LIMIT_ACTIONS: Form = Form::Words(&["ProcessPartial", "Reject"]);

/// Every setting directive, and how its value is written. What a value
/// means (and which directives do nothing) is for the reader of the tree
/// to say: the ModSecurity engine does in its `parser/settings.rs`.
pub const SETTINGS: &[(&str, Form)] = &[
    // The audit log.
    ("SecAuditEngine", Form::Words(&["RelevantOnly", "Off", "On"])),
    ("SecAuditLog", PATH),
    ("SecAuditLog2", Form::Value(&[(Sep(Path), Double)])),
    ("SecAuditLogDirMode", Form::Value(&[(Sep(Number), Double), (SepQuoted(Number), Double)])),
    ("SecAuditLogEncryptedParts", AUDIT_PARTS),
    ("SecAuditLogEncryptionCipher", Form::Words(&["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"])),
    ("SecAuditLogEncryptionKey", PATH),
    ("SecAuditLogFileMode", NUMBER),
    ("SecAuditLogFormat", Form::Words(&["JSON", "Native"])),
    ("SecAuditLogParts", AUDIT_PARTS),
    ("SecAuditLogPrefix", CLEAN_TEXT),
    (
        "SecAuditLogRelevantStatus",
        Form::Value(&[(Sep(FreeTextNewLine), DoubleAndSingle), (SepQuoted(Word), DoubleAndSingle)]),
    ),
    ("SecAuditLogStorageDir", PATH),
    ("SecAuditLogType", Form::Words(&["Serial", "Parallel", "Concurrent", "https"])),
    // The debug log.
    ("SecDebugLog", PATH),
    ("SecDebugLogLevel", NUMBER),
    // The engine, and what it inspects.
    ("SecRuleEngine", Form::Words(&["Off", "On", "DetectionOnly"])),
    ("SecRequestBodyAccess", ON_OFF),
    ("SecResponseBodyAccess", ON_OFF),
    ("SecResponseBodyMimeType", FREE_TEXT_LINE),
    ("SecResponseBodyMimeTypesClear", NOTHING),
    ("SecXmlExternalEntity", ON_OFF),
    ("SecParseXmlIntoArgs", Form::Words(&["OnlyArgs", "Off", "On"])),
    // The whole line is the value, so that text after the separator is
    // seen (and refused: the separator is one character).
    ("SecArgumentSeparator", CLEAN_TEXT),
    ("SecCookieFormat", NUMBER),
    ("SecUnicodeMapFile", Form::Value(&[(UnicodeMap, Double)])),
    ("SecGeoLookupDb", FREE_TEXT_LINE),
    ("SecAsnLookupDb", PATH),
    ("SecOpenApiSpec", PATH),
    ("SecChallengeKey", PATH),
    ("SecChallengeLifetime", NUMBER),
    ("SecChallengeDifficulty", NUMBER),
    ("SecHttpBlKey", FREE_TEXT_LINE),
    ("SecCollectionTimeout", NUMBER),
    ("SecWebAppId", Form::Value(&[(SepQuoted(FreeText), DoubleAndSingle), (Sep(FreeTextNewLine), DoubleAndSingle)])),
    ("SecComponentSignature", QUOTED_TEXT),
    // Limits.
    ("SecArgumentsLimit", NUMBER),
    ("SecRequestBodyJsonDepthLimit", NUMBER),
    ("SecRequestBodyLimit", NUMBER),
    ("SecRequestBodyNoFilesLimit", NUMBER),
    ("SecResponseBodyLimit", NUMBER),
    ("SecPcreMatchLimit", NUMBER),
    ("SecRequestBodyLimitAction", BODY_LIMIT_ACTIONS),
    ("SecResponseBodyLimitAction", BODY_LIMIT_ACTIONS),
    // Uploads.
    ("SecUploadDir", PATH),
    ("SecUploadFileLimit", NUMBER),
    ("SecUploadFileMode", NUMBER),
    ("SecUploadKeepFiles", Form::Words(&["On", "Off", "RelevantOnly"])),
    ("SecTmpSaveUploadedFiles", ON_OFF),
    // Rules.
    ("SecMarker", WORD),
    ("SecRuleRemoveById", ID_LIST),
    ("SecRuleRemoveByMsg", CLEAN_TEXT),
    ("SecRuleRemoveByTag", CLEAN_TEXT),
    ("SecRemoveScoreById", ID_LIST),
    ("SecRemoveScoreByTag", CLEAN_TEXT),
    ("Include", PATH),
    ("SecRemoteRules", Form::Value(&[(Remote, Double)])),
    ("SecRemoteRulesFailAction", Form::Words(&["Abort", "Warn"])),
    ("SecDataDir", PATH),
    ("SecPcreMatchLimitRecursion", NUMBER),
    ("SecTmpDir", PATH),
    ("SecStatusEngine", FREE_TEXT_LINE),
    // Switches.
    ("SecConnEngine", ON_OFF),
    ("SecContentInjection", ON_OFF),
    ("SecDisableBackendCompression", ON_OFF),
    ("SecHashEngine", ON_OFF),
    ("SecInterceptOnError", ON_OFF),
    ("SecRuleInheritance", ON_OFF),
    // Directives of ModSecurity 2 (most of which ModSecurity 3 refuses).
    ("SecCacheTransformations", DIRECT),
    ("SecChrootDir", PATH),
    ("SecConnReadStateLimit", DIRECT),
    ("SecConnWriteStateLimit", DIRECT),
    ("SecCookieV0Separator", WORD),
    ("SecGsbLookupDb", PATH),
    ("SecGuardianLog", NOTHING),
    ("SecHashKey", NOTHING),
    ("SecHashMethodPm", NOTHING),
    ("SecHashMethodRx", NOTHING),
    ("SecHashParam", NOTHING),
    ("SecRequestBodyInMemoryLimit", NUMBER),
    ("SecRulePerfTime", NUMBER),
    ("SecSensorId", DIRECT),
    ("SecServerSignature", QUOTED_TEXT),
    ("SecStreamInBodyInspection", NOTHING),
    ("SecStreamOutBodyInspection", NOTHING),
];

/// The form of the setting directive `keyword` (in any case).
pub fn form(keyword: &str) -> Option<Form> {
    SETTINGS.iter().find(|(k, _)| k.eq_ignore_ascii_case(keyword)).map(|&(_, f)| f)
}

/// The value of a setting directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingValue<'a> {
    /// A value, written in the form `form` (an index in the directive's
    /// [`Form::Value`]).
    Text { text: Text<'a>, form: usize },
    /// One of the directive's [`Form::Words`], as the table writes it; the
    /// empty word for a directive without a value.
    Word(&'static str),
}

/// Why the rest of a setting's line is not its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    /// The keyword is not a setting directive.
    Unknown,
    /// It is not a value the directive takes: the text, without the
    /// whitespace before it.
    NotAValue(Text<'a>),
    /// There is something after the value other than whitespace and a
    /// comment: that text.
    Trailing(Text<'a>),
}

/// The value of the setting directive `keyword`, from the `rest` of its
/// line.
pub(crate) fn value<'a>(keyword: &str, rest: Text<'a>) -> Result<SettingValue<'a>, Refused<'a>> {
    // The text is one `char` per byte of the file, and what tells the
    // parts of a value apart is ASCII: the byte offsets below are those of
    // the text, at the boundaries of its chars.
    let text = |r: std::ops::Range<usize>| Text(&rest.0[r]);
    let bytes = rest.0.as_bytes();
    let refused = |r: RefusedAt| match r {
        RefusedAt::NotAValue(r) => Refused::NotAValue(text(r)),
        RefusedAt::Trailing(r) => Refused::Trailing(text(r)),
    };
    match form(keyword).ok_or(Refused::Unknown)? {
        Form::Value(forms) => read(bytes, forms).map(|(r, form)| SettingValue::Text { text: text(r), form }),
        Form::Words(words) => word(bytes, words).map(SettingValue::Word),
    }
    .map_err(refused)
}

/// Whether `c` is the letter of an audit log part.
fn is_audit_part(c: u8) -> bool {
    b"ABCDEFGHJKIZ".contains(&c)
}

/// Whether `c` may appear in an unquoted path (`SecRuleScript`, and the
/// directives with a path value).
pub fn is_path(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_/.*: \\()-".contains(&c)
}

/// A class of characters a value is made of.
#[derive(Debug, Clone, Copy)]
pub enum Class {
    /// A number: `[0-9]+`.
    Number,
    /// A path: the bytes [`is_path`] accepts.
    Path,
    /// Text up to a quote, `|` or line feed: `[^"|\n]+`.
    FreeTextNewLine,
    /// A word: `[^, \t"\n\r]+`.
    Word,
    /// Audit log part letters (`ABCDEFGHJKIZ`).
    AuditParts,
    /// Any byte but a quote. Between quotes ([`Pattern::SepQuoted`]) it is
    /// `([^"]|([^\\]\\"))+`: a quote after a backslash is part of the text.
    FreeText,
}

impl Class {
    fn contains(self, c: u8) -> bool {
        match self {
            Class::Number => c.is_ascii_digit(),
            Class::Path => is_path(c),
            Class::FreeTextNewLine => !matches!(c, b'"' | b'|' | b'\n'),
            Class::Word => !matches!(c, b',' | b' ' | b'\t' | b'"' | b'\n' | b'\r'),
            Class::AuditParts => is_audit_part(c),
            Class::FreeText => c != b'"',
        }
    }

    /// The length of the longest prefix of `s` made of this class.
    fn run(self, s: &[u8]) -> usize {
        s.iter().position(|&c| !self.contains(c)).unwrap_or(s.len())
    }
}

/// How the value of a directive is written after its keyword.
///
/// The white space before a value separates it from the keyword, and the
/// white space after it is not part of it either.
#[derive(Debug, Clone, Copy)]
pub enum Pattern {
    /// `[ \t]+CLASS`
    Sep(Class),
    /// `[ \t]+"CLASS"`: the value is between the quotes.
    SepQuoted(Class),
    /// `CLASS`, right after the keyword.
    Direct(Class),
    /// `[ \t]+[^"|\n]+[ ]+[0-9]+`: a file and a code page
    /// (`SecUnicodeMapFile`).
    UnicodeMap,
    /// `[ ][^ ]+[ ][^\n\r ]+`: a key and a URL (`SecRemoteRules`).
    Remote,
}

/// Which quotes around a value are not part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quotes {
    /// Double quotes ([`Pattern::SepQuoted`]): `'a b'` is `'a b'`.
    Double,
    /// Double quotes, and single quotes around the value or just inside
    /// its double quotes: `'a b'` and `"'a b'"` are `a b`.
    DoubleAndSingle,
}

/// Why the rest of a line is not the value of its directive: where the
/// text of [`Refused`] is in it.
#[derive(Debug, PartialEq, Eq)]
enum RefusedAt {
    NotAValue(std::ops::Range<usize>),
    Trailing(std::ops::Range<usize>),
}

/// Reads the value of a directive from the `rest` of its line, written in
/// one of `forms`: where the value is, and which form it is written in.
fn read(rest: &[u8], forms: &[(Pattern, Quotes)]) -> Result<(std::ops::Range<usize>, usize), RefusedAt> {
    let Some((m, quotes, form)) = longest(rest, forms) else {
        return Err(RefusedAt::NotAValue(blanks_at_start(rest)..rest.len()));
    };
    if !ignorable(&rest[m.end..]) {
        return Err(RefusedAt::Trailing(m.end..rest.len()));
    }
    let value = match (quotes, &rest[m.value.clone()]) {
        (Quotes::DoubleAndSingle, [b'\'', .., b'\'']) => m.value.start + 1..m.value.end - 1,
        _ => m.value,
    };
    Ok((value, form))
}

/// Reads one of `words` (in any case) from the `rest` of a directive's
/// line, and gives it as it is written in `words`. Without `words`, the
/// directive takes no value, and the empty word is given.
fn word(rest: &[u8], words: &[&'static str]) -> Result<&'static str, RefusedAt> {
    if words.is_empty() {
        return if ignorable(rest) { Ok("") } else { Err(RefusedAt::Trailing(0..rest.len())) };
    }
    let start = blanks_at_start(rest);
    let r = &rest[start..];
    let word_end = r.iter().position(|&c| matches!(c, b' ' | b'\t' | b'\r' | b'#')).unwrap_or(r.len());
    let word = String::from_utf8_lossy(&r[..word_end]);
    let separated = rest.first().is_some_and(|&c| c == b' ' || c == b'\t');
    match words.iter().find(|w| w.eq_ignore_ascii_case(&word)) {
        Some(w) if separated && ignorable(&r[word_end..]) => Ok(w),
        _ => Err(RefusedAt::NotAValue(start..rest.len())),
    }
}

/// The length of the ASCII white space at the start of `rest` (as
/// `trim_ascii_start` takes it away).
fn blanks_at_start(rest: &[u8]) -> usize {
    rest.len() - rest.trim_ascii_start().len()
}

/// What a pattern matched: up to where, and where the value is in it.
#[derive(Debug, Clone)]
struct Match {
    end: usize,
    value: std::ops::Range<usize>,
}

/// The longest match of `forms` at the start of `rest` (the first form
/// among those of the same length), its quotes and which form it is.
fn longest(rest: &[u8], forms: &[(Pattern, Quotes)]) -> Option<(Match, Quotes, usize)> {
    let mut best: Option<(Match, Quotes, usize)> = None;
    for (i, &(p, q)) in forms.iter().enumerate() {
        if let Some(m) = match_pattern(rest, p)
            && best.as_ref().is_none_or(|(b, _, _)| m.end > b.end)
        {
            best = Some((m, q, i));
        }
    }
    best
}

fn is_blank(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// The length of `text` without the white space at its end.
fn without_blanks_at_end(text: &[u8]) -> usize {
    text.len() - text.iter().rev().take_while(|&&c| is_blank(c)).count()
}

/// The match of `p` at the start of `rest`.
fn match_pattern(rest: &[u8], p: Pattern) -> Option<Match> {
    let ws = rest.iter().take_while(|&&c| is_blank(c)).count();
    let after = &rest[ws..];
    match p {
        Pattern::Direct(class) => {
            let n = class.run(rest);
            let value_end = without_blanks_at_end(&rest[..n]);
            (n > 0).then_some(Match { end: n, value: ws.min(value_end)..value_end })
        }
        Pattern::Sep(class) => {
            let n = without_blanks_at_end(&after[..class.run(after)]);
            (ws > 0 && n > 0).then_some(Match { end: ws + n, value: ws..ws + n })
        }
        Pattern::SepQuoted(class) => {
            if ws == 0 || after.first() != Some(&b'"') {
                return None;
            }
            let content = &after[1..];
            let n = if let Class::FreeText = class {
                // `([^"]|([^\\]\\"))+` followed by `"`: the last quote
                // that closes a valid text.
                let mut valid = vec![false; content.len() + 1];
                valid[0] = true;
                for i in 1..=content.len() {
                    valid[i] = (valid[i - 1] && content[i - 1] != b'"')
                        || (i >= 3
                            && valid[i - 3]
                            && content[i - 3] != b'\\'
                            && content[i - 2] == b'\\'
                            && content[i - 1] == b'"');
                }
                (1..content.len()).rev().find(|&i| valid[i] && content[i] == b'"')?
            } else {
                let n = class.run(content);
                (n > 0 && content.get(n) == Some(&b'"')).then_some(n)?
            };
            Some(Match { end: ws + 1 + n + 1, value: ws + 1..ws + 1 + n })
        }
        Pattern::UnicodeMap => {
            if ws == 0 {
                return None;
            }
            let l = Class::FreeTextNewLine.run(after);
            (1..=l).rev().find_map(|e| {
                if !after[e - 1].is_ascii_digit() {
                    return None;
                }
                let digits_start = after[..e].iter().rposition(|c| !c.is_ascii_digit()).map_or(0, |i| i + 1);
                (digits_start >= 2 && after[digits_start - 1] == b' ')
                    .then_some(Match { end: ws + e, value: ws..ws + e })
            })
        }
        Pattern::Remote => {
            if rest.first() != Some(&b' ') {
                return None;
            }
            let key = rest[1..].iter().take_while(|&&c| c != b' ').count();
            if key == 0 || rest.get(1 + key) != Some(&b' ') {
                return None;
            }
            let url = rest[2 + key..].iter().take_while(|&&c| !matches!(c, b'\n' | b'\r' | b' ')).count();
            let end = 2 + key + url;
            (url > 0).then_some(Match { end, value: 1..end })
        }
    }
}

/// What may follow a directive on its line: spaces, carriage returns and a
/// comment.
fn ignorable(s: &[u8]) -> bool {
    let n = s.iter().take_while(|&&c| matches!(c, b' ' | b'\t' | b'\r')).count();
    n == s.len() || s[n] == b'#'
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Why a value is refused, with the text.
    #[derive(Debug, PartialEq, Eq)]
    enum No<'a> {
        NotAValue(&'a [u8]),
        Trailing(&'a [u8]),
    }

    fn no(rest: &[u8], r: RefusedAt) -> No<'_> {
        match r {
            RefusedAt::NotAValue(r) => No::NotAValue(&rest[r]),
            RefusedAt::Trailing(r) => No::Trailing(&rest[r]),
        }
    }

    /// The value read from `rest` and the form it was written in.
    fn value<'a>(rest: &'a str, forms: &[(Pattern, Quotes)]) -> Result<(String, usize), No<'a>> {
        read(rest.as_bytes(), forms).map(|(r, form)| (rest[r].to_string(), form)).map_err(|e| no(rest.as_bytes(), e))
    }

    /// The word read from `rest`.
    fn word<'a>(rest: &'a [u8], words: &[&'static str]) -> Result<&'static str, No<'a>> {
        super::word(rest, words).map_err(|e| no(rest, e))
    }

    fn got(text: &str, form: usize) -> Result<(String, usize), No<'static>> {
        Ok((text.to_string(), form))
    }

    /// Reading a setting's value in the grammar's text (one `char` per
    /// byte) gives what reading the bytes of the file gives, on every rest
    /// of a line of up to 4 bytes over an alphabet with the bytes that tell
    /// values apart and bytes above 0x7f, for every directive.
    #[test]
    fn the_text_reads_as_the_bytes() {
        let alphabet = [b' ', b'\t', b'"', b'\'', b'#', b'1', b'A', b'/', 0xe9, 0xff];
        let as_bytes = |r: Result<SettingValue<'_>, Refused<'_>>| match r {
            Ok(SettingValue::Text { text, form }) => Ok((text.bytes().into_owned(), form)),
            Ok(SettingValue::Word(w)) => Ok((w.as_bytes().to_vec(), 0)),
            Err(Refused::NotAValue(t)) => Err((0, t.bytes().into_owned())),
            Err(Refused::Trailing(t)) => Err((1, t.bytes().into_owned())),
            Err(Refused::Unknown) => unreachable!(),
        };
        for len in 0..=4u32 {
            for n in 0..alphabet.len().pow(len) {
                let rest: Vec<u8> = (0..len).map(|i| alphabet[n / alphabet.len().pow(i) % alphabet.len()]).collect();
                let text: String = rest.iter().map(|&b| char::from(b)).collect();
                for &(keyword, form) in SETTINGS {
                    let from_bytes = match form {
                        Form::Value(forms) => read(&rest, forms).map(|(r, form)| (rest[r].to_vec(), form)),
                        Form::Words(words) => super::word(&rest, words).map(|w| (w.as_bytes().to_vec(), 0)),
                    }
                    .map_err(|e| match e {
                        RefusedAt::NotAValue(r) => (0, rest[r].to_vec()),
                        RefusedAt::Trailing(r) => (1, rest[r].to_vec()),
                    });
                    assert_eq!(as_bytes(super::value(keyword, Text(&text))), from_bytes, "{keyword} {rest:x?}");
                }
            }
        }
    }

    #[test]
    fn a_number() {
        let number = &[(Sep(Number), Double)];
        assert_eq!(value(" 12", number), got("12", 0));
        assert_eq!(value("\t12", number), got("12", 0));
        assert_eq!(value(" \t 12", number), got("12", 0));
        assert_eq!(value(" 12 # a comment", number), got("12", 0));
        assert_eq!(value(" 12 \r", number), got("12", 0));
        assert_eq!(value(" 12 x", number), Err(No::Trailing(b" x")));
        assert_eq!(value(" 12x", number), Err(No::Trailing(b"x")));
        assert_eq!(value("  x", number), Err(No::NotAValue(b"x")));
        assert_eq!(value("12", number), Err(No::NotAValue(b"12")));
        assert_eq!(value("", number), Err(No::NotAValue(b"")));
    }

    #[test]
    fn a_path_plain_or_quoted() {
        let path = &[(Sep(Path), DoubleAndSingle), (SepQuoted(Path), DoubleAndSingle)];
        assert_eq!(value(" /var/log/a.log", path), got("/var/log/a.log", 0));
        assert_eq!(value(" \"/var/log/a.log\"", path), got("/var/log/a.log", 1));
        // A path may have spaces; the white space around it is not part of
        // it.
        assert_eq!(value(" \t /a b/c  ", path), got("/a b/c", 0));
        assert_eq!(value("\t\"/a b \" ", path), got("/a b ", 1));
        assert_eq!(value(" /a,b", path), Err(No::Trailing(b",b")));
        assert_eq!(value(" \"/a", path), Err(No::NotAValue(b"\"/a")));
        // White space only is not a value.
        assert_eq!(value("   ", path), Err(No::NotAValue(b"")));
    }

    #[test]
    fn quoted_text() {
        // The value is between the quotes.
        let text = &[(SepQuoted(FreeText), DoubleAndSingle)];
        assert_eq!(value(" \"OWASP_CRS/4.0\"", text), got("OWASP_CRS/4.0", 0));
        assert_eq!(value(" \" a b \"", text), got(" a b ", 0));
        // An escaped quote stays in the text; a plain one ends it.
        assert_eq!(value(" \"a\\\"b\"", text), got("a\\\"b", 0));
        assert_eq!(value(" \"a\" \"b\"", text), Err(No::Trailing(b" \"b\"")));
        assert_eq!(value(" a", text), Err(No::NotAValue(b"a")));
        // A quote that is not closed is not a value.
        assert_eq!(value(" \"a", text), Err(No::NotAValue(b"\"a")));
    }

    #[test]
    fn single_quotes() {
        let text = &[(Sep(FreeTextNewLine), DoubleAndSingle), (SepQuoted(FreeTextNewLine), DoubleAndSingle)];
        assert_eq!(value(" 'a b' ", text), got("a b", 0));
        assert_eq!(value(" \"'a b'\"", text), got("a b", 1));
        assert_eq!(value(" \"' a '\"", text), got(" a ", 1));
        assert_eq!(value(" 'a", text), got("'a", 0));
        assert_eq!(value(" '", text), got("'", 0));
        assert_eq!(value(" ''", text), got("", 0));
        // Single quotes are part of a value whose form says so.
        assert_eq!(value(" 'a b' ", &[(Sep(FreeTextNewLine), Double)]), got("'a b'", 0));
    }

    #[test]
    fn the_longest_pattern_wins_and_the_first_breaks_ties() {
        let forms = &[(SepQuoted(Word), DoubleAndSingle), (Sep(Word), DoubleAndSingle), (Sep(FreeTextNewLine), Double)];
        assert_eq!(value(" \"&\"", forms), got("&", 0));
        assert_eq!(value(" &", forms), got("&", 1));
        // White space after the value does not make a form longer.
        assert_eq!(value(" &  ", forms), got("&", 1));
        assert_eq!(value(" & ;", forms), got("& ;", 2));
    }

    /// `SecArgumentSeparator`: the whole line is its value, so that the
    /// text after a separator is not lost.
    #[test]
    fn an_argument_separator() {
        let Some(Form::Value(separator)) = form("SecArgumentSeparator") else { panic!("a value") };
        for written in [" ;", " ; ", " ;\t", " \";\"", " \";\" ", " ';'", " ';' "] {
            assert_eq!(value(written, separator).map(|(v, _)| v), Ok(";".to_string()), "{written:?}");
        }
        assert_eq!(value(" ,", separator).map(|(v, _)| v), Ok(",".to_string()));
        assert_eq!(value(" ','", separator).map(|(v, _)| v), Ok(",".to_string()));
        assert_eq!(value(" ; # comment", separator).map(|(v, _)| v), Ok("; # comment".to_string()));
        assert_eq!(value(" & ;", separator).map(|(v, _)| v), Ok("& ;".to_string()));
    }

    #[test]
    fn a_file_and_a_code_page() {
        let map = &[(UnicodeMap, Double)];
        assert_eq!(value(" unicode.mapping 20127", map), got("unicode.mapping 20127", 0));
        assert_eq!(value("  a file.map  20127 ", map), got("a file.map  20127", 0));
        assert_eq!(value(" unicode.mapping", map), Err(No::NotAValue(b"unicode.mapping")));
        assert_eq!(value(" unicode.mapping 20127x", map), Err(No::Trailing(b"x")));
    }

    #[test]
    fn a_key_and_a_url() {
        let remote = &[(Remote, Double)];
        assert_eq!(value(" key https://example.com/rules", remote), got("key https://example.com/rules", 0));
        assert_eq!(value(" key https://example.com/rules extra", remote), Err(No::Trailing(b" extra")));
        assert_eq!(value("  key url", remote), Err(No::NotAValue(b"key url")));
        assert_eq!(value(" key", remote), Err(No::NotAValue(b"key")));
    }

    #[test]
    fn text_right_after_the_keyword() {
        let direct = &[(Direct(FreeTextNewLine), Double)];
        assert_eq!(value(" 10 ", direct), got("10", 0));
        assert_eq!(value("x 10", direct), got("x 10", 0));
        assert_eq!(value("  ", direct), got("", 0));
        assert_eq!(value("", direct), Err(No::NotAValue(b"")));
    }

    #[test]
    fn one_of_some_words() {
        let on_off = &["On", "Off"];
        assert_eq!(word(b" On", on_off), Ok("On"));
        assert_eq!(word(b"\t  oFF  # a comment", on_off), Ok("Off"));
        assert_eq!(word(b" On\r", on_off), Ok("On"));
        assert_eq!(word(b"On", on_off), Err(No::NotAValue(b"On")));
        assert_eq!(word(b" On x", on_off), Err(No::NotAValue(b"On x")));
        assert_eq!(word(b" Maybe", on_off), Err(No::NotAValue(b"Maybe")));
        assert_eq!(word(b"", on_off), Err(No::NotAValue(b"")));
        // A directive without a value.
        assert_eq!(word(b"", &[]), Ok(""));
        assert_eq!(word(b"  # a comment", &[]), Ok(""));
        assert_eq!(word(b" x", &[]), Err(No::Trailing(b" x")));
    }
}
