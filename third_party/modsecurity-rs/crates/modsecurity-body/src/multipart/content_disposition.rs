//! The Content-Disposition header of a part: `form-data; name="a";
//! filename="b"; filename*=UTF-8'en'c`.

use modsecurity_types::ms_dbg;

use super::part::{Located, Part};
use super::{Context, Entries, Parser};

const MIME_CHARSET_SPECIAL: &[u8] = b"!#$%&+-^_`{}~";
const ATTR_CHAR_SPECIAL: &[u8] = b"!#$&+-.^_`~";

/// Whether `c` is an RFC 2616 token character (no control, separator or
/// non-ASCII byte).
fn is_token_char(c: u8) -> bool {
    // CTLs not allowed
    if c <= 32 || c >= 127 {
        return false;
    }
    !matches!(
        c,
        b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'\\' | b'"' | b'/' | b'[' | b']' | b'?' | b'='
    )
}

/// Whether `c` is a space or a tab.
fn is_blank(c: u8) -> bool {
    c == b'\t' || c == b' '
}

/// Whether `c` may be in a value of `name` or `filename` that is not in
/// quotes: a token character other than `'`, `*`, `{` and `}`, which
/// servers do not agree on (an RFC 2231 parser reads `*` and `'` in its own
/// way, and some end the value at a brace).
fn is_plain_value_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&+-.^_`|~".contains(&c)
}

/// Whether `value` has an RFC 2047 encoded-word in it:
/// `=?charset?Q?text?=`, with `Q` or `B` in either case. The charset is
/// what is up to the next `?` (empty too, or with a language:
/// `utf-8*en`), and the text ends at the last `?=` of the value, which
/// is after the `?` that follows the letter.
fn has_encoded_word(value: &[u8]) -> bool {
    let Some(last_end) = value.windows(2).rposition(|pair| pair == b"?=") else {
        return false;
    };
    let mut starts = value.windows(2).enumerate().filter(|(_, pair)| pair == b"=?");
    starts.any(|(start, _)| {
        let after_charset = &value[start + 2..];
        let Some(charset_len) = after_charset.iter().position(|&c| c == b'?') else {
            return false;
        };
        // `?Q?`, and where the text starts in the value.
        let text = start + 2 + charset_len + 3;
        matches!(after_charset[charset_len..], [b'?', b'B' | b'b' | b'Q' | b'q', b'?', ..]) && last_end >= text
    })
}

/// What is wrong with the name of a `filename*` under its charset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotInCharset {
    /// The charset is not one of the three that are accepted.
    Charset,
    /// The name has a byte the charset does not have.
    Byte,
}

/// Checks `name`, the decoded name of a `filename*`, under `charset`
/// (compared in any case). Three charsets are accepted: `utf-8`,
/// `iso-8859-1` and `us-ascii`. A server converts the name from its
/// charset and here it is not converted, so under any other charset
/// (`utf-7`, `IBM037`, `utf-16`) the name the rules see is not the name of
/// the file. Under `iso-8859-1` the bytes 0x80 to 0x9F are refused,
/// because the Encoding Standard reads that label as windows-1252, where
/// they are other characters; under `us-ascii`, every byte from 0x80.
fn check_charset(charset: &[u8], name: &[u8]) -> Result<(), NotInCharset> {
    let refused: fn(&u8) -> bool = match &charset.to_ascii_lowercase()[..] {
        b"utf-8" => return Ok(()),
        b"iso-8859-1" => |byte| (0x80..=0x9f).contains(byte),
        b"us-ascii" => |byte| !byte.is_ascii(),
        _ => return Err(NotInCharset::Charset),
    };
    if name.iter().any(refused) { Err(NotInCharset::Byte) } else { Ok(()) }
}

/// Why a Content-Disposition header is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Invalid {
    NotFormData,
    NoSemicolonAfterFormData,
    NothingAfterSemicolon,
    EndsInName,
    EndsAfterName,
    NoValue,
    OnlyAnOpeningQuote,
    EndsWithBackslash,
    UnknownParameter,
    NoSemicolonAfterValue,
    NoEqualsAfterName,
    DuplicateName,
    NoClosingQuote,
    /// `filename` twice, or `filename*` twice.
    DuplicateFilename,
    NoCharset,
    BadLanguage,
    BadPercentEncoding,
    BadFilenameCharacter,
}

impl Invalid {
    /// The number of the reason in the error message: the ones of
    /// ModSecurity v2, which the regression tests of the original
    /// ModSecurity read.
    pub(super) fn code(self) -> i32 {
        match self {
            Invalid::NotFormData => -1,
            Invalid::NoSemicolonAfterFormData => -2,
            Invalid::NothingAfterSemicolon => -3,
            Invalid::EndsInName => -4,
            Invalid::EndsAfterName => -5,
            Invalid::NoValue => -6,
            Invalid::OnlyAnOpeningQuote => -7,
            Invalid::EndsWithBackslash => -8,
            Invalid::NoClosingQuote => -10,
            Invalid::UnknownParameter => -11,
            Invalid::NoSemicolonAfterValue => -12,
            Invalid::NoEqualsAfterName => -13,
            Invalid::DuplicateName => -14,
            Invalid::DuplicateFilename => -15,
            Invalid::NoCharset => -16,
            Invalid::BadLanguage => -17,
            Invalid::BadPercentEncoding => -18,
            Invalid::BadFilenameCharacter => -19,
        }
    }

    /// What is wrong with the header, for the error message: the words
    /// of libmodsecurity 3.0.18, which its regression tests read.
    pub(super) fn reason(self) -> &'static str {
        match self {
            Invalid::NotFormData => "disposition type is not form-data",
            Invalid::NoSemicolonAfterFormData => "expected ';' after form-data",
            Invalid::NothingAfterSemicolon => "missing parameter after ';'",
            Invalid::EndsInName => "parameter has no value",
            Invalid::EndsAfterName => "missing '=' after parameter name",
            Invalid::NoValue => "parameter value is empty",
            Invalid::OnlyAnOpeningQuote => "end of header after opening quote",
            Invalid::EndsWithBackslash => "backslash at end of quoted value",
            Invalid::UnknownParameter => "unknown parameter",
            Invalid::NoSemicolonAfterValue => "expected ';' after parameter value",
            Invalid::NoEqualsAfterName => "expected '=' after parameter name",
            Invalid::DuplicateName => "duplicate name parameter",
            Invalid::NoClosingQuote => "closing quote not found",
            Invalid::DuplicateFilename => "duplicate filename or filename* parameter",
            Invalid::NoCharset => "filename*: missing or invalid charset",
            Invalid::BadLanguage => "filename*: invalid language or closing quote not found",
            Invalid::BadPercentEncoding => "filename*: invalid percent-encoding",
            Invalid::BadFilenameCharacter => "filename*: invalid character",
        }
    }
}

/// A position in the header value.
#[derive(Clone, Copy)]
struct Cursor<'a> {
    s: &'a [u8],
    p: usize,
}

impl<'a> Cursor<'a> {
    /// The byte at the position, if not at the end.
    fn at(&self) -> Option<u8> {
        self.ahead(0)
    }

    /// The byte `n` after the position, if there is one.
    fn ahead(&self, n: usize) -> Option<u8> {
        self.s.get(self.p + n).copied()
    }

    fn at_end(&self) -> bool {
        self.at().is_none()
    }

    /// Goes over spaces and tabs.
    fn skip_blanks(&mut self) {
        self.take_while(is_blank);
    }

    /// Goes over the bytes `wanted` accepts, and gives them.
    fn take_while(&mut self, wanted: impl Fn(u8) -> bool) -> &'a [u8] {
        let start = self.p;
        while self.at().is_some_and(&wanted) {
            self.p += 1;
        }
        &self.s[start..self.p]
    }
}

impl Parser<'_> {
    /// Sets `MULTIPART_INVALID_QUOTING`, and says in the debug log what
    /// was found.
    fn invalid_quoting(&mut self, cx: &dyn Context, found: std::fmt::Arguments<'_>) {
        ms_dbg!(cx, 9, "Multipart: Invalid quoting detected: {}", found);
        self.flags.invalid_quoting = true;
    }

    /// Sets `MULTIPART_INVALID_QUOTING` for `value`, the value of the
    /// parameter `name` or `filename`, when a server may read another
    /// one: a single quote in a value that is not in double quotes, and
    /// in a value without quotes any character that needs them.
    fn validate_quotes(&mut self, cx: &dyn Context, parameter: &[u8], value: &[u8], quote: Option<u8>) {
        if quote == Some(b'"') {
            return;
        }
        let text = String::from_utf8_lossy(value);
        if value.contains(&b'\'') {
            self.invalid_quoting(cx, format_args!("{} length {} bytes", text, value.len()));
        }
        if quote.is_none() && !value.iter().all(|&c| is_plain_value_char(c)) {
            let parameter = String::from_utf8_lossy(parameter);
            self.invalid_quoting(
                cx,
                format_args!("unquoted {parameter} value with a character that needs quoting: {text}"),
            );
        }
    }

    /// Looks at what follows the value of the parameter `name` or
    /// `filename`, which is where `after` is and has `quote` around it,
    /// and sets `MULTIPART_INVALID_QUOTING` when servers do not agree on
    /// where such a value ends.
    fn validate_end_of_value(&mut self, cx: &dyn Context, parameter: &[u8], quote: Option<u8>, mut after: Cursor<'_>) {
        let (first, second) = (after.at(), after.ahead(1));
        if first.is_none() {
            return;
        }

        // A parser that reads a value without quotes up to the `;` keeps
        // the blanks in it: `name=id ; ...` is the name `id `.
        if parameter == b"name" && quote.is_none() && first.is_some_and(is_blank) {
            self.invalid_quoting(cx, format_args!("whitespace after the unquoted name value"));
        }

        // Some servers want the value to end the header, or `; ` and
        // another parameter after it, and read the part in another way
        // when it has neither (as a form field, for one).
        after.skip_blanks();
        if after.at() == Some(b';') {
            after.p += 1;
            after.skip_blanks();
        }
        if after.at_end() {
            let parameter = String::from_utf8_lossy(parameter);
            self.invalid_quoting(cx, format_args!("whitespace or ';' after the last {parameter} value"));
        } else if parameter == b"filename" && (first, second) != (Some(b';'), Some(b' ')) {
            // A tab after the `;` is not enough for some.
            self.invalid_quoting(cx, format_args!("filename value not followed by \"; \""));
        }
    }

    /// Parses the Content-Disposition header of `part`: `c_d_value`
    /// is the header value, `at` where it starts in the body.
    ///
    /// Gives the parameter that has blanks before or after its `=`
    /// (`filename ="a"`, `name= "a"`), when one has: `filename` (for
    /// `filename*` too) or `name`. A parser that looks for `filename=` or
    /// `name="` does not see such a parameter, so the header is one to
    /// refuse; the caller does, after the checks that come first.
    pub(super) fn parse_content_disposition(
        &mut self,
        cx: &mut dyn Context,
        part: &mut Part,
        c_d_value: &[u8],
        at: usize,
    ) -> Result<Option<&'static str>, Invalid> {
        let cd = c_d_value;
        let (mut filename_spaced, mut name_spaced) = (false, false);

        // Accept only what we understand. The type, and the names of
        // the parameters below, are compared as they are written: in
        // lower case. RFC 7578 allows any case and some servers (PHP)
        // read any, so `Form-Data` or `Name=` is not ignored but
        // refused, and the body is in error. No browser or HTTP library
        // writes them so.
        if !cd.starts_with(b"form-data") {
            return Err(Invalid::NotFormData);
        }

        // see if there are any other parts to parse
        let mut c = Cursor { s: cd, p: 9 };
        c.skip_blanks();
        if c.at_end() {
            return Ok(None);
        }
        if c.at() != Some(b';') {
            return Err(Invalid::NoSemicolonAfterFormData);
        }
        c.p += 1;

        // parse the appended parts
        while !c.at_end() {
            c.skip_blanks();
            if c.at_end() {
                return Err(Invalid::NothingAfterSemicolon);
            }

            let name = c.take_while(|b| b != b'=' && !is_blank(b));
            if c.at_end() {
                return Err(Invalid::EndsInName);
            }

            let spaced = c.at() != Some(b'=');
            c.skip_blanks();
            if c.at_end() {
                return Err(Invalid::EndsAfterName);
            }
            if c.at() != Some(b'=') {
                return Err(Invalid::NoEqualsAfterName);
            }
            c.p += 1;
            if spaced || c.at().is_some_and(is_blank) {
                filename_spaced |= matches!(name, b"filename" | b"filename*");
                name_spaced |= name == b"name";
            }

            c.skip_blanks();
            if c.at_end() {
                return Err(Invalid::NoValue);
            }

            // The value, and where it starts in the header.
            let (value, quote, start) = if name == b"filename*" {
                let value = self.extended_value(cx, part, &mut c, at)?;
                // Its origin starts at the quote before the name: the
                // regression suite of the original ModSecurity reads it
                // there (`offset-variable.json`).
                let start = c.p - value.len() - 1;
                (value, None, start)
            } else if let Some(quote @ (b'"' | b'\'')) = c.at() {
                let start = c.p + 1;
                let value = self.quoted_value(&mut c)?;
                // A backslash in the name of a field: some servers
                // unescape it, some keep it and some drop it, so each has
                // a name of its own. A browser writes one only when the
                // name of the field has one. (In a file name it is
                // accepted: old browsers send a whole path.)
                if name == b"name" && cd[start..c.p].contains(&b'\\') {
                    self.invalid_quoting(cx, format_args!("backslash in a quoted name"));
                }
                (value, Some(quote), start)
            } else {
                let start = c.p;
                (c.take_while(is_token_char).to_vec(), None, start)
            };
            self.set_parameter(cx, part, name, Located { value, at: at + start }, quote)?;
            if matches!(name, b"name" | b"filename") {
                self.validate_end_of_value(cx, name, quote, c);
            }

            // After the value: the end, or a semicolon and the next
            // parameter.
            if !c.at_end() {
                c.skip_blanks();
                if !c.at_end() {
                    if c.at() != Some(b';') {
                        c.p -= 1;
                        // A quote before the character that is not a `;`
                        // (`name="a"b`), or that character itself
                        // (`name=a"b"`, `name="a" 'b'`).
                        let is_quote = |b: Option<u8>| matches!(b, Some(b'\'' | b'"'));
                        if is_quote(c.at()) || is_quote(c.ahead(1)) {
                            let rest = &cd[c.p..];
                            self.invalid_quoting(
                                cx,
                                format_args!("{} length {} bytes", String::from_utf8_lossy(rest), rest.len()),
                            );
                        }
                        return Err(Invalid::NoSemicolonAfterValue);
                    }
                    c.p += 1; // move over the semi-colon
                }
            }
        }

        // `filename*` without a `filename` that makes the part a file: the
        // part is a form field here, and not one a client sends. The
        // warning names the part and not the file name, which is decoded
        // and may have line breaks in it.
        let name = part.name();
        if part.filename_star.is_some() && !part.has_file_name() {
            self.flags.invalid_part = true;
            ms_dbg!(
                cx,
                4,
                "Multipart: Warning: filename* without a non-empty filename in Content-Disposition, part \"{}\".",
                String::from_utf8_lossy(name)
            );
        }

        // Two file names that are not the same: a rule may refuse the
        // request for that alone. (An empty one counts: it is a name
        // another server may take.)
        if let (Some(plain), Some(star)) = (&part.filename, &part.filename_star)
            && plain.value != star.value
        {
            self.file_names_differ = true;
            ms_dbg!(
                cx,
                4,
                "Multipart: Warning: filename and filename* differ in part \"{}\".",
                String::from_utf8_lossy(name)
            );
        }

        // An empty `filename*` next to a `filename`, and a control
        // character in a file name: no client sends them, and where the
        // name ends for a server is not known.
        let has_control =
            |name: &Option<Located>| name.as_ref().is_some_and(|name| name.value.iter().any(u8::is_ascii_control));
        let star_is_empty = part.filename_star.as_ref().is_some_and(|star| star.value.is_empty());
        if (star_is_empty && part.has_file_name()) || has_control(&part.filename) || has_control(&part.filename_star) {
            self.flags.invalid_part = true;
            ms_dbg!(
                cx,
                4,
                "Multipart: Warning: empty filename* or control byte in filename/filename* of part \"{}\".",
                String::from_utf8_lossy(name)
            );
        }

        for file_name in part.file_names() {
            cx.add(Entries::MultipartFileName, name, &file_name.value, file_name.origin());
        }
        if part.filename_star.as_ref().is_some_and(|name| !name.value.is_empty()) {
            let (charset, language) = (&part.filename_charset, &part.filename_language);
            if !charset.value.is_empty() {
                cx.add(Entries::MultipartFileNameCharset, name, &charset.value, charset.origin());
            }
            if !language.value.is_empty() {
                cx.add(Entries::MultipartFileNameLanguage, name, &language.value, language.origin());
            }
        }

        Ok(if filename_spaced {
            Some("filename")
        } else if name_spaced {
            Some("name")
        } else {
            None
        })
    }

    /// The value of `filename*`: `charset'[language]'percent-encoded name`.
    /// Keeps the charset and the language in `part`, and gives the name
    /// still encoded.
    fn extended_value(
        &mut self,
        cx: &dyn Context,
        part: &mut Part,
        c: &mut Cursor<'_>,
        at: usize,
    ) -> Result<Vec<u8>, Invalid> {
        let charset = c.take_while(|b| b.is_ascii_alphanumeric() || MIME_CHARSET_SPECIAL.contains(&b));
        if c.at() != Some(b'\'') || charset.is_empty() {
            // Must be at least one legit char before ' for start of
            // language. A double quote there (`filename*="UTF-8''a"`) is
            // invalid quoting too. A single quote is not counted: it is
            // the end of an empty charset (`filename*=''a`), which cannot
            // be told from a value in single quotes.
            if c.at() == Some(b'"') {
                self.flags.invalid_quoting = true;
            }
            return Err(Invalid::NoCharset);
        }
        part.filename_charset = Located { value: charset.to_vec(), at: at + c.p - charset.len() };
        ms_dbg!(
            cx,
            4,
            "Multipart: Content-Disposition filename* charset: {}.",
            String::from_utf8_lossy(&part.filename_charset.value)
        );
        c.p += 1;

        // A language tag (RFC 5646: letters, digits and `-`) or nothing,
        // then the quote. Anything else there (a quote, a backslash, `;`,
        // `=`, a blank) is where a parser that does not know `filename*`
        // would split the header in another way.
        let language = c.take_while(|b| b.is_ascii_alphanumeric() || b == b'-');
        if c.at() != Some(b'\'') {
            self.flags.invalid_quoting = true;
            return Err(Invalid::BadLanguage);
        }
        part.filename_language = Located { value: language.to_vec(), at: at + c.p - language.len() };
        ms_dbg!(
            cx,
            4,
            "Multipart: Content-Disposition filename* language: {}.",
            String::from_utf8_lossy(&part.filename_language.value)
        );
        c.p += 1;

        // Now read what should be the actual filename
        let start = c.p;
        while !c.at_end() && c.at() != Some(b';') {
            if c.at() == Some(b'%') {
                if !(1..=2).all(|n| c.ahead(n).is_some_and(|b| b.is_ascii_hexdigit())) {
                    return Err(Invalid::BadPercentEncoding);
                }
                c.p += 3;
            } else if c.at().is_some_and(|b| b.is_ascii_alphanumeric() || ATTR_CHAR_SPECIAL.contains(&b)) {
                c.p += 1;
            } else {
                // A quote in the name: `filename*=UTF-8''"a.txt"`.
                if matches!(c.at(), Some(b'"' | b'\'')) {
                    self.flags.invalid_quoting = true;
                }
                return Err(Invalid::BadFilenameCharacter);
            }
        }
        Ok(c.s[start..c.p].to_vec())
    }

    /// A value in double or single quotes, unescaped.
    /// Both quotes are accepted as some backends accept them, but `'` is
    /// invalid: `MULTIPART_INVALID_QUOTING` is set so that the rules can
    /// deal with it.
    fn quoted_value(&mut self, c: &mut Cursor<'_>) -> Result<Vec<u8>, Invalid> {
        let quote = c.at().unwrap_or_default();
        if quote == b'\'' {
            self.flags.invalid_quoting = true;
        }

        c.p += 1;
        if c.at_end() {
            self.flags.invalid_quoting = true;
            return Err(Invalid::OnlyAnOpeningQuote);
        }

        let mut value = Vec::new();
        while let Some(mut b) = c.at() {
            if b == b'\\' {
                let Some(escaped) = c.ahead(1) else {
                    self.flags.invalid_quoting = true;
                    return Err(Invalid::EndsWithBackslash);
                };
                // Only the quote and \ can be escaped. Anything else is
                // improper escaping, allowed because IE sends improperly
                // escaped content and there is nothing we can do about it.
                if escaped == quote || escaped == b'\\' {
                    c.p += 1;
                    b = escaped;
                }
            } else if b == quote {
                break;
            }

            value.push(b);
            c.p += 1;
        }

        if c.at() != Some(quote) {
            self.flags.invalid_quoting = true;
            return Err(Invalid::NoClosingQuote);
        }
        c.p += 1; // go over the quote at the end
        Ok(value)
    }

    /// Stores the parameter `name` of the header in `part`. Its value
    /// has `quote` around it, or no quotes.
    fn set_parameter(
        &mut self,
        cx: &mut dyn Context,
        part: &mut Part,
        name: &[u8],
        value: Located,
        quote: Option<u8>,
    ) -> Result<(), Invalid> {
        match name {
            b"name" => {
                self.validate_quotes(cx, name, &value.value, quote);

                // An encoded-word is not allowed in a quoted string (RFC
                // 2047), but some servers decode one in the name of a
                // field, and have another name than the rules see. The
                // file name is not looked at: .NET writes one that is
                // not ASCII that way. (Without quotes the value ends at
                // the `=` or the `?`, and the header is refused.)
                if quote.is_some() && has_encoded_word(&value.value) {
                    self.flags.invalid_quoting = true;
                    ms_dbg!(
                        cx,
                        4,
                        "Multipart: Warning: RFC 2047 encoded-word in a quoted Content-Disposition name: {}.",
                        String::from_utf8_lossy(&value.value)
                    );
                }

                // A second name refuses the header, and is not a name of
                // the body (`MULTIPART_NAME`).
                if let Some(previous) = &part.name {
                    self.flags.duplicate_part_header = true;
                    ms_dbg!(
                        cx,
                        4,
                        "Multipart: Warning: Duplicate Content-Disposition name: {}. Previously: {}",
                        String::from_utf8_lossy(&value.value),
                        String::from_utf8_lossy(&previous.value)
                    );
                    return Err(Invalid::DuplicateName);
                }
                cx.add(Entries::MultipartName, &value.value, &value.value, value.origin());
                ms_dbg!(cx, 9, "Multipart: Content-Disposition name: {}.", String::from_utf8_lossy(&value.value));
                part.name = Some(value);
            }
            b"filename" => {
                // A second `filename` is refused (`filename*` is counted apart).
                if part.filename.is_some() {
                    self.flags.duplicate_part_header = true;
                    ms_dbg!(
                        cx,
                        4,
                        "Multipart: Warning: Duplicate Content-Disposition filename: {}.",
                        String::from_utf8_lossy(&value.value)
                    );
                    return Err(Invalid::DuplicateFilename);
                }
                self.validate_quotes(cx, name, &value.value, quote);
                ms_dbg!(cx, 9, "Multipart: Content-Disposition filename: {}.", String::from_utf8_lossy(&value.value));
                part.filename = Some(value);
            }
            b"filename*" => {
                // A second `filename*` is refused (`filename` is counted apart).
                if part.filename_star.is_some() {
                    self.flags.duplicate_part_header = true;
                    ms_dbg!(
                        cx,
                        4,
                        "Multipart: Warning: Duplicate Content-Disposition filename*: {}.",
                        String::from_utf8_lossy(&value.value)
                    );
                    return Err(Invalid::DuplicateFilename);
                }

                let mut decoded = value;
                if modsecurity_codec::url::decode_percent(&mut decoded.value) > 0 {
                    self.flags.invalid_part = true;
                }
                if let Err(wrong) = check_charset(&part.filename_charset.value, &decoded.value) {
                    self.flags.invalid_part = true;
                    let charset = String::from_utf8_lossy(&part.filename_charset.value);
                    match wrong {
                        NotInCharset::Charset => {
                            ms_dbg!(cx, 4, "Multipart: Warning: filename* charset not allowed: {}.", charset)
                        }
                        NotInCharset::Byte => {
                            ms_dbg!(cx, 4, "Multipart: Warning: filename* byte not allowed under charset {}.", charset)
                        }
                    }
                }
                ms_dbg!(
                    cx,
                    9,
                    "Multipart: Content-Disposition filename*: {}.",
                    String::from_utf8_lossy(&decoded.value)
                );
                part.filename_star = Some(decoded);
            }
            _ => return Err(Invalid::UnknownParameter),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_words() {
        for value in [
            "=?UTF-8?Q?id?=",
            "=?utf-8?q?id?=",
            "=?utf-8?b?aWQ=?=",
            "=?UTF-8?B?aWQ=?=",
            "=?utf-8*en?Q?id?=",
            "user=?utf-8?Q?id?=x",
            // The first `=?` starts none, the second does.
            "=?x?= =?utf-8?Q?id?=",
            // An empty charset, and an empty text.
            "=??Q??=",
            "=?utf-8?Q??=",
            // The end is the last `?=`, whatever is between.
            "=?utf-8?Q?a b?c?=",
        ] {
            assert!(has_encoded_word(value.as_bytes()), "{value}");
        }
        for value in [
            "",
            "id",
            "=?",
            "?=",
            "=?x?=",
            "=?utf-8?X?id?=",
            "=?utf-8?Qx?=",
            "=?utf-8?Q?id",
            // The `?` of the encoding is not the one of the end.
            "=?utf-8?Q?=",
            "a?=b=?utf-8",
            "a?=b=?utf-8?Q?id",
            "?=?Q?",
        ] {
            assert!(!has_encoded_word(value.as_bytes()), "{value}");
        }
    }

    #[test]
    fn the_charsets_of_filename_star() {
        for charset in ["utf-8", "UTF-8", "iso-8859-1", "ISO-8859-1", "us-ascii", "Us-Ascii"] {
            assert_eq!(check_charset(charset.as_bytes(), b"a~\0.txt"), Ok(()), "{charset}");
        }
        // No other charset, and no other spelling of the three.
        for charset in ["utf8", "utf", "utf-16", "utf-7", "iso-8859-15", "latin1", "windows-1252", "IBM037", ""] {
            assert_eq!(check_charset(charset.as_bytes(), b"a.txt"), Err(NotInCharset::Charset), "{charset}");
        }
        // The bytes from 0x80: any under utf-8, which is not validated.
        assert_eq!(check_charset(b"utf-8", b"\x80\x9f\xc3\xa9\xff"), Ok(()));
        assert_eq!(check_charset(b"iso-8859-1", b"a\xa0\xe9\xff"), Ok(()));
        for name in [&b"a\x80"[..], b"\x9fa", b"a\0\x85"] {
            assert_eq!(check_charset(b"iso-8859-1", name), Err(NotInCharset::Byte), "{name:?}");
        }
        for name in [&b"a\x80"[..], b"\xe9", b"a\0\xff"] {
            assert_eq!(check_charset(b"US-ASCII", name), Err(NotInCharset::Byte), "{name:?}");
        }
    }
}
