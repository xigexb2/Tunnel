//! A part of the body, and what the parser does with the lines of one:
//! its headers, then its data.

use std::collections::HashMap;
use std::ops::Range;

use modsecurity_codec::chars::{is_space, to_hex_if_needed};
use modsecurity_types::ms_dbg;

use super::{Context, MULTIPART_BUF_SIZE, Parser, Refused, TmpFile, without_line_break};

/// What a part holds: a form field or a file, as its headers say.
#[derive(Debug, Default)]
pub(super) enum PartKind {
    #[default]
    Field,
    File {
        /// The file the content is written to, when it is saved.
        tmp_file: Option<TmpFile>,
    },
}

/// What the lines of a part are read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PartState {
    Headers,
    Data,
}

/// A part header: its name as written, and its value, which starts at
/// `at` in the body.
#[derive(Debug)]
struct PartHeader {
    name: Vec<u8>,
    at: usize,
    value: Vec<u8>,
}

/// The part headers by lowercased name (names compare case insensitively).
/// A map, not a list: each header line looks for an earlier one of the
/// same name, and a part can have thousands.
type PartHeaders = HashMap<Vec<u8>, PartHeader>;

/// A text of a part header, and where it starts in the body.
#[derive(Debug, Default)]
pub(super) struct Located {
    pub(super) value: Vec<u8>,
    pub(super) at: usize,
}

impl Located {
    /// Where the text is from, for the variables that have it: from where
    /// it starts, as long as the text is. (As written in the body it may
    /// be longer: an escaped quote, a percent-encoded byte.)
    pub(super) fn origin(&self) -> Range<usize> {
        self.at..self.at + self.value.len()
    }
}

/// A part of the body: a form field or a file.
#[derive(Debug, Default)]
pub(super) struct Part {
    pub(super) kind: PartKind,

    /// The `name` parameter of the Content-Disposition header. `None`
    /// until the header has one: a second one is refused, also after an
    /// empty one.
    pub(super) name: Option<Located>,

    /// Where the content is in the body: the value of a form field, or
    /// what a file holds. From the first line of data to the end of the
    /// last one, without its line break, which belongs to the boundary.
    /// `None` until there is a line of data.
    pub(super) content: Option<Range<usize>>,

    /// The `filename` parameter: the file name as supplied by the
    /// browser.
    pub(super) filename: Option<Located>,
    /// The `filename*` parameter, percent-decoded.
    pub(super) filename_star: Option<Located>,
    /// The charset and the language of the `filename*` parameter.
    pub(super) filename_charset: Located,
    pub(super) filename_language: Located,

    /// The lowercased name of the header a folded line continues (empty
    /// when there is none).
    last_header_name: Vec<u8>,
    headers: PartHeaders,
    /// The header line being read, with the lines folded into it, and
    /// where it is in the body (to the end of the last line folded into
    /// it).
    last_header_line: Vec<u8>,
    last_header_line_at: Range<usize>,
    /// Whether lines were folded into it: it is then the name and the
    /// value of the header, where it was the line as it was read.
    last_header_line_is_folded: bool,
    /// The complete header lines, each with where it is in the body.
    pub(super) header_lines: Vec<(Range<usize>, Vec<u8>)>,
}

impl Part {
    /// Moves the header line being read to the complete ones.
    fn finish_header_line(&mut self) {
        if !self.last_header_line.is_empty() {
            let line = std::mem::take(&mut self.last_header_line);
            self.header_lines.push((self.last_header_line_at.clone(), line));
        }
    }

    /// Where the content is in the body (nowhere, for a part without a
    /// line of data).
    pub(super) fn content(&self) -> Range<usize> {
        self.content.clone().unwrap_or_default()
    }

    /// The name of the part (empty when its headers gave none).
    pub(super) fn name(&self) -> &[u8] {
        self.name.as_ref().map_or(b"", |name| &name.value)
    }

    /// The file names of the part that are not empty: the one of
    /// `filename*`, and the one of `filename` unless it is the same.
    /// Servers do not agree on which of the two names a file (PHP takes
    /// `filename`, one that follows RFC 6266 takes `filename*`), so the
    /// rules on file names see both.
    pub(super) fn file_names(&self) -> impl Iterator<Item = &Located> {
        let given = |name: &'_ &Located| !name.value.is_empty();
        let star = self.filename_star.as_ref().filter(given);
        let plain =
            self.filename.as_ref().filter(given).filter(|plain| star.is_none_or(|star| star.value != plain.value));
        star.into_iter().chain(plain)
    }

    /// Whether the headers say the part is a file: a `filename` that is
    /// not empty. An empty one is the file input of a browser that
    /// nothing was chosen for (`filename=""`), a form field. `filename*`
    /// alone is one too: RFC 7578 does not allow the parameter in
    /// `multipart/form-data`, and a server that does not know it (PHP,
    /// python-multipart) reads the content of such a part as the value of
    /// a field, which the rules on the arguments must see.
    pub(super) fn has_file_name(&self) -> bool {
        self.filename.as_ref().is_some_and(|name| !name.value.is_empty())
    }
}

impl Parser<'_> {
    /// Handles `line`, a line of the headers of `part`, which is
    /// at `at` in the body.
    pub(super) fn process_part_header(
        &mut self,
        cx: &mut dyn Context,
        part: &mut Part,
        line: &[u8],
        at: usize,
    ) -> Result<(), Refused> {
        if line.contains(&0) {
            return self.refuse_header(cx, "Multipart: Nul byte in part headers.");
        }

        // Header lines count in the length of the body without files.
        self.no_files_length += line.len();

        if line.ends_with(b"\r\n") {
            self.flags.crlf_line = true;
        } else {
            self.flags.lf_line = true;
        }

        // A CR is part of the CRLF that ends the line. A server that ends
        // a header line at a CR alone reads other headers from the part.
        if without_line_break(line).contains(&b'\r') {
            self.flags.invalid_part = true;
            ms_dbg!(cx, 4, "Multipart: Warning: CR not followed by LF in a part header line.");
        }

        if line == b"\r\n" || line == b"\n" {
            self.end_of_part_headers(cx, part)
        } else if is_space(line[0]) {
            self.folded_header_line(cx, part, line, at)
        } else {
            self.new_header_line(cx, part, line, at)
        }
    }

    /// Records `message` as the error of the body: a part header the
    /// parser refuses, which ends the parsing.
    fn refuse_header(&mut self, cx: &dyn Context, message: impl Into<String>) -> Result<(), Refused> {
        self.refuse(cx, 1, message, Refused::PartLine)
    }

    /// The empty line after the headers: reads the Content-Disposition
    /// header, which says what the part is, and turns to its data.
    fn end_of_part_headers(&mut self, cx: &mut dyn Context, part: &mut Part) -> Result<(), Refused> {
        part.finish_header_line();

        // The headers are not looked at again.
        let Some(header) = part.headers.remove(&b"content-disposition"[..]) else {
            return self.refuse_header(cx, "Multipart: Part missing Content-Disposition header.");
        };

        let spaced = match self.parse_content_disposition(cx, part, &header.value, header.at) {
            Ok(spaced) => spaced,
            Err(invalid) => {
                return self.refuse_header(
                    cx,
                    format!(
                        "Multipart: Invalid Content-Disposition header ({}): {}: {}",
                        invalid.code(),
                        invalid.reason(),
                        String::from_utf8_lossy(&header.value)
                    ),
                );
            }
        };

        if part.name().is_empty() {
            return self.refuse_header(cx, "Multipart: Content-Disposition header missing name field.");
        }

        // Some parsers use crude methods to extract the name and filename
        // values from the C-D header. We need to check for the case where
        // they didn't understand C-D but we did: blanks before or after
        // the `=` of `filename`, `filename*` or `name`. Each parameter is
        // looked at on its own, so another one, or `filename=` in the
        // value of `name`, does not hide it.
        if let Some(parameter) = spaced {
            return self.refuse_header(cx, format!("Multipart: Invalid Content-Disposition header ({parameter})."));
        }

        if part.has_file_name() {
            part.kind = PartKind::File { tmp_file: None };
        }

        // A part that is a multipart body itself. It is not parsed: its
        // content is the value of the field or the file, as for any
        // part, and some servers unpack it, so the files in it are in no
        // `FILES` variable. Every such part is reported, a file too (a
        // saved web page, `.mht`, is `multipart/related`: a site that
        // takes such uploads needs an exception).
        if let Some(content_type) = part.headers.get(&b"content-type"[..])
            && is_multipart_media_type(&content_type.value)
        {
            // The first one says why the body is refused; a body can have
            // thousands.
            let level = if self.flags.nested_multipart { 4 } else { 3 };
            ms_dbg!(
                cx,
                level,
                "Multipart: Invalid part (nested multipart body is not inspected): name \"{}\", Content-Type: {}",
                to_hex_if_needed(part.name(), true),
                to_hex_if_needed(&content_type.value, true)
            );
            self.flags.nested_multipart = true;
            self.flags.invalid_part = true;
        }

        self.part_state = PartState::Data;
        Ok(())
    }

    /// A line that starts with whitespace: it continues the previous
    /// header.
    fn folded_header_line(
        &mut self,
        cx: &mut dyn Context,
        part: &mut Part,
        line: &[u8],
        at: usize,
    ) -> Result<(), Refused> {
        self.flags.header_folding = true;

        // Header folding is SP or HTAB (RFC 5322), but PHP and perhaps
        // others take any whitespace: it is accepted, with a flag set.
        if line[0] != b'\t' && line[0] != b' ' {
            self.flags.invalid_header_folding = true;
        }

        if part.last_header_name.is_empty() {
            // we are not building a header at this moment
            return self.refuse_header(cx, "Multipart: Invalid part header (folding error).");
        }

        // locate the beginning of data
        let mut data = 0;
        while line.get(data).is_some_and(|&c| is_space(c)) {
            // Any other whitespace in the folding prefix is invalid header
            // folding too.
            if line[data] != b'\t' && line[data] != b' ' {
                self.flags.invalid_header_folding = true;
            }
            data += 1;
        }

        let mut continuation = line[data..].to_vec();
        chomp(&mut continuation);

        // update the header value in the table
        let header = part.headers.get_mut(&part.last_header_name).expect("header being built");
        header.value.push(b' ');
        header.value.extend_from_slice(&continuation);

        ms_dbg!(
            cx,
            9,
            "Multipart: Continued folder header \"{}\" with \"{}\"",
            String::from_utf8_lossy(&header.name),
            String::from_utf8_lossy(&line[data..])
        );

        // A value too long is refused: the folded lines of one header are
        // kept in memory twice.
        if header.value.len() > MULTIPART_BUF_SIZE {
            return self.refuse_header(cx, "Multipart: Part header too long.");
        }

        // The line as it is kept: the name and the whole value. The first
        // folded line makes it; the next ones add to it.
        if part.last_header_line_is_folded {
            part.last_header_line.push(b' ');
            part.last_header_line.extend_from_slice(&continuation);
        } else {
            part.last_header_line = [&header.name[..], b": ", &header.value].concat();
            part.last_header_line_is_folded = true;
        }
        part.last_header_line_at.end = at + without_line_break(line).len();
        Ok(())
    }

    /// A header line: `name: value`.
    fn new_header_line(
        &mut self,
        cx: &mut dyn Context,
        part: &mut Part,
        line: &[u8],
        at: usize,
    ) -> Result<(), Refused> {
        part.finish_header_line();

        let Some(colon) = line.iter().position(|&c| c == b':') else {
            return self.refuse_header(
                cx,
                format!("Multipart: Invalid part header (colon missing): {}", String::from_utf8_lossy(line)),
            );
        };

        let name = &line[..colon];
        if name.is_empty() {
            return self.refuse_header(cx, "Multipart: Invalid part header (header name missing).");
        }

        // check if multipart header contains any invalid characters
        if name.iter().any(|&ch| !(33..=126).contains(&ch)) {
            return self.refuse_header(cx, "Multipart: Invalid part header (contains invalid character).");
        }

        // The value, after the colon and blanks.
        let mut data = colon + 1;
        while matches!(line.get(data), Some(b'\t' | b' ')) {
            data += 1;
        }
        let mut value = line[data..].to_vec();
        chomp(&mut value);

        // A repeated header is flagged, and refused.
        let key = name.to_ascii_lowercase();
        if part.headers.contains_key(&key) {
            self.flags.duplicate_part_header = true;
            return self
                .refuse_header(cx, format!("Multipart: Duplicate part header: {}.", String::from_utf8_lossy(name)));
        }

        part.last_header_name.clone_from(&key);

        ms_dbg!(
            cx,
            9,
            "Multipart: Added part header \"{}\" \"{}\".",
            String::from_utf8_lossy(name),
            String::from_utf8_lossy(&value)
        );
        part.headers.insert(key, PartHeader { name: name.to_vec(), at: at + data, value });

        part.last_header_line = without_line_break(line).to_vec();
        part.last_header_line_at = at..at + part.last_header_line.len();
        part.last_header_line_is_folded = false;
        Ok(())
    }

    /// Adds `data`, a piece of the body without its line break that is at
    /// `at`, to the content of `part`. The line break is left out
    /// until more data follows: it belongs to the next boundary if a
    /// boundary does.
    pub(super) fn process_part_data(
        &mut self,
        cx: &mut dyn Context,
        part: &mut Part,
        data: &[u8],
        at: usize,
    ) -> Result<(), Refused> {
        let end = at + data.len();
        let Some(content) = &mut part.content else {
            part.content = Some(at..end);
            return match &mut part.kind {
                PartKind::File { tmp_file } => self.start_file(cx, tmp_file),
                PartKind::Field => {
                    ms_dbg!(cx, 9, "Multipart: Added data to variable: {}", String::from_utf8_lossy(data));
                    Ok(())
                }
            };
        };
        if matches!(part.kind, PartKind::Field) {
            // With the line break before it, which is data now.
            let added = &self.body[content.end..end];
            ms_dbg!(cx, 9, "Multipart: Added data to variable: {}", String::from_utf8_lossy(added));
        }
        content.end = end;
        Ok(())
    }

    /// The first data of a file part: makes the file its content is
    /// written to, when files are saved and the body may have one more.
    fn start_file(&mut self, cx: &mut dyn Context, tmp_file: &mut Option<TmpFile>) -> Result<(), Refused> {
        if !self.uploads.saves_files() {
            return Ok(());
        }

        // The limit counts the files made, so the last one allowed is
        // written whole. A file over it is counted, and not written.
        let limit = self.uploads.file_limit;
        if limit != 0 && self.nfiles >= limit {
            if !self.flags.file_limit_exceeded {
                self.fail(
                    cx,
                    1,
                    format!(
                        "Multipart: Upload file limit exceeded {}. Use SecUploadFileLimit to change the limit.",
                        limit
                    ),
                );
                self.flags.file_limit_exceeded = true;
            }
            return Ok(());
        }

        let mode = self.uploads.file_mode;
        match TmpFile::create(&cx.upload_file_prefix(), mode) {
            Ok(tmp) => {
                self.nfiles += 1;
                ms_dbg!(cx, 4, "Multipart: Created temporary file {} (mode 0{:o}): {}", self.nfiles, mode, tmp.path());
                *tmp_file = Some(tmp);
                Ok(())
            }
            Err(path) => self.refuse(cx, 1, format!("Multipart: Failed to create file: {path}"), Refused::PartLine),
        }
    }
}

/// Whether `content_type`, the value of the Content-Type header of a
/// part, is a multipart media type: the word `multipart`, in any case, and
/// after it `/`, `;` or the end of the type.
///
/// Servers trim a header value before they read the media type, control
/// characters and Unicode white space too, so every byte up to the space
/// and every byte from 0x80 is skipped before the word, and ends the type
/// after it (`multipart` alone is read as a multipart type by some).
fn is_multipart_media_type(content_type: &[u8]) -> bool {
    const MULTIPART: &[u8] = b"multipart";
    let trimmed = |c: &u8| *c <= b' ' || *c >= 0x80;
    let start = content_type.iter().position(|c| !trimmed(c)).unwrap_or(content_type.len());
    let (word, rest) = content_type[start..].split_at_checked(MULTIPART.len()).unwrap_or_default();
    word.eq_ignore_ascii_case(MULTIPART) && rest.first().is_none_or(|c| matches!(c, b'/' | b';') || trimmed(c))
}

/// Removes the trailing `\n` and `\r` characters of a header line. A line
/// made of only those is left as it is (sic: C++'s `chomp` erases from
/// `find_last_not_of`, which finds nothing there).
fn chomp(s: &mut Vec<u8>) {
    if let Some(pos) = s.iter().rposition(|&c| c != b'\n' && c != b'\r') {
        s.truncate(pos + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::{chomp, is_multipart_media_type};

    #[test]
    fn multipart_media_types() {
        for content_type in [
            "multipart/mixed; boundary=b",
            "MULTIPART/Alternative",
            "Multipart/Related; type=\"text/html\"",
            "multipart",
            "multipart; boundary=b",
            "multipart\t; boundary=b",
            "MultiPart\u{a0}; boundary=b",
            " multipart/mixed",
            "\x0b\x0c\r multipart/mixed",
            "\u{a0}multipart/mixed",
            "\u{3000}\u{2003}multipart/mixed",
            "\u{e9}multipart/mixed",
        ] {
            assert!(is_multipart_media_type(content_type.as_bytes()), "{content_type:?}");
        }
        for content_type in [
            "",
            " ",
            "text/plain",
            "\u{a0}text/plain",
            "application/x-multipart",
            "multipartx/mixed",
            "multipartfoo",
            "multipart-x",
            "multipar",
            "x multipart/mixed",
        ] {
            assert!(!is_multipart_media_type(content_type.as_bytes()), "{content_type:?}");
        }
    }

    #[test]
    fn chomp_removes_line_ends() {
        let chomped = |s: &[u8]| {
            let mut v = s.to_vec();
            chomp(&mut v);
            v
        };
        assert_eq!(chomped(b"a: b\r\n"), b"a: b");
        assert_eq!(chomped(b"a\n\r\n\r"), b"a");
        assert_eq!(chomped(b"a\rb\n"), b"a\rb");
        assert_eq!(chomped(b"ab"), b"ab");
        assert_eq!(chomped(b"\r\n"), b"\r\n", "only line ends: unchanged");
        assert_eq!(chomped(b""), b"");
    }
}
