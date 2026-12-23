//! The `multipart/form-data` request body processor. The parser is a line
//! oriented state machine: the body is looked at in pieces, each a line
//! with its line feed or `MULTIPART_BUF_SIZE` (4096) bytes of a longer
//! line (`next_piece`), and every piece is examined as a possible
//! boundary, part header or part data. A NUL byte is a byte like any other
//! in a line; in a part header it is an error.
//!
//! The body is whole when it is parsed, and the content of a part is one
//! range of it: the value of a form field is read from there, and the
//! file of an upload is written from there, at once.
//!
//! The parts of the parser: the boundary from the Content-Type header
//! (`content_type`), the lines of a part (`part`), its Content-Disposition
//! header (`content_disposition`) and the temporary files of uploads
//! (`tmp_file`). This module has the state machine over the lines and what
//! is reported when the body ends.
//!
//! Form fields end up in `ARGS`/`ARGS_POST`, files in `FILES`,
//! `FILES_NAMES`, `FILES_SIZES`, `FILES_TMP_CONTENT`, `FILES_TMPNAMES`
//! and `FILES_COMBINED_SIZE`, and the anomalies found while parsing in the
//! `MULTIPART_*` flags.
//!
//! A body that is not whole (its final boundary is missing, or a part of
//! it is refused) gives no form field and no file: only the flags, the
//! error, and the names and headers of the parts read until then. What
//! such a body carries is seen by the rules on `REQBODY_ERROR` and
//! `MULTIPART_STRICT_ERROR` alone.

use std::ops::Range;

use modsecurity_codec::chars::{find, find_from, is_space};
use modsecurity_codec::errno::io_reason;
use modsecurity_types::{DebugSink, ms_dbg};

mod content_disposition;
mod content_type;
mod part;
mod tmp_file;

#[cfg(test)]
use part::Located;
use part::{Part, PartKind, PartState};
pub use tmp_file::TmpFile;

/// The size of the parser's buffer: the longest line it looks at as a
/// whole.
const MULTIPART_BUF_SIZE: usize = 4096;

/// Whether `s` has `needle` at `from` (never past its end, except for an
/// empty `needle`).
fn has_at(s: &[u8], from: usize, needle: &[u8]) -> bool {
    s[from.min(s.len())..].starts_with(needle)
}

/// The variables that say what is unusual about the body: `1` or `0`
/// (`MULTIPART_UNMATCHED_BOUNDARY`: also `2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    MultipartBoundaryQuoted,
    MultipartBoundaryWhiteSpace,
    MultipartCrlfLfLines,
    MultipartDataAfter,
    MultipartDataBefore,
    MultipartDuplicatePartHeader,
    MultipartFileLimitExceeded,
    MultipartHeaderFolding,
    MultipartInvalidHeaderFolding,
    MultipartInvalidPart,
    MultipartInvalidQuoting,
    MultipartLfLine,
    MultipartMissingSemicolon,
    MultipartStrictError,
    MultipartUnmatchedBoundary,
}

/// The multi valued variables the parser adds entries to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entries {
    Files,
    FilesNames,
    FilesSizes,
    FilesTmpContent,
    FilesTmpNames,
    MultipartFileName,
    MultipartFileNameCharset,
    MultipartFileNameLanguage,
    MultipartName,
    MultipartPartHeaders,
}

/// What the names of the parts may take in `MULTIPART_PART_HEADERS` when
/// the configuration has no `SecRequestBodyNoFilesLimit`: 1 MiB.
pub const PART_HEADER_NAMES_LIMIT: usize = 1 << 20;

/// The settings of the configuration that the parser reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct Settings {
    pub uploads: Uploads,
    /// `SecRequestBodyNoFilesLimit`.
    pub no_files_limit: Option<usize>,
}

/// The upload settings of the configuration.
#[derive(Debug, Clone, Copy, Default)]
pub struct Uploads {
    /// `SecUploadKeepFiles`.
    pub keep_files: Option<bool>,
    /// `SecTmpSaveUploadedFiles`.
    pub tmp_save_files: Option<bool>,
    /// `SecUploadFileLimit` (0 when not set).
    pub file_limit: u32,
    /// `SecUploadFileMode` (0 when not set).
    pub file_mode: u32,
}

impl Uploads {
    /// Whether the files of a body are written to disk: to be kept
    /// (`SecUploadKeepFiles`) or to be inspected
    /// (`SecTmpSaveUploadedFiles`). They are only counted otherwise.
    fn saves_files(&self) -> bool {
        self.keep_files == Some(true) || self.tmp_save_files == Some(true)
    }
}

/// What the multipart parser needs from the transaction it parses for:
/// the variables it reports and the debug log.
///
/// The parser knows the body only: where a value is from (its origin) is
/// a range of the body, and the transaction knows where the body is in
/// it.
pub trait Context: DebugSink {
    /// Sets the variable `flag`, which is about the body as a whole.
    fn set(&mut self, flag: Flag, value: &[u8]);

    /// Adds `key` = `value` to the variable `entries`; `at` is where in
    /// the body the value is from.
    fn add(&mut self, entries: Entries, key: &[u8], value: &[u8], at: Range<usize>);

    /// Adds the form field `name` = `value` to the arguments of the
    /// request (`ARGS` and `ARGS_POST`); `name_at` and `value_at` are
    /// where they start in the body. `false` when the argument is not
    /// taken, because the request has as many as it may have
    /// (`SecArgumentsLimit`): the rules do not see the field.
    fn add_field(&mut self, name: &[u8], value: &[u8], name_at: usize, value_at: usize) -> bool;

    /// Sets `FILES_COMBINED_SIZE` to `size`, the size of the files so far;
    /// the content of the last of them is at `at` in the body.
    fn set_files_combined_size(&mut self, size: usize, at: Range<usize>);

    /// The path of a temporary file for an uploaded part, up to its
    /// `-file-XXXXXX` suffix: the upload directory, the current time and
    /// the transaction id.
    fn upload_file_prefix(&self) -> String;
}

/// `MULTIPART_UNMATCHED_BOUNDARY`: whether a line looks like a boundary
/// (it starts with `--`, or has `--` and the boundary in it) and is not
/// this body's.
///
/// The data of a part may have such lines (a PEM file starts with
/// `-----BEGIN`), so the variable tells them from a broken body: 2 when
/// the line was in a part and a boundary of the body came after it, 1
/// otherwise. A rule that asks `@eq 1` lets such files through; `!@eq 0`
/// lets nothing through. (Until 3.0.18 the value was 2 for every body
/// with two boundaries, so `!@eq 0` refused them all.)
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Unmatched {
    /// No such line: 0.
    #[default]
    None,
    /// One before the first boundary. That is not the data of a part,
    /// whatever follows: 1.
    BeforeTheFirstBoundary,
    /// One in a part, and no boundary after it yet: 1.
    InPart,
    /// One in a part, and a boundary after it: 2.
    InPartBeforeBoundary,
}

impl Unmatched {
    /// A line that looks like a boundary and is not one.
    fn line_seen(&mut self, before_the_first_boundary: bool) {
        *self = match self {
            Unmatched::BeforeTheFirstBoundary => Unmatched::BeforeTheFirstBoundary,
            _ if before_the_first_boundary => Unmatched::BeforeTheFirstBoundary,
            _ => Unmatched::InPart,
        };
    }

    /// A boundary of the body.
    fn boundary_follows(&mut self) {
        if *self == Unmatched::InPart {
            *self = Unmatched::InPartBeforeBoundary;
        }
    }

    /// The value of the variable.
    fn value(self) -> &'static [u8] {
        match self {
            Unmatched::None => b"0",
            Unmatched::BeforeTheFirstBoundary | Unmatched::InPart => b"1",
            Unmatched::InPartBeforeBoundary => b"2",
        }
    }
}

/// What the parser found unusual (the `MULTIPART_*` variables say so to
/// the rules).
#[derive(Debug, Default)]
struct Flags {
    /// An error that ends the parsing.
    error: bool,
    data_before: bool,
    data_after: bool,
    duplicate_part_header: bool,
    header_folding: bool,
    boundary_quoted: bool,
    lf_line: bool,
    crlf_line: bool,
    unmatched_boundary: Unmatched,
    boundary_whitespace: bool,
    missing_semicolon: bool,
    invalid_quoting: bool,
    invalid_part: bool,
    /// A part is a multipart body itself (it is an invalid part too).
    nested_multipart: bool,
    invalid_header_folding: bool,
    file_limit_exceeded: bool,
}

/// A flag as the value of its variable.
fn bit(on: bool) -> &'static [u8] {
    if on { b"1" } else { b"0" }
}

/// What parsing a body gave, besides what the [`Context`] was told.
#[derive(Debug)]
pub struct Parsed {
    /// The most recent parsing error (`MULTIPART_*` failures and the
    /// upload file limit), to report as `REQBODY_ERROR_MSG`.
    pub error: Option<String>,
    /// The size of the body without the content of its files: what
    /// `SecRequestBodyNoFilesLimit` limits.
    pub no_files_length: usize,
    /// The files of the uploads that were written to disk
    /// (`FILES_TMPNAMES` has their paths): the transaction has them until
    /// it is done.
    pub tmp_files: Vec<TmpFile>,
    /// A part has a `filename` and a `filename*` that are not the same:
    /// `TX:MSC_MULTIPART_FILENAME_MISMATCH`. It is not one of the
    /// `MULTIPART_*` flags, and not a strict error: a rule on the `MSC_`
    /// entries of `TX` (200005 of the recommended configuration) refuses
    /// it, and a site whose clients send two names (.NET writes a
    /// non-ASCII name as an RFC 2047 encoded-word in `filename`) excludes
    /// it there.
    pub file_names_differ: bool,
    /// A form field was not taken as an argument
    /// ([`Context::add_field`]).
    pub fields_refused: bool,
    /// The configuration has no `SecRequestBodyNoFilesLimit`, and the
    /// names of the parts in `MULTIPART_PART_HEADERS` went over
    /// [`PART_HEADER_NAMES_LIMIT`]: the variable does not have every
    /// header line. (With the setting they count in
    /// [`Self::no_files_length`], which is then over it.)
    pub part_header_names_over_limit: bool,
}

/// Parses `body`, a request body with the Content-Type `header`: reports
/// its parts and the `MULTIPART_*` flags to `cx`, and writes the files
/// that the uploads of `settings` ask for.
pub fn parse(cx: &mut dyn Context, settings: Settings, header: &[u8], body: &[u8]) -> Parsed {
    let mut parser = Parser::new(settings, body);
    let seen_data = parser.read_header(cx, header) && !body.is_empty();
    let unhandled = if seen_data { parser.process(cx) } else { b"" };
    parser.complete(cx, seen_data, unhandled);
    parser.finish(cx)
}

/// The piece of `rest` the parser looks at next, and whether it is `full`:
/// a line with its line feed, or [`MULTIPART_BUF_SIZE`] bytes of a longer
/// one (one less when the last of them would be a carriage return, so
/// that it stays next to its line feed). `None` when `rest` is the start
/// of a line that never ends, which is not looked at here.
fn next_piece(rest: &[u8]) -> Option<(&[u8], bool)> {
    let window = &rest[..rest.len().min(MULTIPART_BUF_SIZE)];
    if let Some(line_feed) = window.iter().position(|&c| c == b'\n') {
        return Some((&window[..=line_feed], line_feed + 1 == MULTIPART_BUF_SIZE));
    }
    match window {
        [head @ .., b'\r'] if window.len() == MULTIPART_BUF_SIZE => Some((head, true)),
        _ if window.len() == MULTIPART_BUF_SIZE => Some((window, true)),
        _ => None,
    }
}

/// The padding that RFC 2046 allows between a boundary and its line break.
fn is_padding(c: &u8) -> bool {
    matches!(c, b' ' | b'\t')
}

/// `piece` without the line break it ends with.
fn without_line_break(piece: &[u8]) -> &[u8] {
    match piece {
        [line @ .., b'\r', b'\n'] | [line @ .., b'\n'] => line,
        _ => piece,
    }
}

/// Why the parsing ends before the end of the body: the error of the body
/// is recorded ([`Parser::fail`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// A line that starts with the boundary and is not a boundary line,
    /// or a part that could not be finished at its boundary.
    Boundary,
    /// A line of a part: a header that is refused, or the data of a file
    /// that cannot be made.
    PartLine,
}

/// The state of the multipart parser for one request body.
#[derive(Debug)]
struct Parser<'b> {
    uploads: Uploads,
    /// `SecRequestBodyNoFilesLimit`.
    no_files_limit: Option<usize>,
    body: &'b [u8],

    /// The size of the header lines of the parts and of the form fields
    /// that are finished: the body without the content of its files.
    /// With a limit for it, the names of the parts in
    /// `MULTIPART_PART_HEADERS` count too.
    no_files_length: usize,
    /// The size of those names, when there is no limit for the body
    /// without its files: they have [`PART_HEADER_NAMES_LIMIT`].
    part_header_names_length: usize,
    /// They went over it.
    part_header_names_over_limit: bool,
    /// The most recent parsing error (`MULTIPART_*` failures and the
    /// upload file limit), reported as `REQBODY_ERROR_MSG`. A later error
    /// replaces an earlier one.
    error: Option<String>,
    /// The parts read so far.
    parts: Vec<Part>,

    /// How many parts were saved as files.
    nfiles: u32,

    /// The MIME boundary: where parts begin and end.
    boundary: Vec<u8>,
    /// `--` and the boundary: what a boundary line starts with.
    delimiter: Vec<u8>,
    /// How many boundary lines were found.
    boundary_count: usize,
    /// Where `--` and the boundary are next in the body, from the piece
    /// being looked at on. The body is searched once, from one of them
    /// to the next, so a line of any length is searched whole, also
    /// where it is cut into pieces.
    next_delimiter: Option<usize>,

    /// Whether the piece being looked at starts where a line starts.
    at_line_start: bool,
    /// The previous piece ended with a line feed alone (not after a
    /// carriage return).
    after_bare_lf: bool,

    /// The part being read.
    part: Option<Part>,
    part_state: PartState,

    /// The final boundary was found.
    is_complete: bool,

    flags: Flags,
    /// A part has a `filename` and a `filename*` that are not the same.
    file_names_differ: bool,
    /// A form field was not taken as an argument.
    fields_refused: bool,
}

impl<'b> Parser<'b> {
    /// A parser that has read nothing of `body` yet.
    fn new(settings: Settings, body: &'b [u8]) -> Self {
        Parser {
            uploads: settings.uploads,
            no_files_limit: settings.no_files_limit,
            body,
            no_files_length: 0,
            part_header_names_length: 0,
            part_header_names_over_limit: false,
            error: None,
            parts: Vec::new(),
            nfiles: 0,
            boundary: Vec::new(),
            delimiter: Vec::new(),
            boundary_count: 0,
            next_delimiter: None,
            at_line_start: true,
            after_bare_lf: false,
            part: None,
            part_state: PartState::Headers,
            is_complete: false,
            flags: Flags::default(),
            file_names_differ: false,
            fields_refused: false,
        }
    }

    /// Records `message` as the error of the body, and logs it at `level`.
    fn fail(&mut self, cx: &dyn Context, level: u8, message: impl Into<String>) {
        let message = message.into();
        ms_dbg!(cx, level, "{}", message);
        self.error = Some(message);
    }

    /// [`Self::fail`] for an error that ends the parsing.
    fn refuse<T>(
        &mut self,
        cx: &dyn Context,
        level: u8,
        message: impl Into<String>,
        why: Refused,
    ) -> Result<T, Refused> {
        self.flags.error = true;
        self.fail(cx, level, message);
        Err(why)
    }

    /// Logs `message`, what is wrong with the body as a whole, and records
    /// it as the error of the body unless a step of the parsing failed
    /// with its own: that one says more. (A message that is not a failure,
    /// as the one of the upload file limit, is replaced.)
    fn fail_at_end(&mut self, cx: &dyn Context, message: &str) {
        ms_dbg!(cx, 1, "{}", message);
        if !self.flags.error || self.error.is_none() {
            self.error = Some(message.to_string());
        }
    }

    /// Validates the Content-Type `header` and extracts the boundary;
    /// `false` when the body cannot be parsed.
    fn read_header(&mut self, cx: &mut dyn Context, header: &[u8]) -> bool {
        match self.read_boundary(cx, header) {
            Ok(()) => {
                self.delimiter = [b"--", &self.boundary[..]].concat();
                true
            }
            Err(message) => {
                self.flags.error = true;
                self.fail(cx, 4, message);
                false
            }
        }
    }

    /// Whether the part being read has data: a line, also an empty one,
    /// after the empty line that ends its headers.
    fn part_has_data(&self) -> bool {
        self.part.as_ref().is_some_and(|part| part.content.is_some())
    }

    /// Parses the body. Returns the line it did not handle and that may
    /// still be the final boundary ([`Self::complete`] looks): the last
    /// line when it has no line break, or a line of a part that was
    /// refused (`--b--` where the headers of a part are expected is
    /// refused as a header, and ends the body all the same).
    fn process(&mut self, cx: &mut dyn Context) -> &'b [u8] {
        let body = self.body;
        self.next_delimiter = find(body, &self.delimiter);
        let mut at = 0;
        loop {
            let Some((piece, full)) = next_piece(&body[at..]) else {
                return &body[at..];
            };
            let delimiter_inside_line = self.delimiter_inside_line(at, at + piece.len());
            match self.process_piece(cx, piece, at, full, delimiter_inside_line) {
                Ok(()) => {}
                Err(Refused::Boundary) => return b"",
                Err(Refused::PartLine) => return without_line_break(piece),
            }
            at += piece.len();
            self.at_line_start = piece.ends_with(b"\n");
            self.after_bare_lf = self.at_line_start && !piece.ends_with(b"\r\n");

            if self.is_complete && at < body.len() {
                self.flags.data_after = true;
                ms_dbg!(cx, 4, "Multipart: Ignoring data after last boundary ({}bytes left)", body.len() - at);
                return b"";
            }
        }
    }

    /// Whether `--` and the boundary start in the piece at `at..end`
    /// somewhere that is not the start of a line. Goes over the ones that
    /// start in the piece.
    ///
    /// One at the start of a line is for [`Self::boundary_line`] to
    /// judge, and the search goes on after it: one that overlaps it
    /// (the boundary `-` in its own final line, `-----`) is not looked
    /// for.
    fn delimiter_inside_line(&mut self, at: usize, end: usize) -> bool {
        let mut inside_line = false;
        while let Some(found) = self.next_delimiter.filter(|&found| found < end) {
            inside_line |= found > at || !self.at_line_start;
            self.next_delimiter = find_from(self.body, &self.delimiter, found + self.delimiter.len());
        }
        inside_line
    }

    /// Handles `piece`, which is at `at` in the body: a line, or `full`
    /// without the end of one. It is a boundary, or a header line or data
    /// of the part being read. `delimiter_inside_line`: `--` and the
    /// boundary start in it, not at the start of a line.
    fn process_piece(
        &mut self,
        cx: &mut dyn Context,
        piece: &[u8],
        at: usize,
        full: bool,
        delimiter_inside_line: bool,
    ) -> Result<(), Refused> {
        if self.at_line_start && self.boundary_line(cx, piece)? {
            return Ok(());
        }

        // A server that does not ask for a line break before a boundary
        // ends the part there, and reads what follows as another part.
        if delimiter_inside_line {
            self.unmatched_boundary_seen();
            self.flags.invalid_part = true;
            ms_dbg!(cx, 3, "Multipart: Invalid part (boundary inside a line).");
        }

        let Some(mut part) = self.part.take() else {
            self.flags.data_before = true;
            ms_dbg!(cx, 4, "Multipart: Ignoring data before first boundary.");
            return Ok(());
        };
        let handled = match self.part_state {
            PartState::Headers if full => {
                // part header lines must be shorter than
                // MULTIPART_BUF_SIZE bytes
                self.flags.invalid_part = true;
                let message = format!("Multipart: Part header line over {} bytes long", MULTIPART_BUF_SIZE);
                self.refuse(cx, 4, message, Refused::PartLine)
            }
            PartState::Headers => {
                let handled = self.process_part_header(cx, &mut part, piece, at);
                if handled.is_err() {
                    self.flags.invalid_part = true;
                }
                handled
            }
            PartState::Data => self.process_part_data(cx, &mut part, without_line_break(piece), at),
        };
        self.part = Some(part);
        handled
    }

    /// Looks at `line` as a boundary. RFC 2046 allows padding after any
    /// boundary, and here only the final one may have it: for a server that
    /// does not know of padding, the line of another one is data of the part
    /// before it, and what is read here as the content of a file, which no
    /// rule inspects, can be the value of a form field there. `Ok(true)`: it is one, and the part
    /// before it is finished. `Ok(false)`: it is not, or it must not be
    /// one here.
    fn boundary_line(&mut self, cx: &mut dyn Context, line: &[u8]) -> Result<bool, Refused> {
        // Do we have something that looks like a boundary? Any line that
        // starts with `--`, however short: `--` alone is one that is not
        // this body's.
        if !line.starts_with(b"--") {
            return Ok(false);
        }

        // Does it match our boundary?
        if !has_at(line, 2, &self.boundary) {
            return self.unmatched_boundary_line(cx, line);
        }

        if self.after_bare_lf {
            self.flags.lf_line = true;
        }
        if !self.part_has_data() && self.boundary_count > 0 {
            // string matches our boundary, but it's where part data should
            // begin
            self.flags.invalid_part = true;
            ms_dbg!(cx, 3, "Multipart: Invalid part (data contains boundary)");
            return Ok(false);
        }

        // Is this the final boundary?
        let mut end = 2 + self.boundary.len();
        let is_final = has_at(line, end, b"--");
        if is_final {
            end += 2;
            end += line[end..].iter().take_while(|c| is_padding(c)).count();
        }

        // Allow for CRLF and LF line endings.
        match &line[end..] {
            b"\n" => self.flags.lf_line = true,
            b"\r\n" => self.flags.crlf_line = true,
            _ => {
                let message = format!("Multipart: Invalid boundary: {}", String::from_utf8_lossy(line));
                return self.refuse(cx, 4, message, Refused::Boundary);
            }
        }

        self.flags.unmatched_boundary.boundary_follows();
        self.end_part(cx)?;
        if is_final {
            self.is_complete = true;
        } else {
            self.start_part();
        }
        self.boundary_count += 1;
        Ok(true)
    }

    /// A line that starts like a boundary but is not the boundary of this
    /// body: an error if it is the boundary in quotes or after whitespace.
    fn unmatched_boundary_line(&mut self, cx: &mut dyn Context, line: &[u8]) -> Result<bool, Refused> {
        // Check if an attempt to use quotes around the boundary was made.
        if self.flags.boundary_quoted && has_at(line, 2, b"\"") && has_at(line, 3, &self.boundary) {
            return self.refuse(cx, 4, "Multipart: Invalid boundary (quotes).", Refused::Boundary);
        }

        // Check the beginning of the boundary for whitespace.
        let blanks = line[2..].iter().take_while(|&&c| is_space(c)).count();
        if blanks > 0 && has_at(line, 2 + blanks, &self.boundary) {
            return self.refuse(cx, 4, "Multipart: Invalid boundary (whitespace).", Refused::Boundary);
        }

        self.unmatched_boundary_seen();
        Ok(false)
    }

    /// Records a line that looks like a boundary and is not this body's.
    fn unmatched_boundary_seen(&mut self) {
        let before_the_first = self.boundary_count == 0;
        self.flags.unmatched_boundary.line_seen(before_the_first);
    }

    /// The part after a boundary that is not the final one.
    fn start_part(&mut self) {
        self.part = Some(Part::default());
        self.part_state = PartState::Headers;
    }

    /// A boundary: the part being read, if there is one, is finished. Its
    /// header lines are reported, and its file is written.
    fn end_part(&mut self, cx: &mut dyn Context) -> Result<(), Refused> {
        let Some(mut part) = self.part.take() else {
            return Ok(());
        };

        let content = part.content();
        if matches!(part.kind, PartKind::Field) {
            self.no_files_length += content.len();
        }
        self.report_header_lines(cx, &part);

        match &mut part.kind {
            PartKind::Field | PartKind::File { tmp_file: None } => {}
            PartKind::File { tmp_file: Some(tmp) } => {
                if let Err(error) = tmp.store(&self.body[content.clone()]) {
                    let message = format!("Multipart: writing to \"{}\" failed: {}", tmp.path(), io_reason(&error));
                    // The part is kept, for its file to be deleted.
                    self.part = Some(part);
                    return self.refuse(cx, 1, message, Refused::Boundary);
                }
            }
        }

        // A part without a name: one whose headers did not end, before
        // the final boundary of a body that ends without a line break.
        if part.name().is_empty() {
            self.flags.invalid_part = true;
            ms_dbg!(
                cx,
                3,
                "Multipart: Skipping invalid part (part name missing): (offset {}, length {})",
                content.start,
                content.len()
            );
            return Ok(());
        }
        match &part.kind {
            PartKind::File { .. } => ms_dbg!(
                cx,
                9,
                "Multipart: Added file part to the list: name \"{}\" file name \"{}\" (offset {}, length {})",
                String::from_utf8_lossy(part.name()),
                String::from_utf8_lossy(part.filename.as_ref().map_or(&b""[..], |name| &name.value)),
                content.start,
                content.len()
            ),
            PartKind::Field => ms_dbg!(
                cx,
                9,
                "Multipart: Added part to the list: name \"{}\" (offset {}, length {})",
                String::from_utf8_lossy(part.name()),
                content.start,
                content.len()
            ),
        }
        self.parts.push(part);
        Ok(())
    }

    /// The end of the body: reports the flags and, unless the body is
    /// not whole, its parts. `seen_data`: there was a body to parse;
    /// `unhandled`: the line [`Self::process`] left.
    fn complete(&mut self, cx: &mut dyn Context, seen_data: bool, unhandled: &[u8]) {
        let mut not_whole = None;
        if seen_data && !self.is_complete {
            if self.boundary_count == 0 {
                not_whole = Some("Multipart: No boundaries found in payload.");
            } else {
                if self.at_line_start && self.is_final_boundary(unhandled) {
                    self.final_boundary_without_line_end(cx);
                }
                if !self.is_complete {
                    not_whole = Some("Multipart: Final boundary missing.");
                }
            }
        }

        self.report_flags(cx);
        match not_whole {
            Some(message) => self.fail_at_end(cx, message),
            None => self.fields_refused = !self.report_parts(cx),
        }
    }

    /// Adds the header lines of `part` to `MULTIPART_PART_HEADERS`, each
    /// under the name of the part.
    ///
    /// The body has the name once and the variable has it once for each
    /// line, so a long name and thousands of short lines make a variable
    /// many times the size of the body. The names are therefore counted
    /// as the body without its files is (`SecRequestBodyNoFilesLimit`),
    /// or against [`PART_HEADER_NAMES_LIMIT`] when the configuration has
    /// no such limit. From the line that goes over, no line is added,
    /// of this part and of the ones after it, and the body is in error.
    fn report_header_lines(&mut self, cx: &mut dyn Context, part: &Part) {
        let name = part.name();
        let (limit, counted) = match self.no_files_limit {
            Some(limit) => (limit, &mut self.no_files_length),
            None => (PART_HEADER_NAMES_LIMIT, &mut self.part_header_names_length),
        };
        for (at, line) in &part.header_lines {
            if *counted > limit {
                return;
            }
            *counted += name.len();
            if *counted > limit {
                let default = if self.no_files_limit.is_none() { "the default " } else { "" };
                self.part_header_names_over_limit = self.no_files_limit.is_none();
                ms_dbg!(
                    cx,
                    4,
                    "Multipart: MULTIPART_PART_HEADERS reached {}SecRequestBodyNoFilesLimit ({}), \
                     remaining part header lines are not stored.",
                    default,
                    limit
                );
                return;
            }
            cx.add(Entries::MultipartPartHeaders, name, line, at.clone());
            ms_dbg!(cx, 9, "Multipart: Added part header line:{}", String::from_utf8_lossy(line));
        }
    }

    /// Sets the `MULTIPART_*` variables, and logs a warning for each
    /// anomaly.
    fn report_flags(&self, cx: &mut dyn Context) {
        let flags = &self.flags;
        let report = |cx: &mut dyn Context, flag: Flag, on: bool, warning: &str| {
            cx.set(flag, bit(on));
            if on {
                ms_dbg!(cx, 4, "Multipart: Warning: {}", warning);
            }
        };

        cx.set(Flag::MultipartUnmatchedBoundary, flags.unmatched_boundary.value());
        report(cx, Flag::MultipartDataBefore, flags.data_before, "seen data before first boundary.");
        report(cx, Flag::MultipartDataAfter, flags.data_after, "seen data after last boundary.");
        report(cx, Flag::MultipartDuplicatePartHeader, flags.duplicate_part_header, "seen duplicate part header.");
        report(cx, Flag::MultipartBoundaryQuoted, flags.boundary_quoted, "boundary was quoted.");
        report(cx, Flag::MultipartBoundaryWhiteSpace, flags.boundary_whitespace, "boundary whitespace in C-T header.");
        report(cx, Flag::MultipartHeaderFolding, flags.header_folding, "header folding used.");

        cx.set(Flag::MultipartLfLine, bit(flags.lf_line));
        let mixed = flags.crlf_line && flags.lf_line;
        cx.set(Flag::MultipartCrlfLfLines, bit(mixed));
        if mixed {
            ms_dbg!(cx, 4, "Multipart: Warning: mixed line endings used (CRLF/LF).");
        } else if flags.lf_line {
            ms_dbg!(cx, 4, "Multipart: Warning: incorrect line endings used (LF).");
        }

        report(cx, Flag::MultipartMissingSemicolon, flags.missing_semicolon, "missing semicolon in C-T header.");
        report(cx, Flag::MultipartInvalidQuoting, flags.invalid_quoting, "invalid quoting used.");
        report(cx, Flag::MultipartInvalidPart, flags.invalid_part, "invalid part parsing.");
        report(cx, Flag::MultipartInvalidHeaderFolding, flags.invalid_header_folding, "invalid header folding used.");

        if flags.nested_multipart {
            ms_dbg!(cx, 4, "Multipart: Warning: nested multipart part not inspected.");
        }

        // `MULTIPART_FILE_LIMIT_EXCEEDED` is 1 for a body with more files
        // than `SecUploadFileLimit`, and not set for any other: the
        // regression suite of the original ModSecurity, which never set
        // it, reads `FL %{MULTIPART_FILE_LIMIT_EXCEEDED}` as `FL ` and
        // nothing.
        if flags.file_limit_exceeded {
            cx.set(Flag::MultipartFileLimitExceeded, b"1");
        }
        let strict = flags.error
            || flags.boundary_quoted
            || flags.boundary_whitespace
            || flags.data_before
            || flags.data_after
            || flags.duplicate_part_header
            || flags.header_folding
            || flags.lf_line
            || flags.missing_semicolon
            || flags.invalid_quoting
            || flags.invalid_part
            || flags.invalid_header_folding
            || flags.file_limit_exceeded;
        cx.set(Flag::MultipartStrictError, bit(strict));
    }

    /// Whether `line` is the final boundary, without a line break after
    /// it.
    fn is_final_boundary(&self, line: &[u8]) -> bool {
        let padding = line.iter().rev().take_while(|c| is_padding(c)).count();
        let line = &line[..line.len() - padding];
        line.strip_prefix(b"--").and_then(|line| line.strip_suffix(b"--")) == Some(&self.boundary[..])
    }

    /// The body ends with the final boundary and no line break: the line
    /// was not handled yet.
    fn final_boundary_without_line_end(&mut self, cx: &mut dyn Context) {
        if self.after_bare_lf {
            self.flags.lf_line = true;
        }
        if !self.part_has_data() && !self.flags.invalid_part {
            // it looks like the final boundary, but it's where part data
            // should begin
            self.flags.invalid_part = true;
            ms_dbg!(cx, 3, "Multipart: Invalid part (data contains final boundary)");
        }

        self.flags.unmatched_boundary.boundary_follows();
        // A file that cannot be written leaves the body not whole.
        self.is_complete = self.end_part(cx).is_ok();
    }

    /// Adds the parts to the variables: form fields to the arguments,
    /// files to the `FILES*` ones. `false` when a form field was not
    /// taken; the ones after it are still given, each to be refused or
    /// not.
    fn report_parts(&self, cx: &mut dyn Context) -> bool {
        let mut every_field_taken = true;
        let mut files_combined_size: usize = 0;
        for part in &self.parts {
            let Some(part_name) = &part.name else { continue };
            let name = &part_name.value;
            let content = part.content();
            // A file has a `filename`: that is what makes it one.
            let (PartKind::File { tmp_file }, Some(file_name)) = (&part.kind, &part.filename) else {
                every_field_taken &= cx.add_field(name, &self.body[content.clone()], part_name.at, content.start);
                continue;
            };

            // Under the name of the part, as the other `FILES*` variables
            // are: `FILES_TMPNAMES:avatar` is the file of the field
            // `avatar`.
            if let Some(tmp) = tmp_file {
                cx.add(Entries::FilesTmpNames, name, tmp.path().as_bytes(), file_name.origin());
            }
            for file_name in part.file_names() {
                cx.add(Entries::Files, name, &file_name.value, file_name.origin());
            }
            cx.add(Entries::FilesNames, name, name, part_name.origin());
            cx.add(Entries::FilesSizes, name, content.len().to_string().as_bytes(), content.clone());

            // The content of the file, when it was written to disk.
            let saved = if tmp_file.is_some() { &self.body[content.clone()] } else { &b""[..] };
            cx.add(Entries::FilesTmpContent, name, saved, content.start..content.start + saved.len());

            files_combined_size += content.len();
            cx.set_files_combined_size(files_combined_size, content);
        }
        every_field_taken
    }

    /// Hands over what the parsing gave. The temporary files of the parts
    /// are kept with `SecUploadKeepFiles On` and deleted otherwise, when
    /// the transaction is done with them; the file of a part that was
    /// never finished is always deleted.
    fn finish(self, cx: &dyn Context) -> Parsed {
        let keep_files = self.uploads.keep_files;
        ms_dbg!(
            cx,
            4,
            "Multipart: Cleanup started (keep files set to {})",
            match keep_files {
                Some(true) => "True",
                Some(false) => "False",
                None => "Not set",
            }
        );

        let mut no_files_length = self.no_files_length;
        let mut tmp_files = Vec::new();
        let finished = self.parts.into_iter().map(|part| (part, true));
        // The part being read when the body ended (a body cut short).
        let unfinished = self.part.into_iter().map(|part| (part, false));
        for (part, finished) in finished.chain(unfinished) {
            let content = part.content();
            match part.kind {
                PartKind::Field if !finished => no_files_length += content.len(),
                PartKind::File { tmp_file: Some(mut tmp) } => {
                    if finished && keep_files == Some(true) {
                        tmp.keep();
                    } else {
                        // The file stays on disk until the transaction is
                        // complete.
                        ms_dbg!(cx, 9, "Multipart: Marking temporary file for deletion: {}", tmp.path());
                    }
                    tmp_files.push(tmp);
                }
                _ => {}
            }
        }
        Parsed {
            error: self.error,
            no_files_length,
            tmp_files,
            file_names_differ: self.file_names_differ,
            fields_refused: self.fields_refused,
            part_header_names_over_limit: self.part_header_names_over_limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use modsecurity_types::DebugSink;

    /// A context that keeps the values of `FILES_COMBINED_SIZE`.
    #[derive(Default)]
    struct Sizes(Vec<usize>);

    impl DebugSink for Sizes {
        fn debug_enabled(&self, _level: u8) -> bool {
            false
        }
        fn debug(&self, _level: u8, _message: &str) {}
    }

    impl Context for Sizes {
        fn set(&mut self, _flag: Flag, _value: &[u8]) {}
        fn add(&mut self, _entries: Entries, _key: &[u8], _value: &[u8], _at: Range<usize>) {}
        fn add_field(&mut self, _name: &[u8], _value: &[u8], _name_at: usize, _value_at: usize) -> bool {
            true
        }
        fn set_files_combined_size(&mut self, size: usize, _at: Range<usize>) {
            self.0.push(size);
        }
        fn upload_file_prefix(&self) -> String {
            String::new()
        }
    }

    /// `FILES_COMBINED_SIZE` is the sum of the sizes, however large. (It
    /// was kept in a 32 bit integer: two files of 2 GB gave a negative
    /// total, as in C++.)
    #[test]
    fn combined_size_of_large_files() {
        let mut parser = Parser::new(Settings::default(), b"");
        for name in [&b"a"[..], b"b"] {
            let mut part = Part::default();
            part.name = Some(Located { value: name.to_vec(), at: 0 });
            part.filename = Some(Located { value: b"f".to_vec(), at: 0 });
            part.kind = PartKind::File { tmp_file: None };
            part.content = Some(1..2_000_000_001);
            parser.parts.push(part);
        }
        let mut cx = Sizes::default();
        assert!(parser.report_parts(&mut cx));
        assert_eq!(cx.0, [2_000_000_000, 4_000_000_000]);
    }
}
