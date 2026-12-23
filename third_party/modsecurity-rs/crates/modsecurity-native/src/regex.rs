//! PCRE2 regular expressions, used by `@rx`, `@rxGlobal`, regular
//! expression variable keys (`ARGS:/^id/`) and other parts of the engine.
//!
//! The PCRE2 C library is used directly through `pcre2-sys` so that the
//! engine chooses the compile options, decides when the JIT is used, sets
//! the match limit and sees PCRE2's error codes (a match limit hit is told
//! apart from other errors). All `unsafe` code of the regex layer is
//! confined to this module.

use pcre2_sys::*;
use std::borrow::Cow;
use std::cell::RefCell;
use std::num::NonZeroU32;
use std::ptr::{self, NonNull};

/// Why a search failed (neither a match nor a mismatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchError {
    /// It hit the match limit (`SecPcreMatchLimit`).
    MatchLimit,
    /// Any other PCRE2 error.
    Other,
}

/// A pattern PCRE2 does not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    /// The pattern, as text (invalid UTF-8 replaced).
    pub pattern: String,
}

/// Whether a pattern ignores case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Sensitive,
    Insensitive,
}

/// Where `^` and `$` match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lines {
    /// At line breaks too (`PCRE2_MULTILINE`).
    Multi,
    /// `^` at the start and `$` at the very end only
    /// (`PCRE2_DOLLAR_ENDONLY`).
    EndOnly,
}

/// A capture group of a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capture {
    /// E.g. 0 = full match; 6 = capture group 6.
    pub group: usize,
    /// Offset of the match within the analyzed string.
    pub offset: usize,
    pub length: usize,
}

impl Capture {
    pub fn new(group: usize, offset: usize, length: usize) -> Self {
        Capture { group, offset, length }
    }
}

/// Whether the PCRE2 build treats CRLF as a newline sequence.
pub fn crlf_is_newline() -> bool {
    let mut newline: u32 = 0;
    // SAFETY: PCRE2_CONFIG_NEWLINE writes a single uint32_t into `where`.
    unsafe {
        pcre2_config_8(PCRE2_CONFIG_NEWLINE, &mut newline as *mut u32 as *mut _);
    }
    newline == PCRE2_NEWLINE_ANY || newline == PCRE2_NEWLINE_CRLF || newline == PCRE2_NEWLINE_ANYCRLF
}

/// How far past the end of a subject PCRE2 may read. Its JIT code tests the
/// byte at the end before comparing lengths (and scans in vector blocks),
/// which a C caller with NUL terminated subjects never notices. A Rust
/// slice has no byte after its end. The value read is never used (tested
/// in `tests/guard_page.rs`).
const READ_AHEAD: usize = 64;

/// A page size every real one is a multiple of.
const PAGE: usize = 4096;

/// The subject PCRE2 gets for an empty one: an empty slice may carry a
/// dangling (non-null, unreadable) pointer.
static EMPTY: [u8; READ_AHEAD] = [0; READ_AHEAD];

/// A subject PCRE2 can read up to `READ_AHEAD` bytes past: the bytes
/// themselves when that much of their page follows them (reads within a
/// mapped page cannot fault), a padded copy otherwise (about one subject
/// in 64). Build it once for all the matches against the same bytes.
pub struct Subject<'a> {
    bytes: Cow<'a, [u8]>,
    len: usize,
}

impl<'a> Subject<'a> {
    pub fn new(s: &'a [u8]) -> Self {
        if s.is_empty() {
            return Subject { bytes: Cow::Borrowed(&EMPTY), len: 0 };
        }
        let end = s.as_ptr() as usize + s.len();
        let room = (PAGE - end % PAGE) % PAGE;
        if room >= READ_AHEAD {
            return Subject { bytes: Cow::Borrowed(s), len: s.len() };
        }
        let mut padded = Vec::with_capacity(s.len() + READ_AHEAD);
        padded.extend_from_slice(s);
        padded.resize(s.len() + READ_AHEAD, 0);
        Subject { bytes: Cow::Owned(padded), len: s.len() }
    }

    fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }
}

/// RAII owner of a `pcre2_match_data`.
struct MatchData(*mut pcre2_match_data_8);

impl MatchData {
    fn new(code: *const pcre2_code_8) -> Self {
        // SAFETY: `code` is a valid compiled pattern; a null general
        // context selects malloc.
        MatchData(unsafe { pcre2_match_data_create_from_pattern_8(code, ptr::null_mut()) })
    }
    /// Match data with room for `pairs` (start, end) pairs, usable with any
    /// pattern that has fewer than `pairs` capture groups.
    fn with_pairs(pairs: u32) -> Self {
        // SAFETY: a null general context selects malloc.
        MatchData(unsafe { pcre2_match_data_create_8(pairs, ptr::null_mut()) })
    }
    fn ovector(&self) -> *const usize {
        // SAFETY: self.0 is a live match data block.
        unsafe { pcre2_get_ovector_pointer_8(self.0) }
    }
}

impl Drop for MatchData {
    fn drop(&mut self) {
        // SAFETY: allocated by pcre2_match_data_create_8 or
        // pcre2_match_data_create_from_pattern_8 (or null, which
        // pcre2_match_data_free_8 ignores) and freed exactly once.
        unsafe { pcre2_match_data_free_8(self.0) }
    }
}

/// RAII owner of a `pcre2_match_context`.
struct MatchContext(*mut pcre2_match_context_8);

impl MatchContext {
    fn new(match_limit: Option<NonZeroU32>) -> Self {
        // SAFETY: a null general context selects the default allocator.
        let ctx = unsafe { pcre2_match_context_create_8(ptr::null_mut()) };
        if let Some(limit) = match_limit
            && !ctx.is_null()
        {
            // SAFETY: ctx is a valid match context.
            unsafe { pcre2_set_match_limit_8(ctx, limit.get()) };
        }
        MatchContext(ctx)
    }
}

impl Drop for MatchContext {
    fn drop(&mut self) {
        // SAFETY: allocated by pcre2_match_context_create_8 (or null, which
        // pcre2_match_context_free_8 ignores) and freed once.
        unsafe { pcre2_match_context_free_8(self.0) }
    }
}

/// Per-thread match data and match context, reused by every match on the
/// thread (instead of creating and freeing both for each match). The match
/// data grows to the largest pattern seen; PCRE2 also keeps its interpreter
/// frames in it between matches.
struct Scratch {
    md: MatchData,
    pairs: u32,
    ctx: MatchContext,
    /// The match limit set on `ctx` (`None`: none yet): set again only
    /// when it changes, not for every search.
    limit: Option<NonZeroU32>,
}

/// Initial size of the per-thread match data, in (start, end) pairs.
const MIN_PAIRS: u32 = 16;

thread_local! {
    static SCRATCH: RefCell<Option<Scratch>> = const { RefCell::new(None) };
}

/// A compiled PCRE2 pattern.
pub struct Regex {
    pattern: String,
    pc: NonNull<pcre2_code_8>,
    /// Whether PCRE2 compiled JIT code for it.
    jit: bool,
    /// Capture groups + 1: the ovector pairs a match can fill.
    pairs: u32,
    /// The fewest bytes a match has (`PCRE2_INFO_MINLENGTH`; 0 when PCRE2
    /// worked out none).
    min_length: usize,
    /// Whether the subject is read as UTF-8 (the pattern starts with
    /// `(*UTF)`).
    utf: bool,
}

// SAFETY: a compiled pcre2_code (including its JIT code) is immutable after
// compilation and PCRE2 documents it as safe to share between threads; all
// per-match state (match data, contexts) is per call or per thread.
unsafe impl Send for Regex {}
// SAFETY: as for Send: matching only reads the compiled pattern, and each
// match gets its own match data.
unsafe impl Sync for Regex {}

impl std::fmt::Debug for Regex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Regex").field("pattern", &self.pattern).finish()
    }
}

impl Drop for Regex {
    fn drop(&mut self) {
        // SAFETY: compiled by pcre2_compile_8 and freed once.
        unsafe { pcre2_code_free_8(self.pc.as_ptr()) }
    }
}

impl Regex {
    /// The pattern as written, as text (`.*` for an empty one).
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Compiles `pattern` (`.*` when empty); `.` always matches newlines.
    pub fn compile(pattern: &[u8], case: Case, lines: Lines) -> Result<Regex, CompileError> {
        let pattern: Vec<u8> = if pattern.is_empty() { b".*".to_vec() } else { pattern.to_vec() };
        let mut options = PCRE2_DOTALL
            | match lines {
                Lines::Multi => PCRE2_MULTILINE,
                Lines::EndOnly => PCRE2_DOLLAR_ENDONLY,
            };
        if case == Case::Insensitive {
            options |= PCRE2_CASELESS;
        }
        let mut errornumber: i32 = 0;
        let mut erroroffset: usize = 0;
        // SAFETY: pattern points to `pattern.len()` readable bytes;
        // out-params are valid; a null compile context selects defaults.
        let pc = unsafe {
            pcre2_compile_8(
                pattern.as_ptr(),
                pattern.len(),
                options,
                &mut errornumber,
                &mut erroroffset,
                ptr::null_mut(),
            )
        };
        let pattern = String::from_utf8_lossy(&pattern).into_owned();
        let Some(pc) = NonNull::new(pc) else {
            return Err(CompileError { pattern });
        };
        // SAFETY: pc is a valid compiled pattern.
        let jit = unsafe { pcre2_jit_compile_8(pc.as_ptr(), PCRE2_JIT_COMPLETE) } == 0;
        let mut captures: u32 = 0;
        // SAFETY: pc is valid; PCRE2_INFO_CAPTURECOUNT writes a uint32_t.
        unsafe { pcre2_pattern_info_8(pc.as_ptr(), PCRE2_INFO_CAPTURECOUNT, &mut captures as *mut u32 as *mut _) };
        let mut min_length: u32 = 0;
        // SAFETY: pc is valid; PCRE2_INFO_MINLENGTH writes a uint32_t.
        unsafe { pcre2_pattern_info_8(pc.as_ptr(), PCRE2_INFO_MINLENGTH, &mut min_length as *mut u32 as *mut _) };
        let mut all_options: u32 = 0;
        // SAFETY: pc is valid; PCRE2_INFO_ALLOPTIONS writes a uint32_t.
        unsafe { pcre2_pattern_info_8(pc.as_ptr(), PCRE2_INFO_ALLOPTIONS, &mut all_options as *mut u32 as *mut _) };
        let utf = all_options & PCRE2_UTF != 0;
        Ok(Regex { pattern, pc, jit, pairs: captures + 1, min_length: min_length as usize, utf })
    }

    /// Whether the subject is read as UTF-8: a search then starts at the
    /// first byte of a character.
    pub fn is_utf(&self) -> bool {
        self.utf
    }

    /// Compiles `pattern`, case sensitive, in multi-line mode.
    pub fn new(pattern: &str) -> Result<Regex, CompileError> {
        Self::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi)
    }

    /// Whether no match can be found in `length` bytes of subject: fewer
    /// than every match of the pattern has. PCRE2 answers the same when
    /// it is called; this saves the call.
    fn too_short(&self, length: usize) -> bool {
        length < self.min_length
    }

    /// Runs one match attempt, JIT first and interpreter on JIT stack
    /// exhaustion (or when JIT is unavailable). `offset` is within the
    /// subject or at its end: the JIT code does not check it.
    fn exec(
        &self,
        s: &Subject<'_>,
        offset: usize,
        options: u32,
        md: &MatchData,
        ctx: *mut pcre2_match_context_8,
    ) -> i32 {
        let mut rc = 0;
        let pc = self.pc.as_ptr();
        if self.jit {
            // SAFETY: pc is a valid compiled pattern, `s` is readable for
            // its length and READ_AHEAD bytes more, `offset` is not past
            // its length (the callers pass 0 or check it), md has room for
            // all of this pattern's groups.
            rc = unsafe { pcre2_jit_match_8(pc, s.as_ptr(), s.len, offset, options, md.0, ctx) };
        }
        if !self.jit || rc == PCRE2_ERROR_JIT_STACKLIMIT {
            // SAFETY: as above.
            rc = unsafe { pcre2_match_8(pc, s.as_ptr(), s.len, offset, options | PCRE2_NO_JIT, md.0, ctx) };
        }
        rc
    }

    /// Runs `f` with match data large enough for this pattern and the match
    /// context for `match_limit` (null, i.e. PCRE2's defaults, for none). Uses
    /// the per-thread [`Scratch`]; falls back to fresh ones, freed after the
    /// call, if it is unavailable.
    fn with_match_data<R>(
        &self,
        match_limit: Option<NonZeroU32>,
        f: impl FnOnce(&MatchData, *mut pcre2_match_context_8) -> R,
    ) -> R {
        let mut f = Some(f);
        let r = SCRATCH
            .try_with(|cell| {
                let mut slot = cell.try_borrow_mut().ok()?;
                if slot.as_ref().is_none_or(|sc| sc.pairs < self.pairs) {
                    let pairs = self.pairs.max(MIN_PAIRS);
                    let md = MatchData::with_pairs(pairs);
                    if md.0.is_null() {
                        return None;
                    }
                    let (ctx, limit) =
                        slot.take().map_or_else(|| (MatchContext::new(None), None), |sc| (sc.ctx, sc.limit));
                    *slot = Some(Scratch { md, pairs, ctx, limit });
                }
                let sc = slot.as_mut()?;
                let ctx = if let Some(limit) = match_limit
                    && !sc.ctx.0.is_null()
                {
                    if sc.limit != match_limit {
                        // SAFETY: ctx is a valid match context.
                        unsafe { pcre2_set_match_limit_8(sc.ctx.0, limit.get()) };
                        sc.limit = match_limit;
                    }
                    sc.ctx.0
                } else {
                    ptr::null_mut()
                };
                Some((f.take()?)(&sc.md, ctx))
            })
            .ok()
            .flatten();
        match r {
            Some(r) => r,
            None => {
                let md = MatchData::new(self.pc.as_ptr());
                let ctx = MatchContext::new(match_limit);
                (f.take().expect("not called"))(&md, ctx.0)
            }
        }
    }

    /// Where group `i` of the last match starts and ends. A group that did
    /// not take part ends past every subject (`PCRE2_UNSET`). `\K` in a
    /// lookaround can make a match start after its end (through a
    /// subroutine call up to PCRE2 10.46): it is then empty, where it ends.
    fn bounds(md: &MatchData, i: usize) -> (usize, usize) {
        // SAFETY: the ovector holds at least `rc` pairs for a successful
        // match and callers only read pairs below `rc`.
        let (start, end) = unsafe {
            let ov = md.ovector();
            (*ov.add(2 * i), *ov.add(2 * i + 1))
        };
        (start.min(end), end)
    }

    /// Appends the groups of the first match in `s` to `captures` (group 0
    /// is the whole match), with `match_limit` (`None` for PCRE2's default).
    pub fn search_one_match(
        &self,
        s: &[u8],
        captures: &mut Vec<Capture>,
        match_limit: Option<NonZeroU32>,
    ) -> Result<(), MatchError> {
        self.captures_at(&Subject::new(s), 0, captures, match_limit)
    }

    /// Appends the groups of the first match that starts at or after
    /// `offset` to `captures` (none when there is no match). (It takes a
    /// [`Subject`] because callers try many offsets of one.)
    pub fn captures_at(
        &self,
        s: &Subject<'_>,
        offset: usize,
        captures: &mut Vec<Capture>,
        match_limit: Option<NonZeroU32>,
    ) -> Result<(), MatchError> {
        // An offset past the subject has no match: the JIT code does not
        // check it, and would read from there.
        if offset > s.len || self.too_short(s.len - offset) {
            return Ok(());
        }
        self.with_match_data(match_limit, |md, ctx| {
            let rc = self.exec(s, offset, 0, md, ctx);
            for i in 0..rc.max(0) as usize {
                let (start, end) = Self::bounds(md, i);
                if end <= s.len {
                    captures.push(Capture::new(i, start, end - start));
                }
            }
            Self::to_result(rc)
        })
    }

    /// Appends the groups of every match in `s` to `captures`, numbered
    /// across matches, with `match_limit` (`None` for PCRE2's default). After an
    /// empty match the search moves on by one character (two over a CRLF
    /// when it is a newline).
    pub fn search_global(
        &self,
        s: &[u8],
        captures: &mut Vec<Capture>,
        match_limit: Option<NonZeroU32>,
    ) -> Result<(), MatchError> {
        if self.too_short(s.len()) {
            return Ok(());
        }
        self.with_match_data(match_limit, |md, ctx| self.search_global_with(s, captures, md, ctx))
    }

    fn search_global_with(
        &self,
        s: &[u8],
        captures: &mut Vec<Capture>,
        md: &MatchData,
        ctx: *mut pcre2_match_context_8,
    ) -> Result<(), MatchError> {
        let subject = Subject::new(s);
        // After an empty match the search is tried again where it is, for a
        // match that is not empty; then it moves one character on. Every
        // round moves `start_offset` forward or turns that retry on, and
        // the retry is not repeated at one offset: the search ends.
        let mut retry_for_non_empty = false;
        let mut previous = None;
        let mut start_offset = 0usize;
        while start_offset <= s.len() {
            let options = if retry_for_non_empty { PCRE2_NOTEMPTY_ATSTART | PCRE2_ANCHORED } else { 0 };
            // pcre2_match, not `exec`: PCRE2 still uses the JIT code itself
            // unless the options require the interpreter.
            // SAFETY: as in `exec`.
            let rc =
                unsafe { pcre2_match_8(self.pc.as_ptr(), subject.as_ptr(), s.len(), start_offset, options, md.0, ctx) };
            Self::to_result(rc)?;
            let one_character_on = if rc > 0 {
                let (start, end) = Self::bounds(md, 0);
                // `\K` can also give the match before this one again, from
                // a later offset: a match is reported once.
                if previous != Some((start, end)) {
                    let first_group = captures.len();
                    for i in 0..rc as usize {
                        let (start, end) = Self::bounds(md, i);
                        if end <= s.len() {
                            captures.push(Capture::new(first_group + i, start, end - start));
                        }
                    }
                    previous = Some((start, end));
                }
                if end > start && end > start_offset {
                    start_offset = end;
                    retry_for_non_empty = false;
                    false
                } else if end > start {
                    // `\K` in a lookbehind: a match that ends at or before
                    // where the search started.
                    true
                } else {
                    // An empty match: where the search started, or further
                    // on (the search is not anchored).
                    let at = start.max(start_offset);
                    if retry_for_non_empty && at == start_offset {
                        true
                    } else if at >= s.len() {
                        break;
                    } else {
                        start_offset = at;
                        retry_for_non_empty = true;
                        false
                    }
                }
            } else if retry_for_non_empty {
                true
            } else {
                break;
            };
            if one_character_on {
                start_offset += 1;
                if crlf_is_newline()
                    && start_offset < s.len()
                    && s[start_offset - 1] == b'\r'
                    && s[start_offset] == b'\n'
                {
                    start_offset += 1;
                }
                retry_for_non_empty = false;
            }
        }
        Ok(())
    }

    /// Whether `s` matches (a failed search does not).
    pub fn is_match(&self, s: &[u8]) -> bool {
        if self.too_short(s.len()) {
            return false;
        }
        let subject = Subject::new(s);
        self.with_match_data(None, |md, _| self.exec(&subject, 0, 0, md, ptr::null_mut()) > 0)
    }

    fn to_result(rc: i32) -> Result<(), MatchError> {
        if rc > 0 || rc == PCRE2_ERROR_NOMATCH {
            Ok(())
        } else if rc == PCRE2_ERROR_MATCHLIMIT {
            Err(MatchError::MatchLimit)
        } else {
            Err(MatchError::Other)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What every kind of search of a pattern finds in a subject.
    #[derive(Debug, PartialEq)]
    struct Found {
        one: Vec<Capture>,
        all: Vec<Capture>,
        at_each_offset: Vec<Option<(usize, usize)>>,
        is_match: bool,
    }

    /// The bounds of the first match starting at or after `offset`.
    fn find_at(re: &Regex, s: &Subject<'_>, offset: usize) -> Result<Option<(usize, usize)>, MatchError> {
        let mut captures = Vec::new();
        re.captures_at(s, offset, &mut captures, None)?;
        Ok(captures.first().map(|whole| (whole.offset, whole.offset + whole.length)))
    }

    fn searches(re: &Regex, s: &[u8]) -> Found {
        let (mut one, mut all) = (Vec::new(), Vec::new());
        re.search_one_match(s, &mut one, None).unwrap();
        re.search_global(s, &mut all, None).unwrap();
        let subject = Subject::new(s);
        let at_each_offset = (0..=s.len()).map(|offset| find_at(re, &subject, offset).unwrap()).collect();
        Found { one, all, at_each_offset, is_match: re.is_match(s) }
    }

    /// A subject shorter than every match of a pattern is not searched.
    /// The answers are those of PCRE2: compared, for patterns whose
    /// shortest match is not plain to see, with the same pattern made to
    /// search every subject.
    #[test]
    fn a_subject_too_short_to_match_is_not_searched() {
        let patterns = [
            "abc",
            "(?i)select.+from",
            "^\\d{3}-\\d{2}$",
            "a|bcd",
            "(?:ab)+c?",
            "(?<=ab)cd",
            "ab\\Kcd",
            "\\bword\\b",
            "x*",
            "(a)(b)?(c)",
            "[0-9]\\s*'\\s*[0-9]",
            "(?=abc)a",
            "a{2,4}b",
            "(?s).{5}",
            "(?:(?:a)|(?:bb)){2}",
            "\\x41\\x42",
            "^$",
            "(?i)<script[^>]*>",
            "a(?!b)c?",
            "(foo|ba)r\\1",
        ];
        let pieces: [&[u8]; 16] = [
            b"a",
            b"b",
            b"c",
            b"d",
            b"ab",
            b"cd",
            b"abc",
            b"1",
            b"'",
            b" ",
            b"word",
            b"A",
            b"<script>",
            b"foo",
            b"r",
            b"\n",
        ];
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let (mut skipped, mut matched) = (0, 0);
        for pattern in patterns {
            let re = Regex::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi).unwrap();
            let mut searching = Regex::compile(pattern.as_bytes(), Case::Sensitive, Lines::Multi).unwrap();
            searching.min_length = 0;
            for _ in 0..2000 {
                let mut subject = Vec::new();
                for _ in 0..rng.random_range(0..5) {
                    subject.extend_from_slice(pieces[rng.random_range(0..pieces.len())]);
                }
                let found = searches(&re, &subject);
                assert_eq!(found, searches(&searching, &subject), "{pattern:?} in {subject:?}");
                skipped += usize::from(re.too_short(subject.len()));
                matched += usize::from(found.is_match);
            }
        }
        assert!(skipped > 5000 && matched > 2000, "{skipped} skipped, {matched} matched");
        // What PCRE2 worked out for some of them.
        let min = |p: &str| Regex::new(p).unwrap().min_length;
        assert_eq!((min("abc"), min("a|bcd"), min("x*"), min("(?<=ab)cd"), min("(?s).{5}")), (3, 1, 0, 2, 5));
    }

    #[test]
    fn basic_search() {
        let r = Regex::new("b+").unwrap();
        assert!(r.is_match(b"abbbc"));
        assert!(!r.is_match(b"ac"));
    }

    #[test]
    fn captures_and_global() {
        let r = Regex::new("(a)(b)?").unwrap();
        let mut c = Vec::new();
        assert_eq!(r.search_one_match(b"xab", &mut c, None), Ok(()));
        assert_eq!(c.len(), 3);
        let mut g = Vec::new();
        assert_eq!(r.search_global(b"aab", &mut g, None), Ok(()));
        assert_eq!(g[0].offset, 0);
    }

    /// An offset past the subject has no match, for a pattern that matches
    /// nothing too. (It was given to the JIT code, which does not check it.)
    #[test]
    fn find_at_an_offset_past_the_subject() {
        let subject = Subject::new(b"ab");
        for pattern in ["x*", "$", "b"] {
            let re = Regex::new(pattern).unwrap();
            assert_eq!(find_at(&re, &subject, 3), Ok(None), "{pattern}");
            assert_eq!(find_at(&re, &subject, usize::MAX), Ok(None), "{pattern}");
        }
        assert_eq!(find_at(&Regex::new("x*").unwrap(), &subject, 2), Ok(Some((2, 2))));
        assert!(Regex::new("(*UTF)x").unwrap().is_utf() && !Regex::new(r"\(*UTF").unwrap().is_utf());
    }

    /// Every match is found once, an empty one too, and the search goes on
    /// after it. (An empty match further on than where the search started
    /// was found again from every offset before it: `$` on a subject of n
    /// bytes was n searches of the whole subject and n matches.)
    #[test]
    fn global_matches_once() {
        let all = |pattern: &str, subject: &[u8]| {
            let mut found = Vec::new();
            Regex::new(pattern).unwrap().search_global(subject, &mut found, None).unwrap();
            found.iter().map(|capture| (capture.offset, capture.length)).collect::<Vec<_>>()
        };
        assert_eq!(all("(?=b)", b"aab"), [(2, 0)]);
        assert_eq!(all("$", b"abc"), [(3, 0)]);
        assert_eq!(all(r"\s*$", b"ab  "), [(2, 2), (4, 0)]);
        assert_eq!(all("b*", b"aab"), [(0, 0), (1, 0), (2, 1), (3, 0)]);
        assert_eq!(all(r"\b", b"ab cd"), [(0, 0), (2, 0), (3, 0), (5, 0)]);
        assert_eq!(all("(?m)^", b"a\nb\n"), [(0, 0), (2, 0)]);
        assert_eq!(all("x*", b""), [(0, 0)]);
        assert_eq!(all("(a)|$", b"ba"), [(1, 1), (1, 1), (2, 0)]);
        // `\\K`: a match that is empty after it, one that ends where the
        // search started, and one that starts after its end. (The first
        // never ended; the other two went round without end.)
        assert_eq!(all(r"id=\K\d*", b"/?id="), [(5, 0)]);
        assert_eq!(all(r"(?=x)|xab\K", b"xab"), [(0, 0), (3, 0)]);
        assert!(all(r"(?<=(?&k))(?(DEFINE)(?<k>\Ka))", b"aaa").len() <= 8);
        // The first match of such a pattern is an empty one.
        let mut one = Vec::new();
        Regex::new(r"(?=(?1))a|(ab\K)").unwrap().search_one_match(b"abc", &mut one, None).unwrap();
        assert!(one.first().is_none_or(|whole| whole.length == 0), "{one:?}");
        let start = std::time::Instant::now();
        assert_eq!(all("$", &vec![b'a'; 1 << 20]), [(1 << 20, 0)]);
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    }

    /// A NUL byte in a pattern is a byte to match: the pattern is compiled
    /// with its length, not up to its first NUL.
    #[test]
    fn nul_byte_in_a_pattern() {
        let r = Regex::new("a\0b").unwrap();
        assert!(r.is_match(b"xa\0bx"));
        assert!(!r.is_match(b"a"));
    }

    #[test]
    fn empty_subject() {
        assert!(Regex::new("^$").unwrap().is_match(b""));
        assert!(!Regex::new("a").unwrap().is_match(&Vec::new()));
        let mut c = Vec::new();
        assert_eq!(Regex::new("x*").unwrap().search_global(b"", &mut c, None), Ok(()));
    }

    /// The per-thread match data grows for patterns with more groups than
    /// it has room for, and a match limit does not stick to later matches.
    #[test]
    fn shared_match_data() {
        let small = Regex::new("(a)").unwrap();
        let mut c = Vec::new();
        assert_eq!(small.search_one_match(b"a", &mut c, None), Ok(()));
        assert_eq!(c.len(), 2);

        let pattern: String = (0..40).map(|_| "(x)").collect();
        let big = Regex::new(&pattern).unwrap();
        let subject = vec![b'x'; 40];
        let mut c = Vec::new();
        assert_eq!(big.search_one_match(&subject, &mut c, None), Ok(()));
        assert_eq!(c.len(), 41);
        assert_eq!(c[40], Capture::new(40, 39, 1));

        let slow = Regex::new("(a+)+$").unwrap();
        let input = [&[b'a'; 30][..], b"b"].concat();
        assert_eq!(slow.search_one_match(&input, &mut Vec::new(), NonZeroU32::new(10)), Err(MatchError::MatchLimit));
        assert_eq!(small.search_one_match(b"a", &mut Vec::new(), None), Ok(()));
    }

    #[test]
    fn invalid_pattern() {
        assert_eq!(Regex::new("(").unwrap_err().pattern, "(");
        assert_eq!(Regex::compile(b"(", Case::Insensitive, Lines::EndOnly).unwrap_err().pattern, "(");
    }

    #[test]
    fn options() {
        let compile = |p: &str, case, lines| Regex::compile(p.as_bytes(), case, lines).unwrap();
        assert!(compile("^b$", Case::Sensitive, Lines::Multi).is_match(b"a\nb\nc"));
        assert!(!compile("^b$", Case::Sensitive, Lines::EndOnly).is_match(b"a\nb\nc"));
        assert!(!compile("a$", Case::Sensitive, Lines::EndOnly).is_match(b"a\n"));
        assert!(compile("A", Case::Insensitive, Lines::Multi).is_match(b"a"));
        assert!(!compile("A", Case::Sensitive, Lines::Multi).is_match(b"a"));
        // `.` matches newlines; an empty pattern is `.*`.
        assert!(compile("a.b", Case::Sensitive, Lines::Multi).is_match(b"a\nb"));
        assert_eq!(compile("", Case::Sensitive, Lines::Multi).pattern(), ".*");
    }
}
