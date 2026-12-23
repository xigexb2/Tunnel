//! The candidates of the operators that verify a number (`@verifyCC`,
//! `@verifySSN`, `@verifyCPF`, `@verifySVNR`): the parts of a value that
//! their regular expression matches, each of which may or may not be a
//! valid number.

use std::num::NonZeroU32;

use crate::Param;
use modsecurity_native::regex::{Case, Lines, MatchError, Regex, Subject};

/// Which parts of a match are candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parts {
    /// The match (`@verifyCC`).
    Match,
    /// The match and its capture groups, the last group first. The unit
    /// tests of libmodsecurity expect the number in a group to be the one
    /// found (`x([0-9]{11})` on `x01081751460` finds `01081751460`).
    MatchAndGroups,
}

/// The regular expression of a parameter, and how its candidates are
/// looked for in a value.
#[derive(Debug)]
pub(crate) struct Candidates {
    re: Regex,
    parts: Parts,
    /// After a candidate that is not accepted, the next search starts one
    /// byte after where the last one started, and not after the start of
    /// the candidate: the expression has `\K` (the match starts after
    /// where it was tried), `\G` or a backtracking verb.
    every_start: bool,
    /// A search without a match does not end the scan: the expression has
    /// `\G` (which holds where a search starts) or a backtracking verb
    /// (which can end a search before a later start that matches). The
    /// scan is then one search per byte of the value.
    after_no_match: bool,
}

/// What makes a search skip or refuse start positions that a search
/// started further on would take. A pattern that only looks like it has
/// one (`\\G`) is scanned as slowly, with the same answer.
const ANCHOR_AND_VERBS: [&[u8]; 5] = [b"\\G", b"(*COMMIT", b"(*SKIP", b"(*PRUNE", b"(*THEN"];

impl Candidates {
    /// Compiles the expression of `param` (case sensitive, multi-line); a
    /// pattern that does not compile fails with the message of `@rx`.
    pub(crate) fn new(param: &Param, parts: Parts) -> Result<Self, String> {
        let pattern = &param.literal;
        let re = Regex::compile(pattern, Case::Sensitive, Lines::Multi)
            .map_err(|_| format!("Invalid regular expression: {}", String::from_utf8_lossy(pattern)))?;
        let has = |needle: &[u8]| pattern.windows(needle.len()).any(|w| w == needle);
        let after_no_match = ANCHOR_AND_VERBS.iter().any(|needle| has(needle));
        Ok(Candidates { re, parts, every_start: after_no_match || has(b"\\K"), after_no_match })
    }

    /// The first candidate in `input` that `verify` accepts, with where it
    /// starts. Candidates may overlap: after a match with none accepted,
    /// the search goes on one byte after its start. The whole value is the
    /// subject of every search, so anchors and lookbehinds see where it
    /// really starts. Each search has `match_limit` (`SecPcreMatchLimit`);
    /// a search that fails ends the scan with its error.
    pub(crate) fn first_verified<'a>(
        &self,
        input: &'a [u8],
        match_limit: Option<NonZeroU32>,
        verify: impl Fn(&[u8]) -> bool,
    ) -> Result<Option<(usize, &'a [u8])>, MatchError> {
        let subject = Subject::new(input);
        let mut captures = Vec::new();
        let mut from = 0;
        while from < input.len() {
            // A search of UTF-8 text does not start inside a character.
            if self.re.is_utf() && input[from] & 0xC0 == 0x80 {
                from += 1;
                continue;
            }
            captures.clear();
            self.re.captures_at(&subject, from, &mut captures, match_limit)?;
            let Some(whole) = captures.first() else {
                if self.after_no_match {
                    from += 1;
                    continue;
                }
                break;
            };
            let start = whole.offset;
            let parts = if self.parts == Parts::Match { &captures[..1] } else { &captures[..] };
            let accepted = parts.iter().rev().find_map(|part| {
                let candidate = &input[part.offset..part.offset + part.length];
                verify(candidate).then_some((part.offset, candidate))
            });
            if accepted.is_some() {
                return Ok(accepted);
            }
            from = if self.every_start { from } else { from.max(start) } + 1;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates(pattern: &str, parts: Parts) -> Candidates {
        Candidates::new(&Param::from_text(pattern), parts).unwrap()
    }

    fn ends_in_nine(m: &[u8]) -> bool {
        m.ends_with(b"9")
    }

    #[test]
    fn where_the_candidate_is() {
        let digits = candidates(r"\d{3}", Parts::Match);
        // 123 and 234 are not accepted; 349 overlaps both.
        assert_eq!(digits.first_verified(b"a12349", None, ends_in_nine), Ok(Some((3, &b"349"[..]))));
        assert_eq!(digits.first_verified(b"a1234", None, ends_in_nine), Ok(None));
        assert_eq!(digits.first_verified(b"", None, ends_in_nine), Ok(None));
        // The whole value is searched: a line start is one of the value.
        let anchored = candidates(r"^\d{3}", Parts::Match);
        assert_eq!(anchored.first_verified(b"x129", None, ends_in_nine), Ok(None));
        assert_eq!(anchored.first_verified(b"x\n129", None, ends_in_nine), Ok(Some((2, &b"129"[..]))));
    }

    /// The groups of a match are candidates before the match itself, the
    /// last group first; `Parts::Match` looks at the match only.
    #[test]
    fn the_groups_of_a_match() {
        let groups = candidates(r"x(\d\d)(\d\d)", Parts::MatchAndGroups);
        assert_eq!(groups.first_verified(b"x1929", None, ends_in_nine), Ok(Some((3, &b"29"[..]))));
        assert_eq!(groups.first_verified(b"x1920", None, ends_in_nine), Ok(Some((1, &b"19"[..]))));
        assert_eq!(groups.first_verified(b"x1020", None, ends_in_nine), Ok(None));
        let whole = candidates(r"x(\d\d)(\d\d)", Parts::Match);
        assert_eq!(whole.first_verified(b"x1929", None, ends_in_nine), Ok(Some((0, &b"x1929"[..]))));
        assert_eq!(whole.first_verified(b"x1920", None, ends_in_nine), Ok(None));
    }

    /// With `\K` a match starts after where it was tried: the next search
    /// starts one byte after the last one, and does not pass over the
    /// start in between.
    #[test]
    fn a_match_that_starts_after_where_it_was_tried() {
        let after_a_digit = candidates(r"\d\K\d{3}", Parts::Match);
        // Tried at 0: `123`, not accepted. Tried at 1: `239`.
        assert_eq!(after_a_digit.first_verified(b"91239", None, ends_in_nine), Ok(Some((2, &b"239"[..]))));
    }

    /// With `\G` or a backtracking verb, a search without a match says
    /// nothing about the starts after it: each is searched.
    #[test]
    fn a_search_without_a_match_is_not_the_end() {
        let at_the_start = candidates(r"\G\d{3}", Parts::Match);
        assert_eq!(at_the_start.first_verified(b"x129", None, ends_in_nine), Ok(Some((1, &b"129"[..]))));
        let committed = candidates(r"a(*COMMIT)\d{3}", Parts::Match);
        assert_eq!(committed.first_verified(b"a1 a129", None, ends_in_nine), Ok(Some((3, &b"a129"[..]))));
        // A verb can pass over a start that a later search takes: `a1`
        // skips to after it, the match further on is not accepted, and
        // the search started at 1 finds `129`.
        let skipping = candidates(r"a\d(*SKIP)(*F)|\d{3}", Parts::Match);
        assert_eq!(skipping.first_verified(b"a129 123", None, ends_in_nine), Ok(Some((1, &b"129"[..]))));
    }

    /// A search of UTF-8 text starts at a character: after `é123`, at
    /// `1`, not inside the `é`.
    #[test]
    fn utf8_text() {
        let utf = candidates(r"(*UTF).\d{3}", Parts::Match);
        assert_eq!(utf.first_verified("é123 x129".as_bytes(), None, ends_in_nine), Ok(Some((6, &b"x129"[..]))));
        // Text that only looks like the option is not one.
        let bytes = candidates(r"\(*UTF|[\x80-\xbf]\d{3}", Parts::Match);
        assert_eq!(bytes.first_verified(b"1\x80129", None, ends_in_nine), Ok(Some((1, &b"\x80129"[..]))));
    }

    /// A search that hits the match limit ends the scan with the error.
    #[test]
    fn the_match_limit() {
        let nested = candidates(r"(w+)+$", Parts::Match);
        let input = b"wwwwwwwwwwwwwwwwwwwwwowwwwwwwwwww";
        assert_eq!(nested.first_verified(input, NonZeroU32::new(2), |_| true), Err(MatchError::MatchLimit));
        assert_eq!(nested.first_verified(input, None, |_| true), Ok(Some((22, &b"wwwwwwwwwww"[..]))));
    }
}
