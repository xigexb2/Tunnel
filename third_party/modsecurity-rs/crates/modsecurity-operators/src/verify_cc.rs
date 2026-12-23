//! `@verifyCC`: finds credit card numbers. The first match of the
//! pattern that passes the Luhn check counts (see [`Candidates`]).

use crate::candidates::{Candidates, Parts};
use crate::{Context, Operator, Param};

#[derive(Debug)]
pub struct VerifyCC {
    param: Param,
    candidates: Candidates,
}

impl VerifyCC {
    pub fn new(param: Param) -> Result<Self, String> {
        let candidates = Candidates::new(&param, Parts::Match)?;
        Ok(VerifyCC { param, candidates })
    }

    /// Whether `i` has a card number; `None` when the search failed (it
    /// hit the match limit), which is neither a match nor a mismatch.
    fn try_match(&self, cx: &mut dyn Context, i: &[u8]) -> Option<bool> {
        let (offset, m) = match self.candidates.first_verified(i, cx.pcre_match_limit(), Self::luhn_verify) {
            Ok(Some(found)) => found,
            Ok(None) => return Some(false),
            Err(e) => {
                let pattern = String::from_utf8_lossy(&self.param.literal);
                cx.regex_search_error(&pattern, e, "verifyCC");
                return None;
            }
        };
        cx.offset(offset, m.len());
        if cx.captures() {
            cx.set_capture(0, m);
            crate::ms_dbg!(cx, 7, "Added VerifyCC match TX.0: {}", String::from_utf8_lossy(m));
        }
        crate::ms_dbg!(
            cx,
            9,
            "CC# match \"{}\" at {}. [offset {}]",
            String::from_utf8_lossy(&self.param.literal),
            String::from_utf8_lossy(i),
            offset
        );
        Some(true)
    }

    /// The Luhn (mod 10) check. Only the digits of `ccnumber` are
    /// considered.
    pub fn luhn_verify(ccnumber: &[u8]) -> bool {
        let mut sum = [0i32; 2];
        let mut odd = 0usize;
        let mut digits = 0;

        // A doubled digit: `2 * d`, minus 9 when that is over 9.
        const WTABLE: [i32; 10] = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];

        // `sum[0]` doubles the 1st, 3rd, ... digit and `sum[1]` the 2nd,
        // 4th, ...: which one is the Luhn sum depends on whether the number
        // of digits is even, known only at the end, so both are kept to
        // read the input once.
        for &c in ccnumber {
            if c.is_ascii_digit() {
                let d = usize::from(c - b'0');
                sum[0] += if odd == 0 { WTABLE[d] } else { d as i32 };
                sum[1] += if odd != 0 { WTABLE[d] } else { d as i32 };
                odd = 1 - odd; // alternate weights
                digits += 1;
            }
        }

        if digits == 0 {
            return false;
        }

        // `sum[odd]` is the sum that does not double the last digit; the
        // number is valid when it is a multiple of 10.
        sum[odd] % 10 == 0
    }
}

impl Operator for VerifyCC {
    fn name(&self) -> &'static str {
        "VerifyCC"
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, i: &[u8]) -> bool {
        self.try_match(cx, i).unwrap_or(false)
    }

    /// A failed search does not match, negated or not, as in `@rx`.
    fn evaluate_negatable(&self, negated: bool, cx: &mut dyn Context, i: &[u8]) -> bool {
        self.try_match(cx, i).is_some_and(|matched| matched != negated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::eval;

    #[test]
    fn luhn() {
        assert!(VerifyCC::luhn_verify(b"4111111111111111"));
        assert!(VerifyCC::luhn_verify(b"4111-1111-1111-1111"));
        assert!(!VerifyCC::luhn_verify(b"4111111111111112"));
        assert!(!VerifyCC::luhn_verify(b"abc"));
        assert!(VerifyCC::luhn_verify(b"0"));
    }

    #[test]
    fn verify_cc() {
        let op = VerifyCC::new(Param::from_text("\\d{13,16}")).unwrap();
        assert!(eval(&op, b"cc: 4111111111111111 x"));
        // Where the number is, as the other `@verify*` operators say.
        let mut cx = crate::test_support::TestContext::default();
        assert!(op.evaluate(&mut cx, b"cc: 4111111111111111 x"));
        assert_eq!(cx.offsets, [(4, 16)]);
        assert!(!eval(&op, b"cc: 4111111111112 x"));
        assert_eq!(VerifyCC::new(Param::from_text("((")).unwrap_err(), "Invalid regular expression: ((");
    }
}
