//! `@eq`, `@gt`, `@ge`, `@lt` and `@le`: compare the input with the
//! parameter, each read as the integer it starts with (0 when it starts
//! with none).

use crate::{Context, Operator, Param};
use modsecurity_codec::cnum::atoll;

/// Which comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
}

impl Comparison {
    fn holds(self, input: i64, param: i64) -> bool {
        match self {
            Comparison::Eq => input == param,
            Comparison::Gt => input > param,
            Comparison::Ge => input >= param,
            Comparison::Lt => input < param,
            Comparison::Le => input <= param,
        }
    }
}

#[derive(Debug)]
pub struct Compare {
    comparison: Comparison,
    param: Param,
}

impl Compare {
    pub fn new(comparison: Comparison, param: Param) -> Self {
        // The match message shows the expanded parameter, except for `@eq`.
        let param = if comparison == Comparison::Eq { param } else { param.expanded_in_message() };
        Compare { comparison, param }
    }
}

impl Operator for Compare {
    fn name(&self) -> &'static str {
        match self.comparison {
            Comparison::Eq => "Eq",
            Comparison::Gt => "Gt",
            Comparison::Ge => "Ge",
            Comparison::Lt => "Lt",
            Comparison::Le => "Le",
        }
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        self.comparison.holds(atoll(input), atoll(&cx.param(&self.param)))
    }

    fn evaluate_alone(&self, input: &[u8]) -> Option<bool> {
        let literal = !self.param.contains_macro();
        literal.then(|| self.comparison.holds(atoll(input), atoll(&self.param.literal)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::eval;

    fn compare(comparison: Comparison, param: &str, input: &str) -> bool {
        eval(&Compare::new(comparison, Param::from_text(param)), input.as_bytes())
    }

    #[test]
    fn comparisons() {
        use Comparison::*;
        for (comparison, below, equal, above) in [
            (Eq, false, true, false),
            (Gt, false, false, true),
            (Ge, false, true, true),
            (Lt, true, false, false),
            (Le, true, true, false),
        ] {
            assert_eq!(compare(comparison, "10", "9"), below, "{comparison:?}");
            assert_eq!(compare(comparison, "10", "10"), equal, "{comparison:?}");
            assert_eq!(compare(comparison, "10", "11"), above, "{comparison:?}");
        }
    }

    /// The numbers are 64 bit integers: `@eq 0` does not match
    /// 99999999999, nor `@eq 3000000000` any small number.
    #[test]
    fn numbers_beyond_the_int_range() {
        let eq = |param: &str, input: &str| compare(Comparison::Eq, param, input);
        assert!(eq("15", "15") && eq("15", " 15abc") && !eq("15", "16"));
        assert!(eq("0", "") && eq("0", "text") && eq("0", "0"));
        assert!(!eq("0", "99999999999"));
        assert!(eq("3000000000", "3000000000"));
        assert!(!eq("3000000000", "text") && !eq("3000000000", "4000000000"));
        assert!(compare(Comparison::Gt, "3000000000", "4000000000"));
    }

    /// Without a context a comparison gives what it gives with one, when
    /// its parameter has no macro.
    #[test]
    fn alone() {
        for comparison in [Comparison::Eq, Comparison::Gt, Comparison::Ge, Comparison::Lt, Comparison::Le] {
            let op = Compare::new(comparison, Param::from_text("2"));
            for input in ["", "1", "2", "3", " 2x", "-2", "x"] {
                assert_eq!(
                    op.evaluate_alone(input.as_bytes()),
                    Some(eval(&op, input.as_bytes())),
                    "{comparison:?} {input}"
                );
            }
            let with_macro = Compare::new(comparison, Param::new(b"2".to_vec(), true));
            assert_eq!(with_macro.evaluate_alone(b"2"), None);
        }
    }

    #[test]
    fn names() {
        let name = |comparison| Compare::new(comparison, Param::from_text("1")).name();
        assert_eq!(name(Comparison::Eq), "Eq");
        assert_eq!(name(Comparison::Le), "Le");
    }
}
