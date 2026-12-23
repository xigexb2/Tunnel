//! The `@ipMatch` operator: matches when the input is one of the listed IP
//! addresses or in one of the listed networks.

use crate::ip_set::IpSet;
use crate::{Context, Operator, Param, ms_dbg};

#[derive(Debug)]
pub struct IpMatch {
    name: &'static str,
    param: Param,
    tree: IpSet,
}

impl IpMatch {
    pub fn new(param: Param) -> Result<Self, String> {
        let mut tree = IpSet::new();
        tree.add_from_buffer(&param.literal)?;
        Ok(Self::with_set("IpMatch", param, tree))
    }

    /// An operator named `name` in messages that matches the addresses of
    /// `tree`.
    pub(crate) fn with_set(name: &'static str, param: Param, tree: IpSet) -> Self {
        IpMatch { name, param, tree }
    }
}

impl Operator for IpMatch {
    fn name(&self) -> &'static str {
        self.name
    }

    fn param(&self) -> Option<&Param> {
        Some(&self.param)
    }

    /// A value with a NUL byte is not an address, but an application that
    /// reads it as a C string sees the address before the NUL: that part
    /// is looked up, so a list of refused addresses still refuses
    /// `10.0.0.1\0x` (the unit tests of `operator-ipmatch-nul.json`
    /// expect it).
    fn evaluate(&self, cx: &mut dyn Context, input: &[u8]) -> bool {
        match input.iter().position(|&byte| byte == 0) {
            Some(nul) => {
                ms_dbg!(
                    cx,
                    1,
                    "{}: value with a NUL byte is not an address; looking up the part before the NUL",
                    self.name
                );
                self.tree.contains(&input[..nul])
            }
            None => self.tree.contains(input),
        }
    }

    /// A negated rule (`!@ipMatch`, a list of allowed addresses) matches
    /// every value with a NUL byte, whatever is before the NUL: such a
    /// value is not an address, so it is not one of those allowed.
    fn evaluate_negatable(&self, negated: bool, cx: &mut dyn Context, input: &[u8]) -> bool {
        if negated && input.contains(&0) {
            ms_dbg!(cx, 1, "{}: value with a NUL byte is not an address; the negated rule matches", self.name);
            return true;
        }
        self.evaluate(cx, input) != negated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestContext, eval};

    #[test]
    fn ip_match() {
        let op = IpMatch::new(Param::from_text("127.0.0.1,192.168.0.0/24,::1")).unwrap();
        assert!(eval(&op, b"127.0.0.1"));
        assert!(eval(&op, b"192.168.0.77"));
        assert!(!eval(&op, b"192.168.1.77"));
        assert!(eval(&op, b"::1"));
        assert!(!eval(&op, b"localhost"));
        assert_eq!(
            IpMatch::new(Param::from_text("300.1.1.1")).unwrap_err(),
            "IPmatch: could not add entry \"300.1.1.1\" from: 300.1.1.1"
        );
        assert_eq!(
            IpMatch::new(Param::from_text("1.2.3.4, 10.0.0.0/33 ,x")).unwrap_err(),
            "IPmatch: could not add entry \"10.0.0.0/33\" from: 1.2.3.4, 10.0.0.0/33 ,x"
        );
    }

    /// The part before a NUL byte is looked up; a negated rule matches the
    /// value whatever that part is.
    #[test]
    fn a_value_with_a_nul_byte() {
        let op = IpMatch::new(Param::from_text("10.0.0.0/8,2001:db8::/32")).unwrap();
        let negated = |input: &[u8]| op.evaluate_negatable(true, &mut TestContext::default(), input);
        for (input, listed) in [
            (&b"10.0.0.1\0x"[..], true),
            (b"10.0.0.1\0", true),
            (b"2001:db8::1\0", true),
            (b"192.0.2.1\0x", false),
            (b"\0", false),
            (b"\x0010.0.0.1", false),
            (b"10.0.0.1 \0", false),
        ] {
            assert_eq!(eval(&op, input), listed, "{input:?}");
            assert!(negated(input), "{input:?}");
        }
        // Without a NUL byte a negated rule is the opposite of the lookup.
        assert!(!negated(b"10.0.0.1"));
        assert!(negated(b"192.0.2.1"));
        assert!(negated(b"unknown"));
    }
}
