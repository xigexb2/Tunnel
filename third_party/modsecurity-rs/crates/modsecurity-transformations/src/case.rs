//! The `t:lowercase` and `t:uppercase` transformations.

/// `t:lowercase`: ASCII letters only, other bytes are left as they are.
pub fn lower(value: &mut [u8]) {
    value.make_ascii_lowercase();
}

/// `t:uppercase`: ASCII letters only, other bytes are left as they are.
pub fn upper(value: &mut [u8]) {
    value.make_ascii_uppercase();
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{LowerCase, UpperCase};

    #[test]
    fn lower_changes_ascii_letters_only() {
        assert_eq!(LowerCase.of(b"AbC-Z@[\xc4\xff"), b"abc-z@[\xc4\xff");
    }

    #[test]
    fn upper_changes_ascii_letters_only() {
        assert_eq!(UpperCase.of(b"aBc-z`{\xe4\xff"), b"ABC-Z`{\xe4\xff");
    }

    #[test]
    fn empty() {
        assert_eq!(LowerCase.of(b""), b"");
        assert_eq!(UpperCase.of(b""), b"");
    }
}
