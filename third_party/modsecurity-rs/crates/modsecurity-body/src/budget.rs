//! The bound on the bytes of the arguments that a body processor builds
//! (JSON and XML).
//!
//! Every argument of a JSON or XML body is named after its whole path, so
//! one long key or element name high in the document is repeated in the
//! name of every value below it: a 1 MB body of one 500 KB key over an
//! array of 250 000 numbers names its arguments with 137 GB. A limit on
//! the length of one name does not prevent this, and neither does the
//! limit on the number of arguments, so the bytes are bounded instead, in
//! proportion to the body.
//!
//! The allowance is [`PER_BODY_BYTE`] times the size of the body, and
//! [`FLOOR`] for a body too small for that, for the names and the values
//! of all the arguments of the body together. The factor is the one of
//! libmodsecurity and of Coraza's JSON processor. The floor is there
//! because every element of an array repeats the key of its array: a list
//! of a few hundred small numbers under an ordinary key has names of more
//! than 8 times its body. No body is refused while its arguments take
//! 64 KiB or less.

/// The allowance of every body, however small.
pub(crate) const FLOOR: usize = 64 << 10;

/// The allowance for every byte of the body.
pub(crate) const PER_BODY_BYTE: usize = 8;

/// The allowance of a body for the names and values of its arguments, and
/// what is left of it.
#[derive(Debug)]
pub(crate) struct ArgumentBudget {
    body_len: usize,
    limit: usize,
    left: usize,
    exceeded: bool,
}

impl ArgumentBudget {
    /// The allowance of a body of `body_len` bytes.
    pub(crate) fn for_body(body_len: usize) -> Self {
        let limit = body_len.saturating_mul(PER_BODY_BYTE).max(FLOOR);
        ArgumentBudget { body_len, limit, left: limit, exceeded: false }
    }

    /// Takes an argument with a name and a value of these sizes from the
    /// allowance; `false`, and nothing taken, when it does not fit. The
    /// processor stops there: its body is an error ([`Self::error`]).
    pub(crate) fn charge(&mut self, name_len: usize, value_len: usize) -> bool {
        match name_len.checked_add(value_len).and_then(|size| self.left.checked_sub(size)) {
            Some(left) => self.left = left,
            None => self.exceeded = true,
        }
        !self.exceeded
    }

    /// The error of the body, when an argument did not fit.
    pub(crate) fn error(&self) -> Option<String> {
        self.exceeded.then(|| {
            format!(
                "Argument names and values exceed the limit of {} bytes for a {} byte request body",
                self.limit, self.body_len
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_allowance_follows_the_body() {
        // A small body has the floor: names and values count alike.
        let mut small = ArgumentBudget::for_body(10);
        assert!(small.charge(FLOOR - 10, 9));
        assert!(small.charge(0, 1));
        assert_eq!(small.error(), None);
        assert!(!small.charge(1, 0));
        assert_eq!(
            small.error().unwrap(),
            "Argument names and values exceed the limit of 65536 bytes for a 10 byte request body"
        );
        // Nothing was taken by the argument that did not fit, but the
        // body stays an error.
        assert!(!small.charge(0, 0));

        // A larger one has 8 times its size.
        let mut large = ArgumentBudget::for_body(10_000);
        assert!(large.charge(30_000, 50_000));
        assert!(!large.charge(0, 1));
        assert_eq!(
            large.error().unwrap(),
            "Argument names and values exceed the limit of 80000 bytes for a 10000 byte request body"
        );

        // Sizes that cannot be added are refused, not wrapped.
        let mut huge = ArgumentBudget::for_body(usize::MAX);
        assert!(huge.charge(usize::MAX - 1, 1));
        assert!(!huge.charge(1, 0));
        assert!(!ArgumentBudget::for_body(usize::MAX).charge(usize::MAX, 1));
    }
}
