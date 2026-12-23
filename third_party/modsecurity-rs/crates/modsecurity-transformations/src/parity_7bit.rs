//! The `t:parityEven7bit`, `t:parityOdd7bit` and `t:parityZero7bit`
//! transformations: set or clear the high bit of every byte.

/// Sets the high bit of every byte so that the byte has even
/// (`even == true`) or odd parity: the seven low bits decide it.
fn set_parity(value: &mut [u8], even: bool) {
    for byte in value {
        let odd_ones = (*byte & 0x7f).count_ones() % 2 == 1;
        *byte = if odd_ones == even { *byte | 0x80 } else { *byte & 0x7f };
    }
}

/// `t:parityEven7bit`: sets the high bit so that every byte has even
/// parity.
pub fn even(value: &mut [u8]) {
    set_parity(value, true);
}

/// `t:parityOdd7bit`: sets the high bit so that every byte has odd
/// parity.
pub fn odd(value: &mut [u8]) {
    set_parity(value, false);
}

/// `t:parityZero7bit`: clears the high bit of every byte.
pub fn zero(value: &mut [u8]) {
    for c in value.iter_mut() {
        *c &= 0x7f;
    }
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{ParityEven7bit, ParityOdd7bit, ParityZero7bit};

    #[test]
    fn parity() {
        assert_eq!(ParityEven7bit.of(b"\x01\x03\x81"), b"\x81\x03\x81");
        assert_eq!(ParityOdd7bit.of(b"\x81\x03\x81"), b"\x01\x83\x01");
        assert_eq!(ParityZero7bit.of(b"\x01\x83\x01"), b"\x01\x03\x01");
        assert_eq!(ParityEven7bit.of(b""), b"");
    }

    #[test]
    fn letters() {
        // 'A' (0x41) and 'B' (0x42) have two bits set: even parity already.
        assert_eq!(ParityEven7bit.of(b"AB"), b"AB");
        assert_eq!(ParityOdd7bit.of(b"AB"), b"\xc1\xc2");
        // 'a' (0x61) has three bits set.
        assert_eq!(ParityEven7bit.of(b"a"), b"\xe1");
        assert_eq!(ParityOdd7bit.of(b"a"), b"a");
    }

    /// The high bit of the input does not count: 0x80 was left as it is
    /// by `t:parityEven7bit` (one bit set, odd parity) and 0x81 cleared
    /// to 0x01 (odd parity too).
    #[test]
    fn a_byte_with_the_high_bit_set_gets_the_parity_asked_for() {
        assert_eq!(ParityEven7bit.of(b"\x80\x81\xff"), b"\x00\x81\xff");
        assert_eq!(ParityOdd7bit.of(b"\x80\x81\xff"), b"\x80\x01\x7f");
    }

    #[test]
    fn every_byte_gets_the_parity_asked_for() {
        let all: Vec<u8> = (0..=0xff).collect();
        for (parity, transformed) in [(0, ParityEven7bit.of(&all)), (1, ParityOdd7bit.of(&all))] {
            for (byte, transformed) in all.iter().zip(transformed) {
                assert_eq!(transformed.count_ones() % 2, parity, "{byte:#x}");
                assert_eq!(transformed & 0x7f, byte & 0x7f);
            }
        }
    }
}
