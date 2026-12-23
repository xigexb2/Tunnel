//! The `t:sqlHexDecode` transformation: decodes SQL hex literals
//! (`0xHHHH...`).

use modsecurity_codec::hex;

/// Decodes SQL hex literals (`0x` or `0X` followed by hex digits) in
/// place. A literal with an odd number of digits has an implied leading
/// zero, as the database reads it: `0x93c` is `0x093c`.
pub fn transform(value: &mut Vec<u8>) {
    let mut d = 0usize;
    let mut data = 0usize;

    while data < value.len() {
        let digits = match &value[data..] {
            [b'0', b'x' | b'X', digits @ ..] => digits.iter().take_while(|&&c| hex::digit(c).is_some()).count(),
            _ => 0,
        };
        if digits == 0 {
            value[d] = value[data];
            d += 1;
            data += 1;
            continue;
        }
        data += 2;
        let end = data + digits;
        if digits % 2 == 1 {
            value[d] = hex::digit(value[data]).unwrap_or(0);
            d += 1;
            data += 1;
        }
        while data < end {
            value[d] = hex::pair(&value[data..]).unwrap_or(0);
            d += 1;
            data += 2;
        }
    }

    value.truncate(d);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::SqlHexDecode;

    #[test]
    fn decodes_hex_literals() {
        assert_eq!(SqlHexDecode.of(b"0x414243"), b"ABC");
        assert_eq!(SqlHexDecode.of(b"0X41"), b"A");
        assert_eq!(SqlHexDecode.of(b"SELECT 0x41,0x42"), b"SELECT A,B");
        assert_eq!(SqlHexDecode.of(b"10x41"), b"1A");
    }

    /// The database reads an odd number of digits with a leading zero;
    /// pairing them from the left decoded other bytes than it runs.
    #[test]
    fn an_odd_number_of_digits_has_a_leading_zero() {
        assert_eq!(SqlHexDecode.of(b"0x414"), b"\x04\x14");
        assert_eq!(SqlHexDecode.of(b"0x4"), b"\x04");
        assert_eq!(SqlHexDecode.of(b"0x9"), b"\t");
        assert_eq!(SqlHexDecode.of(b"0xa3c7363726970743e"), b"\n<script>");
        assert_eq!(SqlHexDecode.of(b"SELECT 0X94142,0x4344 FROM t"), b"SELECT \tAB,CD FROM t");
        assert_eq!(SqlHexDecode.of(b"0x0 0x03c"), b"\0 \0<");
        // The digits of a literal end at what is not a digit: the `0` of
        // a second `0x` is one of them.
        assert_eq!(SqlHexDecode.of(b"0x41420x4344"), b"\x04\x14 x4344");
    }

    #[test]
    fn a_literal_needs_a_digit() {
        assert_eq!(SqlHexDecode.of(b"0x"), b"0x");
        assert_eq!(SqlHexDecode.of(b"0xZZ"), b"0xZZ");
        assert_eq!(SqlHexDecode.of(b"x41"), b"x41");
        assert_eq!(SqlHexDecode.of(b""), b"");
    }
}
