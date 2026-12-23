//! The check of `@verifySVNR` ([`crate::verify_number`]): Austrian social
//! security numbers whose check digit is valid.

const BAD_SVNR: [&[u8; 10]; 12] = [
    b"0000000000",
    b"0123456789",
    b"1234567890",
    b"1111111111",
    b"2222222222",
    b"3333333333",
    b"4444444444",
    b"5555555555",
    b"6666666666",
    b"7777777777",
    b"8888888888",
    b"9999999999",
];

/// Whether `svnrnumber` holds a valid SVNR: 10 digits, not a known bad
/// number, and the check digit right.
pub fn is_valid(svnrnumber: &[u8]) -> bool {
    const SVNR_LEN: usize = 10;
    let mut svnr = [0i32; 11];
    let mut s_svnr = [0u8; SVNR_LEN];
    let mut i = 0usize;

    for &c in svnrnumber {
        if i < SVNR_LEN && c.is_ascii_digit() {
            s_svnr[i] = c;
            svnr[i] = i32::from(c - b'0');
            i += 1;
        }
    }

    if i != SVNR_LEN {
        return false;
    }
    if BAD_SVNR.iter().any(|bad| s_svnr == **bad) {
        return false;
    }

    // The weights: 3, 7, 9 for the serial number (the first three
    // digits) and 5, 8, 4, 2, 1, 6 for the date of birth (the last six);
    // the fourth digit is the check digit.
    let mut sum = svnr[0] * 3
        + svnr[1] * 7
        + svnr[2] * 9
        + svnr[4] * 5
        + svnr[5] * 8
        + svnr[6] * 4
        + svnr[7] * 2
        + svnr[8]
        + svnr[9] * 6;
    sum %= 11;
    if sum == 10 {
        sum = 0;
    }
    sum == svnr[3]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn svnr() {
        assert!(is_valid(b"1237 010180"));
        assert!(!is_valid(b"1238 010180"));
        assert!(!is_valid(b"0000000000"));
        assert!(!is_valid(b"123"));
    }

    /// Every known bad number is refused, the last two included (their
    /// check digit is right).
    #[test]
    fn known_bad_numbers() {
        for bad in BAD_SVNR {
            assert!(!is_valid(bad), "{}", String::from_utf8_lossy(bad));
        }
        assert!(!is_valid(b"8888888888"));
        assert!(!is_valid(b"9999 999999"));
    }

    /// A NUL byte is a byte like any other: the digits after it count.
    #[test]
    fn nul_byte_in_a_candidate() {
        assert!(is_valid(b"1237\x00010180"));
        assert!(!is_valid(b"1238\x00010180"));
    }
}
