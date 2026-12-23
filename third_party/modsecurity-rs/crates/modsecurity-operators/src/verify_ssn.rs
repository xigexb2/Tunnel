//! The check of `@verifySSN` ([`crate::verify_number`]): plausible US
//! social security numbers.

/// Whether `ssnumber` is a plausible SSN: nine digits, not all
/// sequential or repeated, no zero area, group or serial, and an area
/// below 740 other than 666.
pub fn is_valid(ssnumber: &[u8]) -> bool {
    let mut num = [0i32; 9];
    let mut digits = 0usize;

    for &c in ssnumber {
        if c.is_ascii_digit() {
            if digits < 9 {
                num[digits] = i32::from(c - b'0');
            }
            digits += 1;
        }
    }

    if digits != 9 {
        return false;
    }

    let mut sequencial = 0;
    let mut repetitions = 0;
    for i in 0..8 {
        if num[i] == num[i + 1] - 1 {
            sequencial += 1;
        }
        if num[i] == num[i + 1] {
            repetitions += 1;
        }
    }

    // Nine digits in sequence or all the same are not an SSN.
    if sequencial == 8 || repetitions == 8 {
        return false;
    }

    let area = num[0] * 100 + num[1] * 10 + num[2];
    let grp = num[3] * 10 + num[4];
    let serial = num[5] * 1000 + num[6] * 100 + num[7] * 10 + num[8];

    // No part is all zeros.
    if area == 0 || serial == 0 || grp == 0 {
        return false;
    }

    if area >= 740 || area == 666 {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssn() {
        assert!(is_valid(b"078-05-1120"));
        assert!(!is_valid(b"123-45-6789"));
        assert!(!is_valid(b"111-11-1111"));
        assert!(!is_valid(b"666-12-1234"));
        assert!(!is_valid(b"000-12-1234"));
        assert!(!is_valid(b"12345678"));
    }
}
