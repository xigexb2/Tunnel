//! The check of `@verifyCPF` ([`crate::verify_number`]): Brazilian CPF
//! numbers (taxpayer IDs) whose check digits are valid.

const BAD_CPF: [&[u8; 11]; 11] = [
    b"00000000000",
    b"01234567890",
    b"11111111111",
    b"22222222222",
    b"33333333333",
    b"44444444444",
    b"55555555555",
    b"66666666666",
    b"77777777777",
    b"88888888888",
    b"99999999999",
];

/// Whether `cpfnumber` holds a valid CPF: 11 digits, not a known bad
/// number, and both check digits right.
pub fn is_valid(cpfnumber: &[u8]) -> bool {
    const CPF_LEN: usize = 11;
    let mut cpf = [0i32; CPF_LEN];
    let mut s_cpf = [0u8; CPF_LEN];
    let mut i = 0usize;

    for &c in cpfnumber {
        if i < CPF_LEN && c.is_ascii_digit() {
            s_cpf[i] = c;
            cpf[i] = i32::from(c - b'0');
            i += 1;
        }
    }

    if i != CPF_LEN {
        return false;
    }
    if BAD_CPF.iter().any(|bad| s_cpf == **bad) {
        return false;
    }

    let part_1 = i32::from(s_cpf[CPF_LEN - 2] - b'0');
    let part_2 = i32::from(s_cpf[CPF_LEN - 1] - b'0');

    let mut sum: i32 = 0;
    let mut c = CPF_LEN as i32;
    for d in cpf.iter().take(9) {
        c -= 1;
        sum += d * c;
    }
    let factor = sum % CPF_LEN as i32;
    cpf[9] = if factor < 2 { 0 } else { CPF_LEN as i32 - factor };

    sum = 0;
    c = CPF_LEN as i32;
    for d in cpf.iter().take(10) {
        sum += d * c;
        c -= 1;
    }
    let factor = sum % CPF_LEN as i32;
    cpf[10] = if factor < 2 { 0 } else { CPF_LEN as i32 - factor };

    part_1 == cpf[9] && part_2 == cpf[10]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpf() {
        assert!(is_valid(b"529.982.247-25"));
        assert!(!is_valid(b"529.982.247-26"));
        assert!(!is_valid(b"111.111.111-11"));
        assert!(!is_valid(b"5299822472"));
    }

    /// A NUL byte is a byte like any other: the digits after it count.
    #[test]
    fn nul_byte_in_a_candidate() {
        assert!(is_valid(b"529.982\0.247-25"));
        assert!(!is_valid(b"529.982\0.247-26"));
    }
}
