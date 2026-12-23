//! The text of error numbers, as the C library gives it.

/// `strerror(errno)`: the text of an error number, through std (which
/// uses the thread safe `strerror_r`), without std's ` (os error N)`.
pub fn strerror(errnum: i32) -> String {
    let text = std::io::Error::from_raw_os_error(errnum).to_string();
    let suffix = format!(" (os error {errnum})");
    text.strip_suffix(&suffix).map(str::to_owned).unwrap_or(text)
}

/// Why an operation on a file failed, for a message: the text of the
/// system's error number, or of std's error when the system was not asked
/// (a path with a NUL byte).
pub fn io_reason(error: &std::io::Error) -> String {
    error.raw_os_error().map_or_else(|| error.to_string(), strerror)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons() {
        let missing = std::fs::File::open("/nonexistent/file").unwrap_err();
        assert_eq!(io_reason(&missing), "No such file or directory");
        let nul = std::fs::File::open("a\0b").unwrap_err();
        assert_eq!(io_reason(&nul), nul.to_string());
    }

    #[test]
    fn strerror_matches_libc() {
        for errnum in 0..200 {
            assert_eq!(strerror(errnum), modsecurity_native::testing::strerror(errnum), "errno {errnum}");
        }
    }
}
