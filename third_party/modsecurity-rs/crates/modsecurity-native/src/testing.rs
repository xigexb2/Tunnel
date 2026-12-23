//! The C library functions the engine's tests compare its Rust code with
//! (the `testing` feature, enabled by the engine's dev-dependency only).

#[cfg(windows)]
use std::ffi::c_int;
#[cfg(unix)]
use std::ffi::{CStr, CString, c_char, c_int, c_void};

/// `strftime(fmt, localtime_r(t))` in the C locale.
#[cfg(unix)]
pub fn strftime_local(t: i64, fmt: &str) -> String {
    let tt = t as libc::time_t;
    let cfmt = CString::new(fmt).expect("a format without NUL");
    let mut buf = [0u8; 256];
    // SAFETY: tm is a plain C struct that localtime_r fills; buf is
    // writable for its length and the format is NUL terminated.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&tt, &mut tm);
        let n = libc::strftime(buf.as_mut_ptr() as *mut c_char, buf.len(), cfmt.as_ptr(), &tm);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

/// `localtime_r(t).tm_mon` (0 for January).
#[cfg(unix)]
pub fn localtime_month(t: i64) -> i32 {
    let tt = t as libc::time_t;
    // SAFETY: as in `strftime_local`.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&tt, &mut tm);
        tm.tm_mon
    }
}

/// `strerror(errnum)`.
#[cfg(unix)]
pub fn strerror(errnum: i32) -> String {
    // SAFETY: strerror returns a NUL terminated string; the comparison
    // only needs it until it is copied.
    unsafe { CStr::from_ptr(libc::strerror(errnum)) }.to_string_lossy().into_owned()
}

// `inet_pton` is part of the C library but not exposed by `libc`.
#[cfg(unix)]
unsafe extern "C" {
    fn inet_pton(af: c_int, src: *const c_char, dst: *mut c_void) -> c_int;
}

/// `inet_pton(af, src)`: the address bytes (4 for `AF_INET`, 16 for
/// `AF_INET6`), or `None` when it rejects `src`.
#[cfg(unix)]
pub fn c_inet_pton(af: c_int, src: &[u8]) -> Option<Vec<u8>> {
    let c = CString::new(src).ok()?;
    let mut dst = [0u8; 16];
    // SAFETY: `c` is NUL terminated and `dst` has room for either family.
    let ok = unsafe { inet_pton(af, c.as_ptr(), dst.as_mut_ptr().cast()) > 0 };
    ok.then(|| dst[..if af == libc::AF_INET { 4 } else { 16 }].to_vec())
}

/// `strtol(s, NULL, base)` and whether it set `ERANGE`.
#[cfg(unix)]
pub fn c_strtol(s: &[u8], base: c_int) -> Option<(i64, bool)> {
    let c = CString::new(s).ok()?;
    // SAFETY: `c` is NUL terminated; a null end pointer is allowed; errno
    // is this thread's.
    unsafe {
        *libc::__errno_location() = 0;
        let v = libc::strtol(c.as_ptr(), std::ptr::null_mut(), base);
        Some((v, *libc::__errno_location() == libc::ERANGE))
    }
}

#[cfg(windows)]
pub fn strftime_local(t: i64, fmt: &str) -> String {
    use jiff::Timestamp;
    use jiff::fmt::strtime;
    use jiff::tz::TimeZone;
    let value = Timestamp::from_second(t).unwrap_or(Timestamp::UNIX_EPOCH).to_zoned(TimeZone::system());
    let config = strtime::Config::new().custom(strtime::PosixCustom::new());
    strtime::BrokenDownTime::from(&value).to_string_with_config(&config, fmt).unwrap_or_default()
}

#[cfg(windows)]
pub fn localtime_month(t: i64) -> i32 {
    use jiff::Timestamp;
    use jiff::tz::TimeZone;
    Timestamp::from_second(t).unwrap_or(Timestamp::UNIX_EPOCH).to_zoned(TimeZone::system()).month() as i32 - 1
}

#[cfg(windows)]
pub fn strerror(errnum: i32) -> String {
    std::io::Error::from_raw_os_error(errnum).to_string()
}

#[cfg(windows)]
pub fn c_inet_pton(af: c_int, src: &[u8]) -> Option<Vec<u8>> {
    use std::net::IpAddr;
    let text = std::str::from_utf8(src).ok()?;
    let address = text.parse::<IpAddr>().ok()?;
    const AF_INET: c_int = 2;
    const AF_INET6: c_int = 23;
    match (af, address) {
        (AF_INET, IpAddr::V4(value)) => Some(value.octets().to_vec()),
        (AF_INET6, IpAddr::V6(value)) => Some(value.octets().to_vec()),
        _ => None,
    }
}

#[cfg(windows)]
pub fn c_strtol(s: &[u8], base: c_int) -> Option<(i64, bool)> {
    let input = s.iter().position(|byte| !byte.is_ascii_whitespace()).map_or(&[][..], |start| &s[start..]);
    let (negative, digits) = match input.first() {
        Some(b'-') => (true, &input[1..]),
        Some(b'+') => (false, &input[1..]),
        Some(_) => (false, input),
        None => return Some((0, false)),
    };
    let digits: Vec<_> = digits.iter().copied().map_while(|byte| char::from(byte).to_digit(base as u32)).collect();
    if digits.is_empty() {
        return Some((0, false));
    }
    let mut magnitude = 0u64;
    let mut overflow = false;
    for digit in digits {
        match magnitude.checked_mul(base as u64).and_then(|value| value.checked_add(u64::from(digit))) {
            Some(value) => magnitude = value,
            None => {
                overflow = true;
                break;
            }
        }
    }
    let value = if negative {
        i64::MIN.checked_sub_unsigned(magnitude).unwrap_or_else(|| {
            overflow = true;
            i64::MIN
        })
    } else {
        i64::try_from(magnitude).unwrap_or_else(|_| {
            overflow = true;
            i64::MAX
        })
    };
    Some((value, overflow))
}

#[cfg(feature = "libfuzzy")]
mod libfuzzy {
    use std::ffi::c_char;

    // libfuzzy (fuzzy.h)
    unsafe extern "C" {
        pub fn fuzzy_hash_buf(buf: *const u8, buf_len: u32, result: *mut c_char) -> i32;
        pub fn fuzzy_compare(sig1: *const c_char, sig2: *const c_char) -> i32;
    }
}

/// libfuzzy's `fuzzy_hash_buf`: the ssdeep hash of `buf` (at most 4 GB),
/// `None` when it fails.
#[cfg(feature = "libfuzzy")]
pub fn fuzzy_hash_buf(buf: &[u8]) -> Option<Vec<u8>> {
    let len = u32::try_from(buf.len()).ok()?;
    // FUZZY_MAX_RESULT: 2 * SPAMSUM_LENGTH + 20.
    let mut result = [0 as c_char; 2 * 64 + 20];
    // SAFETY: `buf` is readable for `len` bytes and `result` has room for
    // FUZZY_MAX_RESULT bytes, as fuzzy_hash_buf requires.
    let rc = unsafe { libfuzzy::fuzzy_hash_buf(buf.as_ptr(), len, result.as_mut_ptr()) };
    // SAFETY: on success fuzzy_hash_buf NUL terminates its result within the
    // buffer.
    (rc == 0).then(|| unsafe { CStr::from_ptr(result.as_ptr()) }.to_bytes().to_vec())
}

/// libfuzzy's `fuzzy_compare` of two hashes (without NUL bytes): 0 to 100,
/// -1 when one cannot be read.
#[cfg(feature = "libfuzzy")]
pub fn fuzzy_compare(sig1: &[u8], sig2: &[u8]) -> i32 {
    let (sig1, sig2) = (CString::new(sig1).expect("no NUL"), CString::new(sig2).expect("no NUL"));
    // SAFETY: both arguments are NUL terminated strings.
    unsafe { libfuzzy::fuzzy_compare(sig1.as_ptr(), sig2.as_ptr()) }
}
