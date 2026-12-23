//! Values and optional expiry times stored by the collection backends.
//!
//! The persistent format resembles JSON but deliberately stores unescaped
//! bytes. Its decoder also accepts legacy plain values; do not substitute
//! a JSON parser or relax its fixed-width timestamp rules.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The last expiry time a record can hold, in seconds since the epoch: the
/// format has ten digits for it (the year 2286).
const LAST_EXPIRY: u64 = 9_999_999_999;

/// What precedes the two times and the value of a record.
const EXPIRY: &[u8] = b"\"__expire_\":";
const TIMEOUT: &[u8] = b"\"__timeout_\":";
const VALUE: &[u8] = b"\"__value_\":\"";

/// A record of a persistent collection. It is gone at the earlier of two
/// times: the one `expirevar` gave it, and its last write plus
/// `SecCollectionTimeout`.
#[derive(Debug, Clone, Default)]
pub struct CollectionData {
    pub(super) value: Option<Vec<u8>>,
    /// The time `expirevar` gave; a write of the value keeps it.
    pub(super) expiry: Option<SystemTime>,
    /// The last write plus the timeout it was made with; every write
    /// replaces it (a write without a timeout removes it).
    pub(super) timeout: Option<SystemTime>,
}

/// `seconds` after `now`, and no later than a record can hold.
fn after(now: SystemTime, seconds: u64) -> SystemTime {
    let last = UNIX_EPOCH + Duration::from_secs(LAST_EXPIRY);
    now.checked_add(Duration::from_secs(seconds)).map_or(last, |at| at.min(last))
}

impl CollectionData {
    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The record format of LMDB and redb.
    pub(super) fn with_value(value: &[u8]) -> Self {
        Self { value: Some(value.to_vec()), ..Self::default() }
    }

    /// Sets the value, in a write with `timeout`.
    pub fn set_value(&mut self, value: &[u8], timeout: Option<Duration>) {
        self.value = Some(value.to_vec());
        self.written(SystemTime::now(), timeout);
    }

    /// Makes the record expire in `seconds` (`expirevar`), in a write
    /// with `timeout`.
    pub fn set_expiry(&mut self, seconds: u64, timeout: Option<Duration>) {
        self.set_expiry_at(SystemTime::now(), seconds, timeout);
    }

    fn set_expiry_at(&mut self, now: SystemTime, seconds: u64, timeout: Option<Duration>) {
        self.expiry = Some(after(now, seconds));
        self.written(now, timeout);
    }

    fn written(&mut self, now: SystemTime, timeout: Option<Duration>) {
        self.timeout = timeout.map(|timeout| after(now, timeout.as_secs()));
    }

    pub fn is_expired(&self) -> bool {
        (self.expiry.is_some() || self.timeout.is_some()) && self.is_expired_at(SystemTime::now())
    }

    pub(crate) fn is_expired_at(&self, now: SystemTime) -> bool {
        [self.expiry, self.timeout].into_iter().flatten().any(|at| now >= at)
    }

    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The record format of LMDB and redb.
    pub fn serialize(&self) -> Vec<u8> {
        let mut fields = Vec::new();
        for (name, time) in [(EXPIRY, self.expiry), (TIMEOUT, self.timeout)] {
            if let Some(time) = time {
                // Ten digits, which is what the reader takes.
                let secs = time.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0).min(LAST_EXPIRY);
                fields.push([name, format!("{secs:010}").as_bytes()].concat());
            }
        }
        if let Some(value) = &self.value {
            fields.push([VALUE, value, b"\""].concat());
        }
        [b"{", fields.join(&b","[..]).as_slice(), b"}"].concat()
    }

    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The record format of LMDB and redb.
    /// Decodes a serialized record, falling back to the entire input as a
    /// plain value on any format mismatch (including `{}`).
    pub fn from_bytes(data: &[u8]) -> Self {
        Self::decode_record(data).unwrap_or_else(|| Self::with_value(data))
    }

    #[cfg_attr(not(any(feature = "lmdb", feature = "redb")), allow(dead_code))] // The record format of LMDB and redb.
    fn decode_record(data: &[u8]) -> Option<Self> {
        let mut rest = data.strip_prefix(b"{")?.strip_suffix(b"}")?;
        // The times a record has, in this order (a record written before
        // there was a timeout has none, until it is written again).
        let mut times = [None, None];
        for (time, name) in times.iter_mut().zip([EXPIRY, TIMEOUT]) {
            let Some(after_name) = rest.strip_prefix(name) else { continue };
            // Exactly ten decimal digits are consumed. Zero is treated as
            // absent and, unusually, does not consume a following comma.
            let digits = after_name.get(..10)?;
            if !digits.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let seconds: u64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
            rest = &after_name[10..];
            if seconds > 0 {
                *time = Some(UNIX_EPOCH + Duration::from_secs(seconds));
                if rest.is_empty() {
                    // Times alone: `expirevar` of a name without a value.
                    break;
                }
                rest = rest.strip_prefix(b",")?;
                if rest.is_empty() {
                    return None;
                }
            }
        }
        let [expiry, timeout] = times;
        let value = match rest {
            [] if expiry.is_some() || timeout.is_some() => None,
            _ => Some(rest.strip_prefix(VALUE)?.strip_suffix(b"\"")?.to_vec()),
        };
        Some(Self { value, expiry, timeout })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut record = CollectionData::with_value(b"abc");
        record.set_expiry(100, Some(Duration::from_secs(50)));
        let decoded = CollectionData::from_bytes(&record.serialize());
        assert_eq!(decoded.value.as_deref(), Some(&b"abc"[..]));
        assert!(decoded.timeout.is_some() && decoded.timeout < decoded.expiry);
        assert_eq!(CollectionData::from_bytes(b"plain").value.as_deref(), Some(&b"plain"[..]));
    }

    #[test]
    fn serialized_bytes_and_legacy_fallback() {
        let expiry = UNIX_EPOCH + Duration::from_secs(1_234_567_890);
        let timeout = UNIX_EPOCH + Duration::from_secs(1_234_567_000);
        for (input, value, expires, times_out) in [
            (&b"plain"[..], Some(&b"plain"[..]), None, None),
            (b"", Some(&b""[..]), None, None),
            (b"{}", Some(&b"{}"[..]), None, None),
            (b"{\"__value_\":\"\"}", Some(&b""[..]), None, None),
            (b"{\"__value_\":\"a\xff\0\"b\"}", Some(&b"a\xff\0\"b"[..]), None, None),
            (b"{\"__expire_\":1234567890}", None, Some(expiry), None),
            (b"{\"__expire_\":1234567890,\"__value_\":\"abc\"}", Some(&b"abc"[..]), Some(expiry), None),
            (b"{\"__expire_\":0000000000\"__value_\":\"abc\"}", Some(&b"abc"[..]), None, None),
            (b"{\"__timeout_\":1234567000}", None, None, Some(timeout)),
            (b"{\"__timeout_\":1234567000,\"__value_\":\"abc\"}", Some(&b"abc"[..]), None, Some(timeout)),
            (b"{\"__expire_\":1234567890,\"__timeout_\":1234567000}", None, Some(expiry), Some(timeout)),
            (
                b"{\"__expire_\":1234567890,\"__timeout_\":1234567000,\"__value_\":\"abc\"}",
                Some(&b"abc"[..]),
                Some(expiry),
                Some(timeout),
            ),
            // A value that looks like the start of a record is a value.
            (b"{\"__value_\":\"\"__timeout_\":1234567000\"}", Some(&b"\"__timeout_\":1234567000"[..]), None, None),
        ] {
            let record = CollectionData::from_bytes(input);
            assert_eq!(record.value.as_deref(), value, "{input:?}");
            assert_eq!((record.expiry, record.timeout), (expires, times_out), "{input:?}");
            // What is read is written the same (but for a time of zero).
            if !input.starts_with(b"{\"") || input.contains(&b'1') {
                assert_eq!(record.serialize(), CollectionData::from_bytes(&record.serialize()).serialize());
            }
        }
        for input in [
            &b"{\"__expire_\":123456789}"[..],
            b"{\"__expire_\":12345678901}",
            b"{\"__expire_\":123456789x}",
            b"{\"__expire_\":0000000000}",
            b"{\"__expire_\":0000000000,\"__value_\":\"x\"}",
            b"{\"__expire_\":1234567890,}",
            b"{\"__value_\":\"x\",\"__expire_\":1234567890}",
            b"{\"__value_\":x}",
            b"{\"__timeout_\":123456700}",
            b"{\"__timeout_\":1234567000,}",
            b"{\"__expire_\":1234567890,\"__timeout_\":1234567000,}",
            b"{\"__timeout_\":1234567000,\"__expire_\":1234567890}",
            b"{\"__expire_\":1234567890\"__timeout_\":1234567000}",
        ] {
            let record = CollectionData::from_bytes(input);
            assert_eq!(record.value.as_deref(), Some(input));
            assert_eq!((record.expiry, record.timeout), (None, None));
        }
        let mut record = CollectionData { value: Some(b"a\xff\0\"b".to_vec()), expiry: Some(expiry), timeout: None };
        assert_eq!(record.serialize(), b"{\"__expire_\":1234567890,\"__value_\":\"a\xff\0\"b\"}");
        record.timeout = Some(timeout);
        assert_eq!(
            record.serialize(),
            b"{\"__expire_\":1234567890,\"__timeout_\":1234567000,\"__value_\":\"a\xff\0\"b\"}"
        );
        assert_eq!(CollectionData::default().serialize(), b"{}");
        let before_epoch = Some(UNIX_EPOCH - Duration::from_secs(1));
        let before_epoch = CollectionData { value: None, expiry: before_epoch, timeout: None };
        assert_eq!(before_epoch.serialize(), b"{\"__expire_\":0000000000}");
    }

    #[test]
    fn expiry_boundaries_and_value_updates() {
        let now = UNIX_EPOCH + Duration::from_secs(3_000_000_000);
        let mut record = CollectionData::default();
        assert!(!record.is_expired_at(now));
        for seconds in [0, 1, u64::from(u32::MAX), 10_000_000_000, u64::MAX] {
            record.set_expiry_at(now, seconds, None);
            assert_eq!(record.is_expired_at(now), seconds == 0);
            // What is written is read back the same.
            record.set_value(b"v", None);
            let read = CollectionData::from_bytes(&record.serialize());
            assert_eq!((read.value.as_deref(), read.expiry), (Some(&b"v"[..]), record.expiry), "{seconds}");
            record.value = None;
            let expiry = record.expiry.unwrap();
            assert!(record.is_expired_at(expiry));
            assert!(!record.is_expired_at(expiry - Duration::from_nanos(1)));
            record.set_value(b"", None);
            assert_eq!(record.value.as_deref(), Some(&b""[..]));
            assert_eq!(record.expiry, Some(expiry));
        }
    }

    /// A record is gone when it has not been written for as long as the
    /// timeout of its last write, or when its `expirevar` time comes,
    /// whichever is first.
    #[test]
    fn a_record_times_out_after_its_last_write() {
        let now = UNIX_EPOCH + Duration::from_secs(3_000_000_000);
        let in_seconds = |seconds| now + Duration::from_secs(seconds);
        let hour = Some(Duration::from_secs(3600));
        let mut record = CollectionData::with_value(b"1");
        record.written(now, hour);
        assert!(!record.is_expired_at(in_seconds(3599)));
        assert!(record.is_expired_at(in_seconds(3600)));
        // A write starts the hour again; the time is stored.
        record.written(in_seconds(3000), hour);
        let mut record = CollectionData::from_bytes(&record.serialize());
        assert!(!record.is_expired_at(in_seconds(6599)));
        assert!(record.is_expired_at(in_seconds(6600)));
        // `expirevar` is a write, and the earlier of the two times counts.
        record.set_expiry_at(in_seconds(6000), 60, hour);
        assert!(!record.is_expired_at(in_seconds(6059)));
        assert!(record.is_expired_at(in_seconds(6060)));
        record.set_expiry_at(in_seconds(6000), 7200, hour);
        assert!(!record.is_expired_at(in_seconds(9599)));
        assert!(record.is_expired_at(in_seconds(9600)));
        // A write without a timeout leaves the `expirevar` time alone.
        record.written(in_seconds(6000), None);
        assert!(!record.is_expired_at(in_seconds(13_199)));
        assert!(record.is_expired_at(in_seconds(13_200)));
        // The longest timeout is within what a record holds.
        record.written(now, Some(Duration::MAX));
        assert_eq!(CollectionData::from_bytes(&record.serialize()).timeout, record.timeout);
    }
}
