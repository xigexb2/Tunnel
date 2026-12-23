//! Finding the next byte of a small set, the search the decoders and the
//! comment transformations spend most of their time in.

/// How many bytes are read one at a time before a vector search: the
/// setup of `memchr` costs more than it saves when the byte is near, as it
/// is in a value dense with escapes or comments.
const NEAR: usize = 4;

/// The position of the first byte of `haystack` that is in `set`.
///
/// For one to three bytes the bytes after the first [`NEAR`] are searched
/// with `memchr`; a larger set is searched one byte at a time.
#[inline]
pub fn first_of(set: &[u8], haystack: &[u8]) -> Option<usize> {
    let near = haystack.len().min(NEAR);
    // Not `set.contains`: for bytes that is a call to a search of its own,
    // where this compares with each byte of `set` (a constant once inlined).
    let in_set = |byte: &u8| set.iter().any(|s| s == byte);
    if let Some(at) = haystack[..near].iter().position(in_set) {
        return Some(at);
    }
    let far = &haystack[near..];
    match *set {
        [a] => memchr::memchr(a, far),
        [a, b] => memchr::memchr2(a, b, far),
        [a, b, c] => memchr::memchr3(a, b, c, far),
        _ => far.iter().position(in_set),
    }
    .map(|at| near + at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    #[test]
    fn finds_what_a_plain_search_finds() {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..20_000 {
            let len = rng.random_range(0..80);
            // Few distinct bytes, so that the set is found near and far.
            let haystack: Vec<u8> = (0..len).map(|_| rng.random_range(b'a'..=b'z')).collect();
            let set: Vec<u8> = (0..rng.random_range(0..=5)).map(|_| rng.random_range(b'a'..=b'z')).collect();
            let expected = haystack.iter().position(|byte| set.contains(byte));
            assert_eq!(first_of(&set, &haystack), expected, "{set:?} in {haystack:?}");
        }
    }
}
