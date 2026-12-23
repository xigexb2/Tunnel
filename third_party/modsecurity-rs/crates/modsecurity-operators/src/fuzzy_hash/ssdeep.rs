//! ssdeep fuzzy hashes (context triggered piecewise hashing), for
//! `@fuzzyHash`: the hash of a value, and how similar two hashes are.
//!
//! Written from the published description of the algorithm (J. Kornblum,
//! "Identifying almost identical files using context triggered piecewise
//! hashing", DFRWS 2006, and the ssdeep documentation), and checked against
//! libfuzzy, the C library of ssdeep 2.14, on generated inputs: the same
//! hashes, the same scores, and the same answers to malformed hashes
//! (`compared_with_libfuzzy` here, with libfuzzy from
//! `modsecurity_native::testing`, when the `compare-libfuzzy` feature is on).
//!
//! A hash is `blocksize:digest1:digest2`. A rolling hash of the last seven
//! bytes ends a piece of the input wherever its value, at the block size,
//! is the block size less one; each piece gives one base64 character (an
//! FNV hash of the piece). `digest1` is made at the block size, `digest2`
//! at twice it. The block size is 3 times a power of two: the smallest at
//! which 64 pieces cover the input, halved while `digest1` has fewer than
//! 32 pieces.

use std::borrow::Cow;

/// The bytes the rolling hash covers, and the length of the substring two
/// digests must share to be compared.
const WINDOW: usize = 7;
/// The smallest block size.
const MIN_BLOCK: u64 = 3;
/// The longest digest (`digest2` is at most half of it).
const LEN: usize = 64;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// The FNV hash of a piece: its start, and its multiplier.
const PIECE_INIT: u32 = 0x2802_1967;
const PIECE_PRIME: u32 = 0x0100_0193;

/// The rolling hash of the last WINDOW bytes: their sum, their sum weighted
/// by position, and a shift-xor of them.
#[derive(Default)]
struct Roll {
    window: [u8; WINDOW],
    at: usize,
    sum: u32,
    weighted: u32,
    shifted: u32,
}

impl Roll {
    fn push(&mut self, c: u8) {
        let c32 = u32::from(c);
        self.weighted = self.weighted.wrapping_sub(self.sum).wrapping_add(WINDOW as u32 * c32);
        self.sum = self.sum.wrapping_add(c32).wrapping_sub(u32::from(self.window[self.at]));
        self.window[self.at] = c;
        self.at = if self.at + 1 == WINDOW { 0 } else { self.at + 1 };
        self.shifted = (self.shifted << 5) ^ c32;
    }

    fn value(&self) -> u32 {
        self.sum.wrapping_add(self.weighted).wrapping_add(self.shifted)
    }
}

fn piece(h: u32, c: u8) -> u32 {
    h.wrapping_mul(PIECE_PRIME) ^ u32::from(c)
}

/// A digest being made at the block size `3 << level`: the hash of the
/// piece since the last boundary, and the characters so far (at most
/// `limit - 1` from boundaries: once there are that many, the last piece
/// runs to the end of the input).
struct Digest {
    level: u32,
    limit: usize,
    piece: u32,
    chars: Vec<u8>,
}

impl Digest {
    fn new(level: u32, limit: usize) -> Self {
        Digest { level, limit, piece: PIECE_INIT, chars: Vec::with_capacity(limit) }
    }

    fn boundary(&mut self) {
        if self.chars.len() < self.limit - 1 {
            self.chars.push(B64[(self.piece % 64) as usize]);
            self.piece = PIECE_INIT;
        }
    }

    /// The character of the last piece, unless the input ended on a
    /// boundary (the rolling hash is then 0).
    fn finish(&mut self, rest: bool) {
        if rest {
            self.chars.push(B64[(self.piece % 64) as usize]);
        }
    }
}

/// The digests of one block size: `digest1`, `digest2`, and how many
/// characters of `digest1` came from boundaries (not from the last piece).
type Digests = (Vec<u8>, Vec<u8>, usize);

/// The digests of `buf` at the block sizes `3 << (k - 1)` and `3 << k` (`k`
/// at least 1), in one pass: most inputs need one of the two.
fn digests(buf: &[u8], k: u32) -> [Digests; 2] {
    // digest1 at k-1 and k; digest2 (digest1 of the next size, cut to half
    // the length) at k and k+1.
    let mut d = [Digest::new(k - 1, LEN), Digest::new(k, LEN), Digest::new(k, LEN / 2), Digest::new(k + 1, LEN / 2)];
    let mut roll = Roll::default();
    for &c in buf {
        roll.push(c);
        for x in d.iter_mut() {
            x.piece = piece(x.piece, c);
        }
        // A boundary at the block size 3 << j is where the rolling hash is
        // that less one: its value plus one is 3 times a multiple of 2^j.
        // (A cheaper test than a division by each block size.)
        let next = u64::from(roll.value()) + 1;
        if next % 3 == 0 {
            let j = (next / 3).trailing_zeros();
            for x in d.iter_mut().filter(|x| x.level <= j) {
                x.boundary();
            }
        }
    }
    let rest = roll.value() != 0;
    let [mut below, mut at, mut below2, mut at2] = d;
    let boundaries = (below.chars.len(), at.chars.len());
    for x in [&mut below, &mut at, &mut below2, &mut at2] {
        x.finish(rest);
    }
    [(below.chars, below2.chars, boundaries.0), (at.chars, at2.chars, boundaries.1)]
}

/// The ssdeep hash of `buf` (what libfuzzy's `fuzzy_hash_buf` gives).
pub(crate) fn hash(buf: &[u8]) -> Vec<u8> {
    let text = |level: u32, (d1, d2, _): Digests| {
        let mut h = format!("{}:", MIN_BLOCK << level).into_bytes();
        h.extend_from_slice(&d1);
        h.push(b':');
        h.extend_from_slice(&d2);
        h
    };
    let mut k = 0u32;
    while (MIN_BLOCK << k).saturating_mul(LEN as u64) < buf.len() as u64 {
        k += 1;
    }
    loop {
        let [below, at] = digests(buf, k.max(1));
        if k == 0 {
            return text(0, below);
        }
        if at.2 >= LEN / 2 {
            return text(k, at);
        }
        if k == 1 || below.2 >= LEN / 2 {
            return text(k - 1, below);
        }
        k -= 2;
    }
}

/// The block size at the start of a hash, read as C's `strtoul` reads a
/// decimal number (libfuzzy reads it so): white space and a sign may come
/// before the digits, a negative number wraps around, one too large is the
/// largest. The rest of the hash after the digits.
fn block_size(s: &[u8]) -> Option<(u64, &[u8])> {
    let s = &s[s.iter().take_while(|&&c| matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')).count()..];
    let (negative, s) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let digits = s.iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let value = s[..digits].iter().try_fold(0u64, |v, &d| v.checked_mul(10)?.checked_add(u64::from(d - b'0')));
    let value = match value {
        Some(v) if negative => v.wrapping_neg(),
        Some(v) => v,
        None => u64::MAX,
    };
    Some((value, &s[digits..]))
}

/// The two digests after the block size: from the first `:` to the next
/// one, then to a `,` (a hash file may name the file after it) or the end.
/// Their bytes are not checked, nor their length, as libfuzzy does not.
fn parts(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = &rest[rest.iter().position(|&c| c == b':')? + 1..];
    let colon = rest.iter().position(|&c| c == b':')?;
    let (d1, d2) = (&rest[..colon], &rest[colon + 1..]);
    Some((d1, &d2[..d2.iter().position(|&c| c == b',').unwrap_or(d2.len())]))
}

/// Whether the byte at `i` is the fourth or later of a run.
fn in_long_run(s: &[u8], i: usize) -> bool {
    i >= 3 && s[i] == s[i - 1] && s[i] == s[i - 2] && s[i] == s[i - 3]
}

/// `s` with runs of more than three identical bytes cut to three (most
/// digests have none: `s` itself).
fn without_long_runs(s: &[u8]) -> Cow<'_, [u8]> {
    if !(3..s.len()).any(|i| in_long_run(s, i)) {
        return Cow::Borrowed(s);
    }
    Cow::Owned((0..s.len()).filter(|&i| !in_long_run(s, i)).map(|i| s[i]).collect())
}

/// The WINDOW bytes at the start of `w`, as one number.
fn packed(w: &[u8]) -> u64 {
    w[..WINDOW].iter().fold(0, |v, &c| v << 8 | u64::from(c))
}

/// Whether `a` and `b` have WINDOW bytes in a row in common.
fn common_window(a: &[u8], b: &[u8]) -> bool {
    if a.len() < WINDOW || b.len() < WINDOW {
        return false;
    }
    let ours: Vec<u64> = a.windows(WINDOW).map(packed).collect();
    b.windows(WINDOW).map(packed).any(|v| ours.contains(&v))
}

/// The edit distance of `a` and `b` where an insertion or a deletion costs
/// 1 and a change 2: `|a| + |b|` less twice their longest common
/// subsequence.
fn distance(a: &[u8], b: &[u8]) -> usize {
    match a.len() {
        0 => b.len(),
        1..=64 => a.len() + b.len() - 2 * lcs_short(a, b),
        _ => distance_table(a, b),
    }
}

/// The length of the longest common subsequence of `a` (at most 64 bytes:
/// one bit each) and `b`, by the bit-vector method of Allison and Dix.
fn lcs_short(a: &[u8], b: &[u8]) -> usize {
    let mut matches = [0u64; 256];
    for (i, &c) in a.iter().enumerate() {
        matches[usize::from(c)] |= 1 << i;
    }
    let all = if a.len() == 64 { u64::MAX } else { (1u64 << a.len()) - 1 };
    let mut v = all;
    for &c in b {
        let u = v & matches[usize::from(c)];
        v = (v.wrapping_add(u) | (v - u)) & all;
    }
    (!v & all).count_ones() as usize
}

/// [`distance`] by the table, for longer digests (only malformed hashes
/// have them).
fn distance_table(a: &[u8], b: &[u8]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let change = prev[j - 1] + if a[i - 1] == b[j - 1] { 0 } else { 2 };
            cur[j] = change.min(prev[j] + 1).min(cur[j - 1] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// The similarity (0 to 100) of two digests made at the block size `bs`:
/// 0 without WINDOW bytes in common, else from their edit distance
/// relative to their lengths, at most what so few pieces can show for a
/// small block size.
fn score(a: &[u8], b: &[u8], bs: u64) -> u32 {
    if !common_window(a, b) {
        return 0;
    }
    let scaled = distance(a, b) as u64 * LEN as u64 / (a.len() + b.len()) as u64;
    let percent = 100 * scaled / LEN as u64;
    if percent >= 100 {
        return 0;
    }
    let score = 100 - percent;
    if bs >= (99 + WINDOW as u64) / WINDOW as u64 * MIN_BLOCK {
        return score as u32;
    }
    score.min(bs / MIN_BLOCK * a.len().min(b.len()) as u64) as u32
}

/// The similarity (0 to 100) of two hashes (what libfuzzy's
/// `fuzzy_compare` gives): 0 when their block sizes are not equal or one
/// twice the other, -1 when one cannot be read.
pub(crate) fn compare(x: &[u8], y: &[u8]) -> i32 {
    let (Some((bs1, rest1)), Some((bs2, rest2))) = (block_size(x), block_size(y)) else {
        return -1;
    };
    // The block sizes are compared before the digests are read.
    let doubles = |a: u64, b: u64| a.checked_mul(2) == Some(b);
    if bs1 != bs2 && !doubles(bs1, bs2) && !doubles(bs2, bs1) {
        return 0;
    }
    let (Some((a1, a2)), Some((b1, b2))) = (parts(rest1), parts(rest2)) else {
        return -1;
    };
    let (a1, a2, b1, b2) = (without_long_runs(a1), without_long_runs(a2), without_long_runs(b1), without_long_runs(b2));
    if bs1 == bs2 && a1 == b1 && a2 == b2 {
        return 100;
    }
    let score = if bs1 == bs2 {
        score(&a1, &b1, bs1).max(score(&a2, &b2, bs1.wrapping_mul(2)))
    } else if doubles(bs1, bs2) {
        score(&a2, &b1, bs2)
    } else {
        score(&a1, &b2, bs1)
    };
    score as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// `n` words of a request, picked at random.
    fn words(n: usize) -> Vec<u8> {
        let mut rng = StdRng::seed_from_u64(7);
        let words =
            ["select", "union", "from", "where", "id", "=", "1", "or", "and", "<script>", "alert", "(", ")", "'"];
        (0..n).map(|_| words[rng.random_range(0..words.len())]).collect::<Vec<_>>().join(" ").into_bytes()
    }

    const FOX: &[u8] = b"the quick brown fox jumps over the lazy dog, again and again and again";

    /// Hashes that libfuzzy gives (`compared_with_libfuzzy` checks every
    /// other).
    #[test]
    fn hashes() {
        let text = words(2000);
        let mut edited = text.clone();
        edited.splice(5000..5010, b"0123456789xyz".iter().copied());
        let mut rng = StdRng::seed_from_u64(8);
        let random: Vec<u8> = (0..20_000).map(|_| rng.random()).collect();
        for (value, expected) in [
            (&b""[..], "3::"),
            (b"abc", "3:uG:uG"),
            (FOX, "3:UkLKKIUKacyClxmEsLFmEsLn:UAIGGlUEsUEsL"),
            (&text, "192:HrTij6snNRedxwcZzfVGcnT14LCYHYyyq:LAn4ZtT6b4yyq"),
            (&edited, "192:HrTij6snNRedxwcZzfVGlnT14LCYHYyyq:LAn4Ztw6b4yyq"),
            (
                &text[..text.len() * 3 / 4],
                "96:zLyo54fmdiHMEFGfHatWC1+sOINr6B4D8VZOWSUwwEetu7EZzD7xbGRCUIkgNfIC:HrTij6snNRedxwcZzfVGcnT13",
            ),
            (&random, "384:f+W/4DcNiHTYBcBSwCKjVauA9WREH8/1syflk9LTe5C0JTAgR6:G83PcBSwCKjouA9329M+A66"),
        ] {
            assert_eq!(String::from_utf8(hash(value)).unwrap(), expected, "{} bytes", value.len());
        }
    }

    /// Scores that libfuzzy gives, malformed hashes included (-1).
    #[test]
    fn scores() {
        let text = b"192:HrTij6snNRedxwcZzfVGcnT14LCYHYyyq:LAn4ZtT6b4yyq";
        let fox = b"3:UkLKKIUKacyClxmEsLFmEsLn:UAIGGlUEsUEsL";
        for (x, y, expected) in [
            (&text[..], &b"192:HrTij6snNRedxwcZzfVGlnT14LCYHYyyq:LAn4Ztw6b4yyq"[..], 99),
            (
                text,
                b"96:zLyo54fmdiHMEFGfHatWC1+sOINr6B4D8VZOWSUwwEetu7EZzD7xbGRCUIkgNfIC:HrTij6snNRedxwcZzfVGcnT13",
                83,
            ),
            (text, text, 100),
            (text, fox, 0),
            (b"6:abcdefgh:abcd", b"3:xxxxx:abcdefgh", 16),
            (b"3:abc:def:ghi", b"3:abc:def:ghi", 100),
            (b"3:abc", fox, -1),
            (b"", fox, -1),
        ] {
            assert_eq!(compare(x, y), expected, "{} / {}", x.escape_ascii(), y.escape_ascii());
        }
    }
}

/// The Rust ssdeep against libfuzzy on generated inputs (`compare-libfuzzy`
/// feature, with libfuzzy installed).
#[cfg(all(test, feature = "compare-libfuzzy"))]
mod compared_with_libfuzzy {
    use super::*;
    use modsecurity_native::testing::{fuzzy_compare, fuzzy_hash_buf};
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// A value of the kinds `@fuzzyHash` sees: random bytes, a repeated
    /// word, text made of request-like words; of any size up to 400 KB.
    fn value(rng: &mut StdRng) -> Vec<u8> {
        let len = match rng.random_range(0..4) {
            0 => rng.random_range(0..64),
            1 => rng.random_range(0..4096),
            2 => rng.random_range(0..65536),
            _ => rng.random_range(0..400_000),
        };
        match rng.random_range(0..3) {
            0 => (0..len).map(|_| rng.random()).collect(),
            1 => {
                let word: Vec<u8> = (0..rng.random_range(1..20)).map(|_| rng.random_range(b'a'..=b'z')).collect();
                word.iter().cycle().take(len).copied().collect()
            }
            _ => {
                let words = ["select ", "from ", "union ", "<script>", "admin ", "1=1 ", "\n", "../", "%27"];
                let mut v = Vec::with_capacity(len);
                while v.len() < len {
                    v.extend_from_slice(words[rng.random_range(0..words.len())].as_bytes());
                }
                v.truncate(len);
                v
            }
        }
    }

    /// `v` with a few bytes changed, removed or added.
    fn edited(rng: &mut StdRng, v: &[u8]) -> Vec<u8> {
        let mut e = v.to_vec();
        for _ in 0..rng.random_range(0..=(v.len() / 50).max(1)) {
            if e.is_empty() {
                break;
            }
            let i = rng.random_range(0..e.len());
            match rng.random_range(0..3) {
                0 => e[i] = rng.random(),
                1 => {
                    e.remove(i);
                }
                _ => e.insert(i, rng.random()),
            }
        }
        e
    }

    fn same_hash(v: &[u8]) {
        assert_eq!(hash(v), fuzzy_hash_buf(v).unwrap(), "{} bytes", v.len());
    }

    fn same_score(x: &[u8], y: &[u8]) -> i32 {
        let expected = fuzzy_compare(x, y);
        assert_eq!(compare(x, y), expected, "{:?} / {:?}", String::from_utf8_lossy(x), String::from_utf8_lossy(y));
        expected
    }

    /// The hashes of libfuzzy: values of every length to 2000 bytes, and
    /// of all kinds and sizes, with edited copies.
    #[test]
    fn the_hashes_of_libfuzzy() {
        let mut rng = StdRng::seed_from_u64(1);
        for len in 0..2000usize {
            same_hash(&(0..len).map(|_| rng.random()).collect::<Vec<u8>>());
            same_hash(&(0..len).map(|i| (i % 7) as u8).collect::<Vec<u8>>());
        }
        for _ in 0..300 {
            let v = value(&mut rng);
            same_hash(&v);
            same_hash(&edited(&mut rng, &v));
        }
    }

    /// The scores of libfuzzy: similar values, values at the next block
    /// size (half and twice as long), unrelated ones, and hash file lines
    /// (`hash,"file"`, a carriage return at the end).
    #[test]
    fn the_scores_of_libfuzzy() {
        let mut rng = StdRng::seed_from_u64(2);
        let mut nonzero = 0;
        let mut earlier: Vec<Vec<u8>> = Vec::new();
        for _ in 0..400 {
            let v = value(&mut rng);
            let mut longer = v.clone();
            longer.extend_from_slice(&edited(&mut rng, &v));
            let [a, b, half, twice] = [&v, &edited(&mut rng, &v), &v[..v.len() / 2].to_vec(), &longer].map(|v| hash(v));
            let other = earlier.get(rng.random_range(0..earlier.len().max(1))).cloned().unwrap_or_default();
            let line = [&b[..], b",\"/some/file\""].concat();
            let crlf = [&b[..], b"\r"].concat();
            for (x, y) in
                [(&a, &b), (&a, &half), (&half, &a), (&a, &twice), (&twice, &a), (&a, &other), (&line, &a), (&crlf, &a)]
            {
                nonzero += usize::from(same_score(x, y) > 0);
            }
            earlier.push(a);
        }
        assert!(nonzero > 1000, "{nonzero}");
    }

    /// libfuzzy's answers to hashes it reads loosely or refuses: generated
    /// strings of the characters of a hash, after a block size or not.
    #[test]
    fn the_answers_of_libfuzzy_to_malformed_hashes() {
        let mut rng = StdRng::seed_from_u64(3);
        let alphabet = b"0123456789::,,+- \r\nabcABC/+xyzzzzz";
        let prefixes = ["3:", "6:", "12:", "03:", "1536:", "4:", " 3:", "+3:", "-3:", "-6:", ""];
        let string = |rng: &mut StdRng| {
            let mut s = prefixes[rng.random_range(0..prefixes.len())].as_bytes().to_vec();
            s.extend((0..rng.random_range(0..24)).map(|_| alphabet[rng.random_range(0..alphabet.len())]));
            s
        };
        for _ in 0..20_000 {
            let (x, y) = (string(&mut rng), string(&mut rng));
            same_score(&x, &y);
            same_score(&x, &x);
        }
        let good = hash(b"the quick brown fox jumps over the lazy dog, again and again and again");
        for odd in [
            &b"ssdeep,1.1--blocksize:hash:hash,filename"[..],
            b"",
            b"3:abc",
            b"3:abc:def:ghi",
            b"3a:b:c",
            b"\t3:a:b",
            b"- 3::",
            b"18446744073709551616:a:b",
            b"-18446744073709551613:abcdefgh:abcd",
            &[b"3:".as_slice(), &[b'a'; 70], b":", &[b'b'; 70]].concat(),
            &[b"3:".as_slice(), &[b'a'; 70], b"xyzxyzxyz:", &[b'b'; 70]].concat(),
        ] {
            same_score(odd, &good);
            same_score(&good, odd);
            same_score(odd, odd);
        }
    }
}
