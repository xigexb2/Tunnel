//! SQL injection detection.
//!
//! The input is tokenized as SQL, the tokens are folded down to the few
//! that carry structure, and the sequence of their kinds, the fingerprint,
//! is looked up in a database of sequences seen in attacks. Because an
//! injected value may land inside a string literal, the input is also
//! scanned as if it began with a single or double quote, and inputs with
//! MySQL-style comments are scanned again under MySQL's comment rules.

mod fingerprints;
mod fold;
mod keywords;
#[cfg(test)]
mod suite_tests;
mod token;
mod tokenizer;

use std::fmt;

use fold::{Folded, MAX_TOKENS, fold};
use token::{Kind, Token};
use tokenizer::Tokenizer;
pub use tokenizer::{Dialect, Quote};

/// The kinds of the folded tokens, in libinjection's notation: `s&1o` is a
/// string, a logic operator, a number and an operator, as in `' or 1=`.
///
/// Two kinds have the same letter, in the two cases: `t` is an SQL type
/// and `T` a statement keyword of Transact-SQL. A fingerprint shows them
/// as they are, but the database of known fingerprints is in upper case,
/// as libinjection's: there the two are one symbol.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint {
    len: u8,
    symbols: [u8; MAX_TOKENS],
}

impl Fingerprint {
    fn new(tokens: &[Token]) -> Self {
        let mut symbols = [0; MAX_TOKENS];
        for (slot, token) in symbols.iter_mut().zip(tokens) {
            *slot = token.kind.symbol();
        }
        Self { len: tokens.len().min(MAX_TOKENS) as u8, symbols }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.symbols[..usize::from(self.len)]
    }

    /// Whether this sequence is in the database of attack fingerprints.
    fn is_known_attack(&self) -> bool {
        let mut upper = [0; MAX_TOKENS];
        for (dst, src) in upper.iter_mut().zip(self.as_bytes()) {
            *dst = src.to_ascii_uppercase();
        }
        fingerprints::FINGERPRINTS.binary_search(&&upper[..self.as_bytes().len()]).is_ok()
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(std::str::from_utf8(self.as_bytes()).unwrap_or("?"))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// Why an input was judged to be SQL injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub fingerprint: Fingerprint,
    /// The string context in which the input became SQL.
    pub quote: Quote,
    pub dialect: Dialect,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} fingerprint in {}", self.fingerprint, self.quote)?;
        if self.dialect == Dialect::Mysql {
            f.write_str(" (mysql)")?;
        }
        Ok(())
    }
}

impl fmt::Display for Quote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Quote::None => "bare context",
            Quote::Single => "single-quoted context",
            Quote::Double => "double-quoted context",
        })
    }
}

/// Returns why `input` would be SQL injection, or `None` when it is not.
pub fn detect_sqli(input: &[u8]) -> Option<Finding> {
    if input.is_empty() {
        return None;
    }
    let scan_both_dialects = |quote| {
        let ansi = scan(input, quote, Dialect::Ansi);
        ansi.finding.or_else(|| ansi.mysql_hint.then(|| scan(input, quote, Dialect::Mysql).finding).flatten())
    };

    scan_both_dialects(Quote::None)
        .or_else(|| input.contains(&b'\'').then(|| scan_both_dialects(Quote::Single)).flatten())
        .or_else(|| input.contains(&b'"').then(|| scan(input, Quote::Double, Dialect::Mysql).finding).flatten())
}

/// What one reading of the input gave.
struct Scan {
    finding: Option<Finding>,
    /// Whether the input had `--x` or `#`, which MySQL reads otherwise.
    mysql_hint: bool,
}

/// Reads `input` as if it landed in `quote`, with the comments of `dialect`.
fn scan(input: &[u8], quote: Quote, dialect: Dialect) -> Scan {
    let mut tokenizer = Tokenizer::new(input, quote, dialect);
    let (fingerprint, tokens) = fingerprint(&mut tokenizer);
    let found = fingerprint.is_known_attack() && !whitelisted(input, &tokens, fingerprint, tokenizer.count);
    Scan { finding: found.then_some(Finding { fingerprint, quote, dialect }), mysql_hint: tokenizer.mysql_hint }
}

/// Folds the input and reads off its fingerprint. The folded tokens come
/// with it.
fn fingerprint(tokenizer: &mut Tokenizer<'_>) -> (Fingerprint, Folded) {
    let mut tokens = fold(tokenizer);
    // PHP's backtick operator: an unclosed, empty backtick at the end is a
    // comment in practice.
    if let [.., _, _, last] = &mut *tokens
        && last.kind == Kind::Bareword
        && last.open == Some(b'`')
        && last.close.is_none()
        && last.text.is_empty()
    {
        last.kind = Kind::Comment;
    }
    if tokens.iter().any(|t| t.kind == Kind::Evil) {
        tokens.truncate(0);
        tokens.push(Token::new(Kind::Evil, 0, b"X"));
    }
    (Fingerprint::new(&tokens), tokens)
}

/// Whether a known-attack fingerprint is benign after all. Fingerprints of
/// two or three tokens are too short to be sure about and are judged again
/// on the tokens themselves.
fn whitelisted(input: &[u8], tokens: &[Token], fp: Fingerprint, total_tokens: usize) -> bool {
    let fp = fp.as_bytes();
    // SQL Server's audit log skips anything mentioning sp_password.
    if fp.len() > 1 && tokens[fp.len() - 1].kind == Kind::Comment && input.windows(11).any(|w| w == b"sp_password") {
        return false;
    }
    match fp.len() {
        2 => whitelisted_pair(input, tokens, total_tokens),
        3 => whitelisted_triple(tokens, fp, total_tokens),
        _ => false,
    }
}

fn whitelisted_pair(input: &[u8], tokens: &[Token], total_tokens: usize) -> bool {
    let is_alnum = |at: Option<usize>| at.and_then(|i| input.get(i)).is_some_and(u8::is_ascii_alphanumeric);
    let (first, second) = (&tokens[0], &tokens[1]);
    if second.kind == Kind::Union {
        // `1 union` alone is common in normal input; with folding or
        // comments around it, it is an attack.
        return total_tokens == 2;
    }
    if second.text.first() == Some(&b'#') {
        return true;
    }
    if first.kind == Kind::Bareword && second.kind == Kind::Comment && second.text.first() != Some(&b'/') {
        return true;
    }
    if first.kind == Kind::Number && second.kind == Kind::Comment {
        if second.text.first() == Some(&b'/') {
            return false;
        }
        let after = first.pos + first.len;
        if total_tokens > 2 {
            // Folding ate something after the number. `1*1--` is an attack
            // hiding arithmetic, but `1611-IioXXIG--` is an identifier and
            // `1,1--` a list: a separator followed by a letter is not SQL.
            return match input.get(after) {
                Some(b'-' | b'/') => is_alnum(Some(after + 1)) && !input[after + 1].is_ascii_digit(),
                Some(b',') => true,
                _ => false,
            };
        }
        // `1234-ABCDEF--` is a base64-ish value, `1234 --` is an attack:
        // the number must end at whitespace or a comment opener.
        return !match input.get(after) {
            None => true,
            Some(&b) if b <= 32 => true,
            Some(b'/') => input.get(after + 1) == Some(&b'*'),
            Some(b'-') => input.get(after + 1) == Some(&b'-'),
            Some(_) => false,
        };
    }
    // Many people write `--` in prose; only a bare trailing `--` counts.
    second.text.len() > 2 && second.text[0] == b'-'
}

fn whitelisted_triple(tokens: &[Token], fp: &[u8], total_tokens: usize) -> bool {
    match fp {
        b"sos" | b"s&s" => {
            // `foo' + 'bar` with no quote at either end means the input
            // closes one string and opens another; anything else is prose.
            let (a, c) = (&tokens[0], &tokens[2]);
            let breaks_out = a.open.is_none() && c.close.is_none() && a.close == c.open;
            // `'='`, `'*'`, `'LIKE'` and even `'IS'` (with `\N`) all change a
            // WHERE clause through MySQL's implicit conversions, but NOT
            // cannot sit between two values, so `STOCKING "NOT" STUFFER` is
            // prose.
            !breaks_out || tokens[1].text_is(b"NOT")
        }
        // `sexy and 17` is prose, `sexy and 17<18` is not.
        b"s&n" | b"n&1" | b"1&1" | b"1&v" | b"1&s" => total_tokens == 3,
        _ if tokens[1].kind == Kind::Keyword => {
            // Only `INTO OUTFILE` and `INTO DUMPFILE` are dangerous here.
            !(tokens[1].text.len() >= 5 && tokens[1].text[..4].eq_ignore_ascii_case(b"INTO"))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(input: &[u8]) -> String {
        detect_sqli(input).map(|f| f.to_string()).unwrap_or_default()
    }

    /// The fingerprints are searched by halving, with the symbols in
    /// upper case: they are in order, without one twice, in upper case,
    /// and of one to five symbols.
    #[test]
    fn the_fingerprints_are_as_they_are_searched() {
        let known = fingerprints::FINGERPRINTS;
        assert!(known.windows(2).all(|w| w[0] < w[1]));
        for fingerprint in known {
            assert!((1..=MAX_TOKENS).contains(&fingerprint.len()), "{}", fingerprint.escape_ascii());
            assert_eq!(fingerprint.to_ascii_uppercase(), *fingerprint, "{}", fingerprint.escape_ascii());
        }
    }

    #[test]
    fn classic_payloads() {
        assert_eq!(reason(b"1' OR '1'='1"), "s&sos fingerprint in single-quoted context");
        assert_eq!(
            reason(b"' UNION SELECT username, password FROM users--"),
            "sUEnk fingerprint in single-quoted context"
        );
        assert_eq!(reason(b"1; DROP TABLE users"), "1;Tnn fingerprint in bare context");
        assert_eq!(reason(b"1 or 1=1"), "1&1 fingerprint in bare context");
        assert_eq!(reason(b"foo\" + \"bar"), "sos fingerprint in double-quoted context (mysql)");
        assert_eq!(reason(b"1*1--"), "1c fingerprint in bare context");
    }

    #[test]
    fn benign_text() {
        assert_eq!(reason(b"hello world"), "");
        assert_eq!(reason(b""), "");
        assert_eq!(reason(b"O'Brien"), "");
        assert_eq!(reason(b"rock 'n' roll"), "");
        assert_eq!(reason(b"1 union"), "");
        assert_eq!(reason(b"sexy and 17"), "");
        assert_eq!(reason(b"1234-ABCDEF--"), "");
    }

    #[test]
    fn operators_that_cannot_be_binary_are_prose() {
        assert_eq!(reason(b"CHRISTMAS STOCKING \"NOT\" STUFFER"), "");
        // Anything MySQL can evaluate between two strings still counts.
        assert_eq!(reason(b"\"*\""), "sos fingerprint in double-quoted context (mysql)");
        assert_eq!(reason(b"' is \\N = '"), "sos fingerprint in single-quoted context");
        assert_eq!(reason(b"1 'or' 1"), "s&s fingerprint in single-quoted context");
    }

    #[test]
    fn identifiers_ending_in_dashes_are_not_comments() {
        assert_eq!(reason(b"1611-IioXXIG1ti8rspL2vbXFy--"), "");
        assert_eq!(reason(b"1611/IioXXIG1ti8rspL2vbXFy--"), "");
        assert_eq!(reason(b"1,1--"), "");
        assert_eq!(reason(b"1-1--"), "1c fingerprint in bare context");
    }

    #[test]
    fn mysql_comments_trigger_a_second_pass() {
        assert_eq!(reason(b"1 or 1=1#"), "1&1c fingerprint in bare context (mysql)");
        assert!(reason(b"1' or 1=1 --x").contains("single-quoted"));
    }

    /// A value of ASCII letters and digits only is never SQL injection:
    /// the engine does not give such values to `@detectSQLi` at all
    /// (`never_matches_plain`), so this must hold.
    ///
    /// Why it holds: without a quote, a space or an operator, such a
    /// value is numbers and then at most one word, which runs to its end.
    /// The fingerprints that can come of it are `1`s, at most one `n`
    /// before them (`0x` or `0b` without digits), and one keyword kind.
    /// The only known one is `1U` (`1union`), and with its two tokens it
    /// is on the whitelist. The test tries every value of up to three
    /// characters, and up to two numbers, in every way to write one,
    /// before every keyword of the table and before a word that is none.
    #[test]
    fn a_value_of_letters_and_digits_is_never_sqli() {
        let alphabet: Vec<u8> = (b'0'..=b'9').chain(b'a'..=b'z').chain(b'A'..=b'Z').collect();
        let mut values: Vec<Vec<u8>> = vec![Vec::new()];
        for _ in 0..3 {
            let longer: Vec<Vec<u8>> =
                values.iter().flat_map(|v| alphabet.iter().map(move |&c| [&v[..], &[c]].concat())).collect();
            for value in &longer {
                assert_eq!(detect_sqli(value), None, "{}", value.escape_ascii());
            }
            values = longer;
        }

        // Numbers in every notation the tokenizer knows, and the starts
        // of them that are not numbers.
        let pieces: [&str; 16] =
            ["1", "23", "0", "0b", "0b1", "0B10", "0x", "0x1f", "0XA", "1e", "1e1", "2E22", "1d", "2f", "1D", "9"];
        let mut numbers: Vec<String> = vec![String::new()];
        let mut last = numbers.clone();
        for _ in 0..2 {
            last = last.iter().flat_map(|n| pieces.iter().map(move |p| format!("{n}{p}"))).collect();
            numbers.extend(last.iter().cloned());
        }
        let plain = |word: &&[u8]| word.iter().all(u8::is_ascii_alphanumeric);
        let keywords: Vec<&[u8]> = keywords::KEYWORDS.iter().map(|(word, _)| *word).filter(plain).collect();
        assert!(keywords.len() > 500, "{}", keywords.len());
        let mut tried = 0;
        for word in keywords.iter().copied().chain([&b"zz"[..], b""]) {
            for word in [word.to_ascii_lowercase(), word.to_ascii_uppercase()] {
                for number in &numbers {
                    let value = [number.as_bytes(), &word[..]].concat();
                    assert_eq!(detect_sqli(&value), None, "{}", value.escape_ascii());
                    tried += 1;
                }
            }
        }
        assert!(tried > 250_000, "{tried}");
    }

    #[test]
    fn evil_syntax_is_its_own_fingerprint() {
        assert_eq!(reason(b"1 /*! union */ select 1"), "X fingerprint in bare context");
    }
}
