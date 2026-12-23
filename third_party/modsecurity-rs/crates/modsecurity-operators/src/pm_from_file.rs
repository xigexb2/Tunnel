//! The `@pmFromFile` (`@pmf`) operator: `@pm` with the phrases read (one
//! per line) from local files or `https://` resources.

use crate::pm::{Matcher, Pm};
use crate::{Param, Resources};
use modsecurity_codec::chars::{getline_split, is_space};

impl Pm {
    /// `@pmFromFile`: reads the phrases of the files and URLs `param`
    /// names; `config` is the configuration file of the rule.
    pub fn from_files(param: Param, config: &str, resources: &dyn Resources) -> Result<Self, String> {
        let mut contents: Vec<Vec<u8>> = Vec::new();

        for token in getline_split(&param.literal, b' ') {
            if token.is_empty() {
                continue;
            }
            let token = String::from_utf8_lossy(token).into_owned();

            if token.starts_with("https://") {
                contents.push(resources.download(&token)?);
            } else {
                let lookup = resources.find(&token, config);
                // A file that cannot be read completely is not used at all.
                let Ok(content) = std::fs::read(lookup.path.unwrap_or_default()) else {
                    return Err(format!("Failed to open file: '{}'. {}", token, lookup.looked_at));
                };
                contents.push(content);
            }
        }

        let p = Matcher::new(contents.iter().flat_map(|content| phrases(content)));
        Ok(Pm::with_matcher("PmFromFile", param, p))
    }
}

/// Whether a line is a comment: empty lines and lines whose first non
/// blank character is `#`.
fn is_comment(s: &[u8]) -> bool {
    if s.is_empty() {
        return true;
    }
    match s.iter().position(|&c| c == b'#') {
        Some(pos) => s[..pos].iter().all(|&c| is_space(c)),
        None => false,
    }
}

/// The non comment lines of `content` (split at `\n`; a final newline
/// does not start another line).
fn phrases(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    getline_split(content, b'\n').filter(|line| !is_comment(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments() {
        assert!(is_comment(b""));
        assert!(is_comment(b"  # x"));
        assert!(!is_comment(b"a # x"));
        assert!(!is_comment(b"abc"));
    }

    #[test]
    fn missing_file() {
        let param = Param::from_text("/nonexistent/x.txt");
        let e = Pm::from_files(param, "/etc/modsec.conf", &crate::test_support::LocalFiles).unwrap_err();
        assert!(e.starts_with("Failed to open file: '/nonexistent/x.txt'. Looking at: "), "{}", e);
    }
}
