//! The boundary, from the Content-Type header of the request.

use modsecurity_codec::chars::is_space;
use modsecurity_types::ms_dbg;

use super::{Context, Parser, find};

/// Whether the boundary only uses the characters RFC 2046 allows (a
/// space only before the last character).
fn boundary_characters_valid(boundary: &[u8]) -> bool {
    boundary.iter().enumerate().all(|(i, &c)| {
        // Check against allowed list defined in RFC2046 page 22
        c.is_ascii_alphanumeric()
            // space allowed, but not as last character
            || (c == b' ' && i + 1 < boundary.len())
            || matches!(c, b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?')
    })
}

/// Whether `c` is a character of a boundary that every server reads the
/// same without quotes around the boundary.
fn is_plain_boundary_character(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'_' | b'-' | b'.')
}

/// How many times `header` names a boundary parameter: the word
/// `boundary` (in any case) with `=` after it, with or without white
/// space between them.
///
/// The word alone is not a parameter name: a boundary may have it
/// (`boundary=----geckoformboundary4a7;charset=UTF-8` names one).
/// What is before the word does not count, so that two are found
/// whatever separates them, `;`, `,` (the regression test
/// `request-body-parser-multipart.json` has both), a space or nothing
/// (`boundary=aboundary=b`): servers do not agree on where a parameter
/// starts, and some look for the word anywhere in the header.
fn count_boundary_params(header: &[u8]) -> usize {
    const NAME: &[u8] = b"boundary";
    let lower = header.to_ascii_lowercase();
    let mut rest = &lower[..];
    let mut count = 0;
    while let Some(at) = find(rest, NAME) {
        rest = &rest[at + NAME.len()..];
        count += usize::from(rest.iter().find(|&&c| !is_space(c)) == Some(&b'='));
    }
    count
}

impl Parser<'_> {
    /// Validates the Content-Type `header` and takes the boundary from
    /// it, flagging what is unusual about how it is written. `Err`: why
    /// the header is refused, as the message to report.
    pub(super) fn read_boundary(&mut self, cx: &dyn Context, header: &[u8]) -> Result<(), &'static str> {
        const MIME: &[u8] = b"multipart/form-data";
        const NAME: &[u8] = b"boundary";

        if header.is_empty() {
            return Err("Multipart: Content-Type header not available.");
        }
        if header.len() > 1024 {
            return Err("Multipart: Invalid boundary in C-T (length).");
        }

        if !header.get(..MIME.len()).is_some_and(|mime| mime.eq_ignore_ascii_case(MIME)) {
            return Err("Multipart: Invalid MIME type.");
        }

        // Two boundaries: two parsers could take different ones.
        if count_boundary_params(header) > 1 {
            return Err("Multipart: Multiple boundary parameters in C-T.");
        }

        let Some(name) = find(header, NAME) else {
            // Test for case-insensitive boundary. Allowed by the RFC but
            // highly unusual.
            if count_boundary_params(header) > 0 {
                return Err("Multipart: Invalid boundary in C-T (case sensitivity).");
            }
            return Err("Multipart: Boundary not found in C-T.");
        };
        let after_name = name + NAME.len();

        // Check for extra characters before the boundary: one semicolon
        // is fine.
        let mut seen_semicolon = false;
        for &c in &header[MIME.len()..name] {
            if is_space(c) {
                continue;
            }
            if seen_semicolon || c != b';' {
                return Err("Multipart: Invalid boundary in C-T (malformed).");
            }
            seen_semicolon = true;
        }
        if !seen_semicolon {
            self.flags.missing_semicolon = true;
        }

        let Some(eq) = header[after_name..].iter().position(|&c| c == b'=') else {
            return Err("Multipart: Invalid boundary in C-T (malformed).");
        };
        let eq = after_name + eq;

        // Check parameter name ends well: only whitespace between the name
        // and the = character.
        for &c in &header[after_name..eq] {
            if !is_space(c) {
                return Err("Multipart: Invalid boundary in C-T (parameter name).");
            }
            self.flags.boundary_whitespace = true;
        }

        let value = &header[eq + 1..];
        let len = value.len();

        // Flag for whitespace before parameter value.
        if value.first().is_some_and(|&c| is_space(c)) {
            self.flags.boundary_whitespace = true;
        }

        // Is the boundary quoted?
        if len >= 2 && value[0] == b'"' && value[len - 1] == b'"' {
            self.boundary = value[1..len - 1].to_vec();
            self.flags.boundary_quoted = true;
        } else {
            // Test for partial quoting.
            if value.first() == Some(&b'"') || (len >= 2 && value[len - 1] == b'"') {
                return Err("Multipart: Invalid boundary in C-T (quote).");
            }
            self.boundary = value.to_vec();
        }

        // Some frameworks are known to incorrectly include a charset=
        // parameter after the boundary. Doing so is not RFC-compliant, but
        // we will tolerate it.
        if !boundary_characters_valid(&self.boundary)
            && let Some(semicolon_after_boundary) = self.boundary.iter().position(|&c| c == b';')
        {
            ms_dbg!(cx, 3, "Multipart: Invalid parameter after boundary in C-T (tolerated).");
            self.boundary.truncate(semicolon_after_boundary);
        }
        // Validate the characters used in the boundary.
        if !boundary_characters_valid(&self.boundary) {
            return Err("Multipart: Invalid boundary in C-T (characters).");
        }

        // Without quotes only letters, digits, `+`, `_`, `-` and `.` are
        // read in one way. The other characters RFC 2046 allows in a
        // boundary (space, `'`, `(`, `)`, `,`, `/`, `:`, `=`, `?`) need
        // the quotes: a server that ends a parameter value without quotes
        // at one of them, or that takes single quotes off, has another
        // boundary, and other parts.
        if !self.flags.boundary_quoted && !self.boundary.iter().all(|&c| is_plain_boundary_character(c)) {
            self.flags.invalid_quoting = true;
            ms_dbg!(cx, 4, "Multipart: Invalid boundary in C-T (character that needs quoting).");
        }

        ms_dbg!(
            cx,
            9,
            "Multipart: Boundary{}: {}",
            if self.flags.boundary_quoted { " (quoted)" } else { "" },
            String::from_utf8_lossy(&self.boundary)
        );

        // An empty boundary is an error of the body, as every other one:
        // a body that is not parsed and not refused is not inspected.
        if self.boundary.is_empty() {
            return Err("Multipart: Invalid boundary in C-T (empty).");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(count_boundary_params(b"a; BOUNDARY=1; boundary"), 1);
        assert_eq!(count_boundary_params(b"boundary=1 boundary=2"), 2);
        assert_eq!(count_boundary_params(b"boundary=1;boundary=2"), 2);
        assert_eq!(count_boundary_params(b"boundary=1, Boundary \t=2"), 2);
        assert_eq!(count_boundary_params(b"boundary=aBoundary=2"), 2);
        assert_eq!(count_boundary_params(b"boundary=\"boundary=2\""), 2);
        assert_eq!(count_boundary_params(b"boundaryboundary=1"), 1);
        // The word without a `=` after it names no parameter.
        assert_eq!(count_boundary_params(b"boundary=----geckoformboundary4a7;charset=UTF-8"), 1);
        assert_eq!(count_boundary_params(b"boundary=x; charset=boundary"), 1);
        assert_eq!(count_boundary_params(b"boundary=x; boundary2=z; boundary"), 1);
        assert!(boundary_characters_valid(b"a b"));
        assert!(!boundary_characters_valid(b"a "));
        assert!(!boundary_characters_valid(b"a;b"));
    }
}
