//! The request arguments (`ARGS`, `ARGS_GET`, `ARGS_POST`), as the query
//! string, a URL-encoded form body, the form fields of a multipart body
//! and the JSON and XML body processors add them.

use super::Transaction;
use crate::rules_set::Rules;
use crate::utils::string::ssplit_pair;
use crate::variables::variable_origin::VariableOrigin;
use modsecurity_codec::url::decode_form;

/// Where an argument comes from. Every argument is in `ARGS`; those of
/// the query string are also in `ARGS_GET`, those of a URL-encoded form
/// body and the form fields of a multipart body in `ARGS_POST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgumentOrigin {
    /// The query string.
    Get,
    /// A URL-encoded form body.
    Post,
    /// A form field of a multipart body.
    Multipart,
    /// A JSON body.
    Json,
    /// An XML body (`SecParseXmlIntoArgs`).
    Xml,
}

impl ArgumentOrigin {
    /// The name the debug log gives it.
    fn name(self) -> &'static str {
        match self {
            ArgumentOrigin::Get => "GET",
            ArgumentOrigin::Post => "POST",
            ArgumentOrigin::Multipart => "BODY",
            ArgumentOrigin::Json => "JSON",
            ArgumentOrigin::Xml => "XML",
        }
    }
}

impl Transaction<'_> {
    /// Adds the argument `key` = `value`; `offset` is where the key is in
    /// the request. `false` when the arguments limit
    /// (`SecArgumentsLimit`) was reached.
    pub(crate) fn add_argument(&mut self, origin: ArgumentOrigin, key: &[u8], value: &[u8], offset: usize) -> bool {
        // The value follows the key and its `=`.
        self.add_argument_at(origin, key, value, offset, offset + key.len() + 1)
    }

    /// Adds the argument `key` = `value`, which are at `key_offset` and
    /// at `value_offset` in the request. `false` when the arguments limit
    /// (`SecArgumentsLimit`) was reached.
    pub(crate) fn add_argument_at(
        &mut self,
        origin: ArgumentOrigin,
        key: &[u8],
        value: &[u8],
        key_offset: usize,
        value_offset: usize,
    ) -> bool {
        crate::ms_dbg!(
            self,
            4,
            "Adding request argument ({}): name \"{}\", value \"{}\"",
            origin.name(),
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
        if let Some(limit) = self.rules.properties.settings.arguments_limit
            && self.vars.args.len() >= limit as usize
        {
            crate::ms_dbg!(self, 4, "Skipping request argument, over limit ({})", limit);
            return false;
        }
        self.vars.args.set(key, value, value_offset);
        match origin {
            ArgumentOrigin::Get => self.vars.args_get.set(key, value, value_offset),
            ArgumentOrigin::Post | ArgumentOrigin::Multipart => self.vars.args_post.set(key, value, value_offset),
            ArgumentOrigin::Json | ArgumentOrigin::Xml => {}
        }
        self.http.args_combined_size += key.len() + value.len();
        let mut size = itoa::Buffer::new();
        let size = size.format(self.http.args_combined_size);
        // The size comes from every argument: each adds its name and value
        // to the origins.
        let origins = [
            VariableOrigin { offset: key_offset, length: key.len() },
            VariableOrigin { offset: value_offset, length: value.len() },
        ];
        self.vars.args_combined_size.set_adding_origins(size.as_bytes(), origins);
        true
    }

    /// Adds the arguments of a query string or a URL-encoded form body.
    pub(crate) fn extract_arguments(&mut self, origin: ArgumentOrigin, body: &[u8], mut offset: usize) {
        let separator = argument_separator(self.rules);
        // An empty input or a trailing separator produces no extra
        // argument. Each part is borrowed from the input; only its name and
        // value are copied, to be decoded.
        for part in body.split_inclusive(|&byte| byte == separator) {
            let part = part.strip_suffix(&[separator]).unwrap_or(part);
            let (mut key, mut value) = ssplit_pair(part, b'=');
            // A bad escape in the name counts as well as one in the value.
            let invalid_count = decode_form(&mut key) + decode_form(&mut value);
            if invalid_count > 0 {
                self.vars.url_encoded_error.set_flag(true, self.vars.offset);
            }
            // Form decoding keeps scanning after an argument limit is hit,
            // so a later invalid escape still sets URLENCODED_ERROR.
            self.add_argument(origin, &key, &value, offset);
            offset = offset + part.len() + 1;
        }
    }
}

/// The separator of the arguments of a query string or a URL-encoded body
/// (`SecArgumentSeparator`).
pub(crate) fn argument_separator(rules: &Rules) -> u8 {
    let separator = rules.properties.settings.argument_separator.as_ref();
    separator.and_then(|s| s.as_bytes().first().copied()).unwrap_or(b'&')
}

#[cfg(test)]
mod tests {
    use super::ArgumentOrigin;
    use crate::instance::ModSecurity;
    use crate::transaction::Transaction;
    use crate::transaction::body::tests::multipart::test_support::{log, new_rules};
    use crate::variables::variable_origin::VariableOrigin;

    #[test]
    fn form_decoding_preserves_bytes_offsets_and_limit_logging() {
        let ms = ModSecurity::new();
        let mut rules = new_rules();
        rules.properties.settings.argument_separator = Some(";".into());
        rules.properties.settings.arguments_limit = Some(2);
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.vars.offset = 77;
        t.extract_arguments(ArgumentOrigin::Post, b"a%00=%ff+;bare;bad=%Q0;", 10);
        assert_eq!(t.vars.args_post.resolve_first(b"a\0").unwrap(), b"\xff ");
        assert_eq!(t.vars.args_post.resolve_first(b"bare").unwrap(), b"");
        assert_eq!(t.vars.args_post.len(), 2);
        assert!(t.vars.args_get.is_empty());
        assert_eq!(t.vars.url_encoded_error.value(), b"1");
        assert_eq!(t.vars.url_encoded_error.offset(), 77);
        assert_eq!(t.vars.args_combined_size.value(), b"8");
        let mut values = Vec::new();
        t.vars.args_combined_size.evaluate_into(&mut values);
        assert_eq!(
            values[0].origin(),
            &[
                VariableOrigin { offset: 10, length: 2 },
                VariableOrigin { offset: 13, length: 2 },
                VariableOrigin { offset: 20, length: 4 },
                VariableOrigin { offset: 25, length: 0 },
            ]
        );
        assert!(log(&rules).ends_with(&[
            "Adding request argument (POST): name \"bad\", value \"%Q0\"".into(),
            "Skipping request argument, over limit (2)".into(),
        ]));
    }

    /// An invalid escape in the name of an argument sets URLENCODED_ERROR,
    /// as one in its value does.
    #[test]
    fn invalid_escape_in_an_argument_name() {
        let ms = ModSecurity::new();
        for (body, error) in [(&b"a%zz=b"[..], true), (b"a=b%zz", true), (b"a%41=b%20", false), (b"a%=b", true)] {
            let rules = new_rules();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.extract_arguments(ArgumentOrigin::Get, body, 0);
            assert_eq!(t.vars.url_encoded_error.value() == b"1", error, "{body:?}");
        }
    }

    #[test]
    fn form_separators_preserve_empty_arguments_and_origins() {
        let ms = ModSecurity::new();
        for (body, count) in [(&b""[..], 0), (b"&", 1), (b"&&", 2), (b"a=1&", 1), (b"&a=1&&", 3)] {
            let rules = new_rules();
            let rules = rules.build();
            let mut t = Transaction::new(&ms, &rules, None);
            t.extract_arguments(ArgumentOrigin::Get, body, 0);
            assert_eq!(t.vars.args.len(), count, "{body:?}");
            assert_eq!(t.vars.args_get.len(), count);
        }
        // JSON arguments are only in ARGS.
        let rules = new_rules();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.add_argument(ArgumentOrigin::Json, b"a", b"1", 0);
        assert_eq!(t.vars.args.resolve_first(b"a").unwrap(), b"1");
        assert!(t.vars.args_get.is_empty() && t.vars.args_post.is_empty());
    }

    /// The variables of the request line, and what a second URI without a
    /// query string does: QUERY_STRING keeps the first one, whose arguments
    /// are added again.
    #[test]
    fn request_line_variables_and_a_second_uri() {
        let ms = ModSecurity::new();
        let rules = new_rules();
        let rules = rules.build();
        let mut t = Transaction::new(&ms, &rules, None);
        t.process_uri(b"http://example.com/dir/file.php?a=1&b=%32#frag", b"GET", b"1.1");
        assert_eq!(t.vars.request_line.value(), b"GET http://example.com/dir/file.php?a=1&b=%32#frag HTTP/1.1");
        assert_eq!(t.vars.request_protocol.value(), b"HTTP/1.1");
        assert_eq!(t.vars.request_protocol.offset(), 51);
        assert_eq!((t.vars.query_string.value(), t.vars.query_string.offset()), (&b"a=1&b=%32"[..], 36));
        assert_eq!(t.vars.request_basename.value(), b"file.php");
        assert_eq!(t.vars.request_uri.value(), b"/dir/file.php?a=1&b=2");
        assert_eq!(t.vars.args_get.resolve_first(b"b").unwrap(), b"2");
        assert_eq!(t.vars.args_get.len(), 2);

        t.process_uri(b"/other", b"GET", b"1.1");
        assert_eq!(t.vars.query_string.value(), b"a=1&b=%32");
        assert_eq!(t.vars.request_uri.value(), b"/other");
        assert_eq!(t.vars.args_get.len(), 4);
    }
}
