//! The `sanitize*` actions: what they ask the audit log to hide
//! ([`Sanitize`]), and the request and response as the audit log writes
//! them, with that hidden.
//!
//! Nothing is changed in the transaction: rules see every value as it was
//! sent. A value is hidden where the audit log writes it, when the entry
//! is written: the text the log writes (the query string of the URI, a
//! header, the request body) is read again as the engine read it when it
//! made the variable, and each byte to hide is written `*`. A name marked
//! in phase 1 also hides an argument of the body, parsed later.
//!
//! The rule messages the logs write (the audit log's, the error log's,
//! the log of an intervention) hide the same values wherever they show
//! them (`msg`, `logdata`, the tags, the match): the values of the hidden
//! variables as the rules see them, and as the rules that hid what they
//! matched saw them, after their transformations. A message written
//! before a value was hidden (to the error log, by an earlier rule) is
//! not.

use std::borrow::Cow;
use std::ops::Range;

use modsecurity_body::json;
use modsecurity_codec::chars::find_from;
use modsecurity_codec::hex;
use modsecurity_codec::url::decode_form;

use super::arguments::argument_separator;
use super::request::cookies;
use super::{Given, Transaction};
use crate::variables::variable_value::VariableValue;

/// Where a value to hide is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// An argument (`ARGS`): in the query string and in the request body.
    Argument,
    /// A request header (`REQUEST_HEADERS`).
    RequestHeader,
    /// A response header (`RESPONSE_HEADERS`).
    ResponseHeader,
    /// A cookie (`REQUEST_COOKIES`): its value in the `Cookie` headers.
    Cookie,
}

impl Place {
    /// The place of the values of the variable `collection` (`ARGS`,
    /// `REQUEST_HEADERS_NAMES`, ...); `None` for a variable whose values
    /// cannot be hidden. The names of a variable stand for their values.
    pub(crate) fn of_collection(collection: &[u8]) -> Option<Place> {
        let collection = collection.to_ascii_uppercase();
        let values = collection.strip_suffix(b"_NAMES").unwrap_or(&collection);
        match values {
            b"ARGS" | b"ARGS_GET" | b"ARGS_POST" => Some(Place::Argument),
            b"REQUEST_HEADERS" => Some(Place::RequestHeader),
            b"RESPONSE_HEADERS" => Some(Place::ResponseHeader),
            b"REQUEST_COOKIES" => Some(Place::Cookie),
            _ => None,
        }
    }

    /// What the debug log calls it.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Place::Argument => "argument",
            Place::RequestHeader => "request header",
            Place::ResponseHeader => "response header",
            Place::Cookie => "cookie",
        }
    }
}

/// How much of a value is hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Extent {
    /// All of it.
    Whole,
    /// Where the value has `bytes` (what an operator matched), those bytes
    /// but the first `keep_start` and the last `keep_end` of them. All of
    /// the value when it does not have them as they are (they were
    /// matched after a transformation, or they are encoded in the text
    /// the log writes).
    Bytes { bytes: Vec<u8>, keep_start: usize, keep_end: usize },
}

/// A value to hide: the values named `name` (in any case) at `place`.
#[derive(Debug)]
struct Mark {
    place: Place,
    name: Vec<u8>,
    extent: Extent,
}

/// What the `sanitize*` actions of a transaction asked the audit log to
/// hide.
#[derive(Debug, Default)]
pub(crate) struct Sanitize {
    marks: Vec<Mark>,
    /// Values the messages hide as well: what the rules that hid what
    /// they matched (`sanitizeMatched`) saw, after their transformations.
    matched_values: Vec<Vec<u8>>,
}

impl Sanitize {
    /// Hides `extent` of the values named `name` at `place`.
    pub(crate) fn hide(&mut self, place: Place, name: &[u8], extent: Extent) {
        let known =
            self.marks.iter().any(|m| m.place == place && m.extent == extent && m.name.eq_ignore_ascii_case(name));
        if !known {
            self.marks.push(Mark { place, name: name.to_vec(), extent });
        }
    }

    /// Hides in the messages `value`, a hidden variable as a rule saw it.
    pub(crate) fn hide_in_messages(&mut self, value: &[u8]) {
        if !value.is_empty() && !self.matched_values.iter().any(|v| v == value) {
            self.matched_values.push(value.to_vec());
        }
    }

    /// Whether something is hidden at `place`.
    fn hides_at(&self, place: Place) -> bool {
        self.marks.iter().any(|m| m.place == place)
    }

    /// Whether something is hidden of the values named `name` at `place`.
    fn hides(&self, place: Place, name: &[u8]) -> bool {
        self.extents(place, name).next().is_some()
    }

    fn extents<'s>(&'s self, place: Place, name: &'s [u8]) -> impl Iterator<Item = &'s Extent> {
        self.marks.iter().filter(move |m| m.place == place && m.name.eq_ignore_ascii_case(name)).map(|m| &m.extent)
    }

    /// Hides in `value` (its text as the log writes it) what is marked of
    /// the values named `name` at `place`. Returns whether it hid
    /// something.
    fn apply(&self, place: Place, name: &[u8], value: &mut [u8]) -> bool {
        let mut whole = false;
        let mut parts = Vec::new();
        let mut marked = false;
        for extent in self.extents(place, name) {
            marked = true;
            match extent {
                Extent::Whole => whole = true,
                Extent::Bytes { bytes, keep_start, keep_end } => {
                    whole |= !bytes_to_hide(value, bytes, *keep_start, *keep_end, &mut parts);
                }
            }
        }
        if whole {
            value.fill(b'*');
        } else {
            for part in parts {
                value[part].fill(b'*');
            }
        }
        marked && !value.is_empty()
    }

    /// Hides the values of the arguments of `form` (a query string or a
    /// URL-encoded body) whose name is marked, its pairs separated by
    /// `separator` as [`Transaction::extract_arguments`] reads them.
    /// Returns whether it hid something.
    fn apply_to_form(&self, form: &mut [u8], separator: u8) -> bool {
        let mut hid = false;
        let mut start = 0;
        while start < form.len() {
            let end = form[start..].iter().position(|&c| c == separator).map_or(form.len(), |p| start + p);
            if let Some(eq) = form[start..end].iter().position(|&c| c == b'=') {
                let mut name = form[start..start + eq].to_vec();
                decode_form(&mut name);
                hid |= self.apply(Place::Argument, &name, &mut form[start + eq + 1..end]);
            }
            start = end + 1;
        }
        hid
    }

    /// Hides the values of the cookies of a `Cookie` header whose name
    /// is marked. Returns whether it hid something.
    fn apply_to_cookies(&self, header: &mut [u8]) -> bool {
        let mut hid = false;
        let found: Vec<_> = cookies(header).collect();
        for (name, value) in found {
            let name = header[name].to_vec();
            hid |= self.apply(Place::Cookie, &name, &mut header[value]);
        }
        hid
    }

    /// Hides, everywhere in `text`, `value` (an argument named `name`, as
    /// it was read) with what is marked for that argument. For a body
    /// whose text of a value is not known.
    fn apply_to_occurrences(&self, text: &mut [u8], name: &[u8], value: &[u8]) -> bool {
        let mut hid = false;
        for at in occurrences(text, value) {
            hid |= self.apply(Place::Argument, name, &mut text[at]);
        }
        hid
    }
}

/// Adds to `parts` where `bytes` are in `value`, but their first
/// `keep_start` and last `keep_end` bytes. Returns whether `value` has
/// them.
fn bytes_to_hide(
    value: &[u8],
    bytes: &[u8],
    keep_start: usize,
    keep_end: usize,
    parts: &mut Vec<Range<usize>>,
) -> bool {
    let found = occurrences(value, bytes);
    for at in &found {
        let start = at.start + keep_start;
        let end = at.end.saturating_sub(keep_end);
        if start < end {
            parts.push(start..end);
        }
    }
    !found.is_empty()
}

/// Where `needle` is in `haystack`, without overlaps; nowhere when it is
/// empty.
fn occurrences(haystack: &[u8], needle: &[u8]) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    if needle.is_empty() {
        return found;
    }
    let mut from = 0;
    while let Some(start) = find_from(haystack, needle, from) {
        found.push(start..start + needle.len());
        from = start + needle.len();
    }
    found
}

/// How a request body was parsed, for the audit log to find its
/// arguments in it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParsedBody {
    UrlEncoded,
    /// The origins of the `ARGS_POST` values are their place in the body
    /// after `base`.
    Multipart {
        base: usize,
    },
    Json,
    Xml,
}

/// The request and response as the audit log writes them.
impl Transaction<'_> {
    /// The URI, the values of its query string's hidden arguments hidden.
    pub(crate) fn logged_uri(&self) -> Cow<'_, [u8]> {
        let uri = &self.http.uri;
        let sanitize = &self.outcome.sanitize;
        let Some(query) = uri.iter().position(|&c| c == b'?').filter(|_| sanitize.hides_at(Place::Argument)) else {
            return Cow::Borrowed(uri);
        };
        let mut logged = uri.clone();
        if sanitize.apply_to_form(&mut logged[query + 1..], argument_separator(self.rules)) {
            Cow::Owned(logged)
        } else {
            Cow::Borrowed(uri)
        }
    }

    /// The value of the request header `name`, hidden when it is, and
    /// for a `Cookie` header with the values of its hidden cookies
    /// hidden.
    pub(crate) fn logged_request_header<'v>(&self, name: &[u8], value: &'v [u8]) -> Cow<'v, [u8]> {
        let sanitize = &self.outcome.sanitize;
        if sanitize.marks.is_empty() {
            return Cow::Borrowed(value);
        }
        let mut logged = value.to_vec();
        let mut hid = sanitize.apply(Place::RequestHeader, name, &mut logged);
        if name.eq_ignore_ascii_case(b"cookie") && sanitize.hides_at(Place::Cookie) {
            hid |= sanitize.apply_to_cookies(&mut logged);
        }
        if hid { Cow::Owned(logged) } else { Cow::Borrowed(value) }
    }

    /// The value of the response header `name`, hidden when it is.
    pub(crate) fn logged_response_header<'v>(&self, name: &[u8], value: &'v [u8]) -> Cow<'v, [u8]> {
        let sanitize = &self.outcome.sanitize;
        if !sanitize.hides(Place::ResponseHeader, name) {
            return Cow::Borrowed(value);
        }
        let mut logged = value.to_vec();
        sanitize.apply(Place::ResponseHeader, name, &mut logged);
        Cow::Owned(logged)
    }

    /// The request body, the values of its hidden arguments hidden: found
    /// as its processor found them (a URL-encoded or JSON body), at the
    /// place the processor reported (multipart), or wherever their value
    /// is (XML, or a multipart value not at its place). Nothing when the
    /// rules were not given the body; and for a request that ended before
    /// its body phase, nothing when the phase would not have been given
    /// it, or when an argument is hidden: the body was not parsed, so
    /// where its arguments are is not known.
    pub(crate) fn logged_request_body(&self) -> Cow<'_, [u8]> {
        let body = &self.http.request_body;
        let sanitize = &self.outcome.sanitize;
        let logged = match self.body.given_to_rules {
            Given::Yes => true,
            Given::No => false,
            Given::NotYet => self.has_request_body_access() && !sanitize.hides_at(Place::Argument),
        };
        if !logged {
            return Cow::Borrowed(&[]);
        }
        let Some(parsed) = self.body.parsed.filter(|_| sanitize.hides_at(Place::Argument) && !body.is_empty()) else {
            return Cow::Borrowed(body);
        };
        let mut logged = body.clone();
        let hid = match parsed {
            ParsedBody::UrlEncoded => sanitize.apply_to_form(&mut logged, argument_separator(self.rules)),
            ParsedBody::Multipart { base } => {
                let mut hid = false;
                for v in self.hidden_arguments(|t, l| t.vars.args_post.resolve(l)) {
                    let (name, value) = (v.key(), v.value());
                    let at = v.origin().first().and_then(|o| o.offset.checked_sub(base));
                    match at.and_then(|at| Some(at..at.checked_add(value.len())?)) {
                        Some(at) if !value.is_empty() && body.get(at.clone()) == Some(value) => {
                            hid |= sanitize.apply(Place::Argument, name, &mut logged[at]);
                        }
                        _ => hid |= sanitize.apply_to_occurrences(&mut logged, name, value),
                    }
                }
                hid
            }
            ParsedBody::Json => {
                let mut found = Vec::new();
                let max_depth = self.rules.properties.settings.request_body_json_depth_limit;
                // What was parsed before an error is all the arguments
                // there are.
                let _ = json::parse_with_spans(body, max_depth, |name, _, mut at| {
                    if sanitize.hides(Place::Argument, name) {
                        if body[at.clone()].starts_with(b"\"") {
                            at = at.start + 1..at.end - 1;
                        }
                        found.push((name.to_vec(), at));
                    }
                    true
                });
                let mut hid = false;
                for (name, at) in found {
                    hid |= sanitize.apply(Place::Argument, &name, &mut logged[at]);
                }
                hid
            }
            ParsedBody::Xml => {
                let mut hid = false;
                for v in self.hidden_arguments(|t, l| t.vars.args.resolve(l)) {
                    hid |= sanitize.apply_to_occurrences(&mut logged, v.key(), v.value());
                }
                hid
            }
        };
        if hid { Cow::Owned(logged) } else { Cow::Borrowed(body) }
    }

    /// `text` (a part of a rule message: `msg`, `logdata`, a tag, the
    /// match) as the logs write it: the hidden values in it hidden.
    pub(crate) fn logged_text<'x>(&self, text: &'x [u8]) -> Cow<'x, [u8]> {
        let sanitize = &self.outcome.sanitize;
        if sanitize.marks.is_empty() || text.is_empty() {
            return Cow::Borrowed(text);
        }
        let mut parts = Vec::new();
        let mut values = Vec::new();
        for mark in &sanitize.marks {
            match &mark.extent {
                Extent::Whole => {
                    let variable = match mark.place {
                        Place::Argument => &self.vars.args,
                        Place::RequestHeader => &self.vars.request_headers,
                        Place::ResponseHeader => &self.vars.response_headers,
                        Place::Cookie => &self.vars.request_cookies,
                    };
                    values.clear();
                    variable.resolve(&mut values);
                    for v in values.iter().filter(|v| v.key().eq_ignore_ascii_case(&mark.name)) {
                        bytes_to_hide(text, v.value(), 0, 0, &mut parts);
                    }
                }
                Extent::Bytes { bytes, keep_start, keep_end } => {
                    bytes_to_hide(text, bytes, *keep_start, *keep_end, &mut parts);
                }
            }
        }
        for value in &sanitize.matched_values {
            bytes_to_hide(text, value, 0, 0, &mut parts);
        }
        if parts.is_empty() {
            return Cow::Borrowed(text);
        }
        let mut logged = text.to_vec();
        for part in parts {
            logged[part].fill(b'*');
        }
        Cow::Owned(logged)
    }

    /// The request body without the content of uploaded files (part I of
    /// the audit log, the "compact request body"). A multipart body is
    /// written as a URL-encoded form of its fields, in the order of the
    /// body, the hidden values hidden; what was read of it when it did
    /// not parse to its end. Any other body is
    /// [`Self::logged_request_body`].
    pub(crate) fn logged_compact_request_body(&self) -> Cow<'_, [u8]> {
        if !matches!(self.body.parsed, Some(ParsedBody::Multipart { .. })) {
            return self.logged_request_body();
        }
        // The fields are the arguments of the body: files are not
        // arguments. The collection has its own order; the origin of a
        // value is where it is in the body.
        let mut fields = Vec::new();
        self.vars.args_post.resolve(&mut fields);
        fields.sort_by_key(|v| v.origin().first().map_or(0, |o| o.offset));
        let sanitize = &self.outcome.sanitize;
        let mut form = Vec::new();
        for v in &fields {
            let name = v.key();
            if !form.is_empty() {
                form.push(b'&');
            }
            push_form_encoded(&mut form, name);
            form.push(b'=');
            let mut value = v.value().to_vec();
            sanitize.apply(Place::Argument, name, &mut value);
            push_form_encoded(&mut form, &value);
        }
        Cow::Owned(form)
    }

    /// The arguments `resolve` gives whose name is hidden.
    fn hidden_arguments(&self, resolve: impl Fn(&Self, &mut Vec<VariableValue>)) -> Vec<VariableValue> {
        let mut l = Vec::new();
        resolve(self, &mut l);
        l.retain(|v| self.outcome.sanitize.hides(Place::Argument, v.key()));
        l
    }
}

/// Appends `text` as a name or a value of a URL-encoded form: letters,
/// digits and `*-._` as they are (a hidden byte stays a `*`), a space as
/// `+`, any other byte as `%XX`.
fn push_form_encoded(form: &mut Vec<u8>, text: &[u8]) {
    for &c in text {
        match c {
            b' ' => form.push(b'+'),
            c if c.is_ascii_alphanumeric() || b"*-._".contains(&c) => form.push(c),
            c => {
                form.push(b'%');
                form.extend_from_slice(&hex::upper(c));
            }
        }
    }
}

#[cfg(test)]
mod tests;
