//! Resolved variable values ([`VariableValue`]).
//!
//! Keys and values are byte strings: they come straight from the HTTP
//! request.

use std::sync::OnceLock;

use triomphe::{Arc, ThinArc};

use crate::variable_origin::VariableOrigin;

/// Where a value came from. Almost every value has one origin, which is
/// kept inline.
pub type Origins = smallvec::SmallVec<[VariableOrigin; 1]>;

/// A resolved variable: collection name, key and value, plus where the value
/// came from. Resolution produces owned values in a `Vec`.
///
/// Resolving a collection (e.g. `ARGS`, once per rule that targets it)
/// copies its values, so the data is shared behind a reference count and a
/// copy only bumps it; the rare modifications (`set_value`, `add_origin`)
/// copy on write. Everything is in one allocation: the reference count, the
/// [`Header`], then `collection:key` (or just `key`) followed by the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariableValue(ThinArc<Header, u8>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Header {
    origin: Origins,
    /// Length of the `collection:key` / `key` part of the bytes.
    kwc_len: usize,
    /// Length of the collection name (`None`: no collection).
    collection_len: Option<usize>,
    /// See [`VariableValue::byte_summary`].
    byte_summary: ByteSummary,
}

/// What was computed from the bytes of a value, once it was. It says
/// nothing the value does not, so two values are equal whatever theirs is.
#[derive(Debug, Clone, Default)]
struct ByteSummary(OnceLock<u32>);

impl PartialEq for ByteSummary {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for ByteSummary {}

/// Values up to this size are put together on the stack before they are
/// copied into their allocation; longer ones (a request body, say) in a
/// buffer of their own.
const STACK_BYTES: usize = 256;

/// One allocation holding `header` and the concatenation of `parts`.
fn allocate(header: Header, parts: &[&[u8]]) -> ThinArc<Header, u8> {
    let len = parts.iter().map(|p| p.len()).sum();
    if len <= STACK_BYTES {
        let mut bytes = [0u8; STACK_BYTES];
        let mut at = 0;
        for part in parts {
            bytes[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        ThinArc::from_header_and_slice(header, &bytes[..len])
    } else {
        ThinArc::from_header_and_slice(header, &parts.concat())
    }
}

impl Default for VariableValue {
    fn default() -> Self {
        VariableValue(ThinArc::from_header_and_slice(Header::default(), &[]))
    }
}

impl VariableValue {
    /// A value with a key but no collection name.
    pub fn new(key: &[u8], value: &[u8]) -> Self {
        VariableValue(allocate(Header { kwc_len: key.len(), ..Header::default() }, &[key, value]))
    }

    /// A value of `collection`: its full name is `collection:key`.
    pub fn with_collection(collection: &[u8], key: &[u8], value: &[u8]) -> Self {
        let header = Header {
            kwc_len: collection.len() + 1 + key.len(),
            collection_len: Some(collection.len()),
            ..Header::default()
        };
        VariableValue(allocate(header, &[collection, b":", key, value]))
    }

    fn header(&self) -> &Header {
        &self.0.header.header
    }

    fn bytes(&self) -> &[u8] {
        &self.0.slice
    }

    /// Changes the header in place when no copy shares it, else in a new
    /// allocation of this value's own.
    fn update_header(&mut self, f: impl FnOnce(&mut Header)) {
        let mut f = Some(f);
        let in_place = self.0.with_arc_mut(|arc| match Arc::get_mut(arc) {
            Some(shared) => {
                (f.take().expect("called once"))(shared.header_mut());
                true
            }
            None => false,
        });
        if !in_place {
            let mut header = self.header().clone();
            (f.take().expect("called once"))(&mut header);
            self.0 = ThinArc::from_header_and_slice(header, self.bytes());
        }
    }

    pub fn key(&self) -> &[u8] {
        let kwc = self.key_with_collection();
        match self.header().collection_len {
            Some(n) => &kwc[n + 1..],
            None => kwc,
        }
    }

    pub fn key_with_collection(&self) -> &[u8] {
        &self.bytes()[..self.header().kwc_len]
    }

    pub fn collection(&self) -> &[u8] {
        match self.header().collection_len {
            Some(n) => &self.bytes()[..n],
            None => b"",
        }
    }

    pub fn value(&self) -> &[u8] {
        &self.bytes()[self.header().kwc_len..]
    }

    pub fn set_value(&mut self, value: &[u8]) {
        let kwc_len = self.header().kwc_len;
        // A value of the same length, in a value no copy shares, is written
        // over the old one; any other needs an allocation of its size.
        let in_place = self.bytes().len() - kwc_len == value.len()
            && self.0.with_arc_mut(|arc| match Arc::get_mut(arc) {
                Some(unique) => {
                    unique.slice_mut()[kwc_len..].copy_from_slice(value);
                    unique.header_mut().byte_summary = ByteSummary::default();
                    true
                }
                None => false,
            });
        if !in_place {
            let header = Header { byte_summary: ByteSummary::default(), ..self.header().clone() };
            self.0 = allocate(header, &[&self.bytes()[..kwc_len], value]);
        }
    }

    /// `summarize` of the value, computed the first time it is asked for
    /// and kept with the value, for all its copies: a value of the request
    /// is looked at by hundreds of rules, and what they first want to know
    /// about its bytes is the same each time. The caller decides what the
    /// number means, and always asks with the same function.
    pub fn byte_summary(&self, summarize: impl FnOnce(&[u8]) -> u32) -> u32 {
        *self.header().byte_summary.0.get_or_init(|| summarize(self.value()))
    }

    pub fn add_origin(&mut self, origin: VariableOrigin) {
        self.update_header(|header| header.origin.push(origin));
    }

    /// Removes the origins (for a value that is replaced).
    pub fn clear_origins(&mut self) {
        if !self.header().origin.is_empty() {
            self.update_header(|header| header.origin.clear());
        }
    }

    pub fn origin(&self) -> &[VariableOrigin] {
        &self.header().origin
    }

    pub fn reserve_origin(&mut self, additional: usize) {
        self.update_header(|header| header.origin.reserve(additional));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accessors_and_copy_on_write() {
        let v = VariableValue::with_collection(b"ARGS", b"a:b", b"1");
        assert_eq!((v.collection(), v.key(), v.key_with_collection()), (&b"ARGS"[..], &b"a:b"[..], &b"ARGS:a:b"[..]));
        let e = VariableValue::with_collection(b"", b"", b"");
        assert_eq!((e.collection(), e.key(), e.key_with_collection()), (&b""[..], &b""[..], &b":"[..]));
        let n = VariableValue::new(b"k", b"v");
        assert_eq!((n.collection(), n.key(), n.key_with_collection()), (&b""[..], &b"k"[..], &b"k"[..]));

        let mut c = v.clone();
        c.set_value(b"2");
        c.add_origin(VariableOrigin { offset: 0, length: 1 });
        assert_eq!((v.value(), v.origin().len()), (&b"1"[..], 0));
        assert_eq!((c.value(), c.origin().len()), (&b"2"[..], 1));
    }

    /// The summary is computed once for a value and its copies, and again
    /// after the value changes; it is not part of what a value is.
    #[test]
    fn byte_summary_is_kept_until_the_value_changes() {
        let len = |bytes: &[u8]| bytes.len() as u32;
        let mut v = VariableValue::with_collection(b"ARGS", b"a", b"123");
        let copy = v.clone();
        assert_eq!(v.byte_summary(len), 3);
        assert_eq!(copy.byte_summary(|_| unreachable!("computed already")), 3);
        assert_eq!(v, VariableValue::with_collection(b"ARGS", b"a", b"123"));
        v.set_value(b"12345");
        assert_eq!(v.byte_summary(len), 5);
        assert_eq!(copy.byte_summary(len), 3);
    }
}
