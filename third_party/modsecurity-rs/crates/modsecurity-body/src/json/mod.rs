//! The JSON request body processor: every scalar of the document becomes an
//! `ARGS` entry (origin "JSON") named after its path, e.g. `json.a.b` for
//! `{"a":{"b":1}}` and `json.a.array_0` for `{"a":[1]}`.
//!
//! The parser reads the whole body and gives each argument to a callback.
//! The callback returns `false` to stop parsing (at the argument limit):
//! the arguments given so far stay, and the error is the one yajl reports
//! for a cancelled parse.
//!
//! An error is the parser's text (yajl's) on one line, without the line
//! feed yajl ends it with, and after it the reason the processor stopped
//! for, if it did: `parse error: client cancelled parse via callback
//! return value. Parsing depth limit exceeded`.
//!
//! The names and values of the arguments of one body have a limit on
//! their total size (`crate::budget`); past it, parsing stops, and the
//! error is that of the limit alone.
//!
//! The JSON parser itself, with yajl's behavior, is [`reader`].

pub mod reader;

use std::ops::Range;

use reader::JsonHandler;

use crate::budget::ArgumentBudget;

const DEPTH_LIMIT_DEFAULT: u32 = 10000;
const DEPTH_LIMIT_EXCEEDED: &str = "Parsing depth limit exceeded";

/// Adds `reason` to `error` as a sentence of its own.
fn add_reason(error: &mut String, reason: &str) {
    if !error.ends_with('.') {
        error.push('.');
    }
    error.push(' ');
    error.push_str(reason);
}

/// An open array or object.
#[derive(Debug)]
enum Container {
    /// An array: where its part of the path starts, where its element
    /// number starts (after `.array_`), and the number of elements seen.
    Array { start: usize, number: usize, element_counter: usize },
    /// An object: where its part of the path starts.
    Map { start: usize },
}

impl Container {
    fn start(&self) -> usize {
        match self {
            Container::Array { start, .. } | Container::Map { start } => *start,
        }
    }
}

/// Parses `body`, giving each argument (name, value) to `on_argument` in
/// document order; `on_argument` returns `false` to stop parsing. Parsing
/// also stops with an error past `max_depth` open containers
/// (`SecRequestBodyJsonDepthLimit`; 10000 when not set), and when the
/// names and values of the arguments of `body` exceed their allowance.
pub fn parse(
    body: &[u8],
    max_depth: Option<u32>,
    mut on_argument: impl FnMut(&[u8], &[u8]) -> bool,
) -> Result<(), String> {
    parse_with_spans(body, max_depth, |name, value, _| on_argument(name, value))
}

/// [`parse`], with where each value is in `body` (its text as written: a
/// string with its quotes and escapes).
pub fn parse_with_spans(
    body: &[u8],
    max_depth: Option<u32>,
    on_argument: impl FnMut(&[u8], &[u8], Range<usize>) -> bool,
) -> Result<(), String> {
    let mut parser = Parser {
        containers: Vec::new(),
        path: Vec::new(),
        current_key: Vec::new(),
        max_depth: max_depth.unwrap_or(DEPTH_LIMIT_DEFAULT),
        depth_limit_exceeded: false,
        on_argument,
        budget: ArgumentBudget::for_body(body.len()),
        value_at: 0..0,
    };
    reader::parse(body, &mut parser).map_err(|mut error| {
        // The parser only says that the parse was cancelled.
        if let Some(over_budget) = parser.budget.error() {
            return over_budget;
        }
        // The parser ends its text with a line feed, as yajl does.
        error.truncate(error.trim_end_matches('\n').len());
        if parser.depth_limit_exceeded {
            add_reason(&mut error, DEPTH_LIMIT_EXCEEDED);
        }
        error
    })
}

/// A parse in progress: the open containers, the path they make, the
/// current key, and the caller's callback.
struct Parser<F> {
    containers: Vec<Container>,
    /// The name of the open containers, outermost first: for each, the
    /// key it was found under, then `.array_<element>` for an array or `.`
    /// for an object (`json.a.array_0.`). The name of a value is this,
    /// followed by its key in an object.
    path: Vec<u8>,
    current_key: Vec<u8>,
    max_depth: u32,
    depth_limit_exceeded: bool,
    on_argument: F,
    /// What is left of the allowance of the arguments of the body.
    budget: ArgumentBudget,
    /// Where the value being given is in the body.
    value_at: Range<usize>,
}

impl<F> Parser<F> {
    /// Whether the innermost container is an array.
    fn is_previous_array(&self) -> bool {
        matches!(self.containers.last(), Some(Container::Array { .. }))
    }

    /// Takes the current key onto the path: `json` outside any container,
    /// nothing inside an array, and `empty-key` for an empty key in an
    /// object.
    fn push_current_key(&mut self) {
        if self.containers.is_empty() {
            self.path.extend_from_slice(b"json");
        } else if self.current_key.is_empty() {
            if !self.is_previous_array() {
                self.path.extend_from_slice(b"empty-key");
            }
        } else {
            self.path.append(&mut self.current_key);
        }
    }

    /// Counts an element of the innermost container if it is an array:
    /// the number in the path is the next element's.
    fn count_array_element(&mut self) {
        if let Some(Container::Array { number, element_counter, .. }) = self.containers.last_mut() {
            *element_counter += 1;
            self.path.truncate(*number);
            write_number(&mut self.path, *element_counter);
        }
    }

    /// Opens an object or an array, named after the current key; `false`
    /// past the depth limit.
    fn start_container(&mut self, array: bool) -> bool {
        let start = self.path.len();
        self.push_current_key();
        self.containers.push(if array {
            self.path.extend_from_slice(b".array_");
            let number = self.path.len();
            self.path.push(b'0');
            Container::Array { start, number, element_counter: 0 }
        } else {
            self.path.push(b'.');
            Container::Map { start }
        });
        if self.containers.len() > self.max_depth as usize {
            self.depth_limit_exceeded = true;
            return false;
        }
        true
    }

    /// Closes the innermost object or array.
    fn end_container(&mut self) -> bool {
        if let Some(container) = self.containers.pop() {
            self.path.truncate(container.start());
        }
        self.count_array_element();
        true
    }
}

/// Appends `n` in decimal.
fn write_number(out: &mut Vec<u8>, n: usize) {
    use std::io::Write;
    let _ = write!(out, "{n}");
}

impl<F: FnMut(&[u8], &[u8], Range<usize>) -> bool> Parser<F> {
    /// Gives a scalar to the caller, named after its path; `false` cancels
    /// the parse (the caller refused it, or it does not fit in what is
    /// left of the allowance of the arguments).
    fn add_argument(&mut self, value: &[u8]) -> bool {
        let containers_path = self.path.len();
        // The name of an element of an array is the path of the array,
        // with its number; in an object the key follows the path.
        let in_array = self.is_previous_array();
        if !in_array {
            self.push_current_key();
        }
        let accepted = self.budget.charge(self.path.len(), value.len())
            && (self.on_argument)(&self.path, value, self.value_at.clone());
        if in_array {
            self.count_array_element();
        } else {
            self.path.truncate(containers_path);
        }
        accepted
    }
}

impl<F: FnMut(&[u8], &[u8], Range<usize>) -> bool> JsonHandler for Parser<F> {
    fn value_at(&mut self, span: Range<usize>) {
        self.value_at = span;
    }

    /// `null`: an argument with an empty value.
    fn null(&mut self) -> bool {
        self.add_argument(b"")
    }

    fn boolean(&mut self, v: bool) -> bool {
        self.add_argument(if v { b"true" } else { b"false" })
    }

    /// A number, as written in the document.
    fn number(&mut self, raw: &[u8]) -> bool {
        self.add_argument(raw)
    }

    fn string(&mut self, s: &[u8]) -> bool {
        self.add_argument(s)
    }

    /// An object starts, named after the current key.
    fn start_map(&mut self) -> bool {
        self.start_container(false)
    }

    /// A key of an object: the last part of the name of the value that
    /// follows.
    fn map_key(&mut self, key: &[u8]) -> bool {
        // The buffer is kept: its bytes are moved into the path, not it.
        self.current_key.clear();
        self.current_key.extend_from_slice(key);
        true
    }

    /// An object ends: the names go back to those of the container
    /// around it.
    fn end_map(&mut self) -> bool {
        self.end_container()
    }

    fn start_array(&mut self) -> bool {
        self.start_container(true)
    }

    fn end_array(&mut self) -> bool {
        self.end_container()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{FLOOR, PER_BODY_BYTE};

    /// Parses `body`: the number of arguments, the total size of their
    /// names and values, and the result.
    fn arguments(body: &[u8]) -> (usize, usize, Result<(), String>) {
        let (mut count, mut total) = (0, 0);
        let result = parse(body, None, |name, value| {
            count += 1;
            total += name.len() + value.len();
            true
        });
        (count, total, result)
    }

    /// `{"<prefix><key>":[<values>]}`, with `[`, `]` around the values
    /// `depth` times.
    fn document(key: &str, depth: usize, values: usize) -> Vec<u8> {
        let values = vec!["1"; values].join(",");
        format!("{{\"{key}\":{}{values}{}}}", "[".repeat(depth), "]".repeat(depth)).into_bytes()
    }

    /// Each argument comes with its text in the body.
    #[test]
    fn arguments_with_where_their_values_are() {
        let body = br#"{"a":{"b":"x\u0041"},"c":[1,null],"d":true}"#;
        let mut got = Vec::new();
        parse_with_spans(body, None, |name, value, span| {
            got.push((name.to_vec(), value.to_vec(), body[span].to_vec()));
            true
        })
        .unwrap();
        let expected: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = [
            ("json.a.b", "xA", r#""x\u0041""#),
            ("json.c.array_0", "1", "1"),
            ("json.c.array_1", "", "null"),
            ("json.d", "true", "true"),
        ]
        .iter()
        .map(|(n, v, t)| (n.as_bytes().to_vec(), v.as_bytes().to_vec(), t.as_bytes().to_vec()))
        .collect();
        assert_eq!(got, expected);
    }

    /// A long key over many values is repeated in the name of each: the
    /// arguments stop at their allowance, with the error of the limit. A
    /// body that only gives some of its arguments always reports an error.
    #[test]
    fn total_size_of_arguments_is_bounded() {
        let body = document(&"k".repeat(2_000), 1, 100);
        let (count, total, result) = arguments(&body);
        assert_eq!(
            result.unwrap_err(),
            format!("Argument names and values exceed the limit of 65536 bytes for a {} byte request body", body.len())
        );
        assert!(total <= FLOOR, "{total}");
        assert!(count < 100, "{count}");

        // An array of 999 numbers under a short key has names of more
        // than 8 times the body, within the floor.
        let body = document("ids", 1, 999);
        let (count, total, result) = arguments(&body);
        assert_eq!(result, Ok(()));
        assert_eq!(count, 999);
        assert!(total > PER_BODY_BYTE * body.len() && total <= FLOOR, "{total}");
    }

    /// The allowance is for names and values together, to the byte: the
    /// floor for a small body, 8 times its size for a larger one.
    #[test]
    fn the_allowance_is_exact() {
        // 1000 numbers under a key of 49 bytes are 64 890 bytes of names
        // and values, and `json.pad` has the rest of the floor in its
        // value, or one byte more.
        let with_pad = |len: usize| {
            let numbers = vec!["1"; 1000].join(",");
            format!("{{\"{}\":[{numbers}],\"pad\":\"{}\"}}", "k".repeat(49), "v".repeat(len)).into_bytes()
        };
        let (count, total, result) = arguments(&with_pad(638));
        assert_eq!((count, total, result), (1001, FLOOR, Ok(())));
        let (count, total, result) = arguments(&with_pad(639));
        assert_eq!((count, total), (1000, 64_890));
        assert!(result.is_err());

        // `{"a":[1,1,...]}`: 2 bytes of body for each element, and 15 or
        // more of name and value.
        let body = document("a", 1, 20_000);
        let (count, total, result) = arguments(&body);
        assert_eq!(
            result.unwrap_err(),
            format!(
                "Argument names and values exceed the limit of {} bytes for a {} byte request body",
                PER_BODY_BYTE * body.len(),
                body.len()
            )
        );
        assert!(count < 20_000 && total <= PER_BODY_BYTE * body.len(), "{count} {total}");
        // The next argument is the one that did not fit.
        let next = format!("json.a.array_{count}").len() + 1;
        assert!(total + next > PER_BODY_BYTE * body.len(), "{total}");
    }
}
