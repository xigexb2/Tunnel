//! Decoding of `application/x-www-form-urlencoded` bodies into JSON, driven
//! by the media type's schema and `encoding` object.

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::coerce::{self, deref};
use super::error::{ErrorClass, Location, Violation};
use super::spec::CompiledMediaType;

/// Deepest bracket nesting accepted in a field name such as `a[b][c]`.
/// Bounds recursion in [`insert_path`] and [`navigate`].
pub(crate) const MAX_NESTING: usize = 32;

/// RFC 3986 reserved characters, which a field may only contain unencoded
/// when its encoding sets `allowReserved: true`. Without `+`: in a form
/// body it is how a space is written (a plus sign is `%2B`), and what
/// every browser sends for one.
const RESERVED: &[char] = &[':', '/', '?', '#', '[', ']', '@', '!', '$', '&', '\'', '(', ')', '*', ',', ';', '='];

/// Decode a form body into a JSON object suitable for schema validation.
pub fn decode(raw: &[u8], media: Option<&CompiledMediaType>, root: &Value) -> Result<Value, Vec<Violation>> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| vec![invalid_encoding("", "invalid_utf8", "Form body is not valid UTF-8".to_string())])?;

    let schema = media.and_then(|m| m.schema.as_ref()).map(|s| deref(root, s));
    let encoding = media.and_then(|m| m.encoding.as_ref());

    // Group raw (still encoded) values by top-level field name.
    // The fields are in the order of the body (their errors are reported
    // in it); `positions` is where each name is among them.
    let mut fields: Vec<(String, Vec<Occurrence>)> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_key).map_err(|e| {
            vec![invalid_encoding(
                "",
                "percent_encoding",
                format!("Malformed URL encoding in field name '{raw_key}': {e}"),
            )]
        })?;
        let (top, path) = split_bracket_path(&key)
            .map_err(|e| vec![invalid_encoding("", "nesting", format!("Malformed field name '{key}': {e}"))])?;
        if path.len() > MAX_NESTING {
            return Err(vec![invalid_encoding(
                "",
                "nesting",
                format!("Field '{top}' is nested deeper than {MAX_NESTING} levels"),
            )]);
        }
        match positions.get(&top) {
            Some(&position) => fields[position].1.push((path, raw_value.to_string())),
            None => {
                positions.insert(top.clone(), fields.len());
                fields.push((top, vec![(path, raw_value.to_string())]));
            }
        }
    }

    let mut errors = Vec::new();
    let mut object = Map::new();

    for (name, occurrences) in fields {
        let field_schema = coerce::property_schema(root, schema, &name);
        let field_encoding = encoding.and_then(|e| e.get(&name));
        let field_path = format!("/{name}");

        match decode_field(&name, &occurrences, field_schema, field_encoding, root) {
            Ok(value) => {
                object.insert(name, value);
            }
            Err(e) => errors.push(match e {
                FieldError::Encoding(msg) => invalid_encoding(&field_path, "percent_encoding", msg),
                FieldError::Nesting(msg) => {
                    invalid_encoding(&field_path, "nesting", format!("Field '{name}' is malformed: {msg}"))
                }
                FieldError::Syntax(msg) => {
                    Violation::new(Location::Body, ErrorClass::InvalidSyntax, Some("invalid_json"), &field_path, msg)
                }
                FieldError::Reserved => invalid_encoding(
                    &field_path,
                    "reserved_characters",
                    format!("Field '{name}' contains reserved characters but its encoding does not set allowReserved"),
                ),
            }),
        }
    }

    if errors.is_empty() { Ok(Value::Object(object)) } else { Err(errors) }
}

enum FieldError {
    Encoding(String),
    /// Bracketed names that do not make one structure.
    Nesting(String),
    Syntax(String),
    Reserved,
}

/// One occurrence of a field: its bracket path and still-encoded value.
type Occurrence = (Vec<String>, String);

fn decode_field(
    name: &str,
    occurrences: &[Occurrence],
    schema: Option<&Value>,
    encoding: Option<&Value>,
    root: &Value,
) -> Result<Value, FieldError> {
    let content_type = encoding.and_then(|e| e.get("contentType")).and_then(Value::as_str);
    let allow_reserved = encoding.and_then(|e| e.get("allowReserved")).and_then(Value::as_bool).unwrap_or(false);
    let style = encoding.and_then(|e| e.get("style")).and_then(Value::as_str).unwrap_or("form");
    let explode = encoding.and_then(|e| e.get("explode")).and_then(Value::as_bool).unwrap_or(style == "form");

    // A field with its own content type is an embedded document. Given
    // more than once, each is validated: the validator sees them as an
    // array, which a schema for one document refuses. (The last was
    // validated alone.)
    if let Some(content_type) = content_type {
        let mut documents = Vec::with_capacity(occurrences.len());
        for (_, raw) in occurrences {
            let decoded = percent_decode(raw).map_err(FieldError::Encoding)?;
            documents.push(if is_json_content_type(content_type) {
                super::value::from_str(&decoded)
                    .map_err(|e| FieldError::Syntax(format!("Field '{name}' is not valid JSON: {e}")))?
            } else {
                Value::String(decoded)
            });
        }
        return Ok(if documents.len() == 1 { documents.pop().unwrap() } else { Value::Array(documents) });
    }

    // Bracketed keys (`content[0][name]`) build a nested structure.
    if occurrences.iter().any(|(path, _)| !path.is_empty()) {
        let mut value = Value::Null;
        for (path, raw) in occurrences {
            let leaf_schema = navigate(root, schema, path);
            let item = decode_scalar(raw, leaf_schema, allow_reserved, root)?;
            insert_path(&mut value, path, item).map_err(FieldError::Nesting)?;
        }
        return Ok(value);
    }

    let is_array = coerce::is_array_schema(root, schema);
    let items_schema = coerce::items_schema(root, schema);

    if is_array {
        // The delimiter separating items, if the style packs several items
        // into one value. It is exempt from the reserved-character rule.
        let delimiter = match style {
            "pipeDelimited" => Some('|'),
            "spaceDelimited" => Some(' '),
            _ if !explode => Some(','),
            _ => None,
        };
        let mut items = Vec::new();
        for (_, raw) in occurrences {
            let decoded = decode_string(raw, allow_reserved, delimiter)?;
            match delimiter {
                Some(d) => {
                    for piece in decoded.split(d) {
                        items.push(coerce::coerce(piece, root, items_schema));
                    }
                }
                None => items.push(coerce::coerce(&decoded, root, items_schema)),
            }
        }
        return Ok(Value::Array(items));
    }

    let mut values = Vec::with_capacity(occurrences.len());
    for (_, raw) in occurrences {
        values.push(decode_scalar(raw, schema, allow_reserved, root)?);
    }
    Ok(if values.len() == 1 {
        values.pop().unwrap()
    } else {
        // Repeated scalar field: hand the validator an array so the type
        // mismatch is reported.
        Value::Array(values)
    })
}

fn decode_scalar(raw: &str, schema: Option<&Value>, allow_reserved: bool, root: &Value) -> Result<Value, FieldError> {
    let decoded = decode_string(raw, allow_reserved, None)?;
    Ok(coerce::coerce(&decoded, root, schema))
}

/// Percent-decode a raw field value after checking the reserved-character
/// rule on its still-encoded form. `delimiter` is a style delimiter that is
/// allowed even though it is a reserved character.
fn decode_string(raw: &str, allow_reserved: bool, delimiter: Option<char>) -> Result<String, FieldError> {
    if !allow_reserved && raw.chars().any(|c| RESERVED.contains(&c) && Some(c) != delimiter) {
        return Err(FieldError::Reserved);
    }
    percent_decode(raw).map_err(FieldError::Encoding)
}

fn is_json_content_type(content_type: &str) -> bool {
    content_type.parse::<mime::Mime>().map(|m| super::content_type::is_json(&m)).unwrap_or(false)
}

/// Walk a schema along a bracket path: numeric segments select `items`,
/// others select `properties`.
pub(crate) fn navigate<'a>(root: &'a Value, schema: Option<&'a Value>, path: &[String]) -> Option<&'a Value> {
    let mut current = schema;
    for segment in path {
        current = if segment.is_empty() || segment.chars().all(|c| c.is_ascii_digit()) {
            coerce::items_schema(root, current)
        } else {
            coerce::property_schema(root, current, segment)
        };
        current?;
    }
    current
}

/// `content[0][name]` → (`content`, [`0`, `name`]).
///
/// A name with brackets is a name followed by `[segment]`s and nothing
/// else. Anything after a `]` that does not open a segment (`a[b]c`), or
/// a `[` that is not closed (`a[b`), is an error: backends differ on it
/// (PHP drops the `c` and reads `a[b` as `a_b`, others keep the name as
/// written). (`c` was dropped, and `a[b` read as `a[b]`.)
pub(crate) fn split_bracket_path(key: &str) -> Result<(String, Vec<String>), String> {
    let Some(open) = key.find('[') else {
        return Ok((key.to_string(), Vec::new()));
    };
    let top = key[..open].to_string();
    let mut path = Vec::new();
    let mut rest = &key[open..];
    while !rest.is_empty() {
        let segment = rest.strip_prefix('[').ok_or_else(|| format!("'{rest}' follows a ']'"))?;
        let close = segment.find(']').ok_or("a '[' is not closed")?;
        path.push(segment[..close].to_string());
        rest = &segment[close + 1..];
    }
    Ok((top, path))
}

/// Insert `leaf` at `path` inside `target` (`Null` where nothing is yet),
/// creating arrays for numeric or empty segments and objects otherwise.
///
/// Array indexes must be dense: an index may address an existing item or
/// append one, but never skip ahead. Otherwise a key like `a[99999]` could
/// make the decoder allocate arbitrarily large arrays.
///
/// A place is given one value: `a[b]=1&a[b]=2`, `a=1&a[b]=2` and
/// `a[b]=1&a[0]=2` are errors, since one backend keeps the first, another
/// the last, and a third both. (The last was kept.)
pub(crate) fn insert_path(target: &mut Value, path: &[String], leaf: Value) -> Result<(), String> {
    if path.len() > MAX_NESTING {
        return Err(format!("nesting deeper than {MAX_NESTING} levels"));
    }
    let Some((segment, rest)) = path.split_first() else {
        if !target.is_null() {
            return Err("a value is given twice".to_string());
        }
        *target = leaf;
        return Ok(());
    };

    if segment.is_empty() || segment.chars().all(|c| c.is_ascii_digit()) {
        if target.is_null() {
            *target = Value::Array(Vec::new());
        }
        let Some(items) = target.as_array_mut() else {
            return Err(format!("'[{segment}]' is an index where a value or a name was given"));
        };
        let index = if segment.is_empty() {
            items.len()
        } else {
            segment.parse::<usize>().map_err(|_| format!("invalid array index '{segment}'"))?
        };
        if index > items.len() {
            return Err(format!("array index {index} skips ahead of the {} items received so far", items.len()));
        }
        if index == items.len() {
            items.push(Value::Null);
        }
        insert_path(&mut items[index], rest, leaf)
    } else {
        if target.is_null() {
            *target = Value::Object(Map::new());
        }
        let Some(object) = target.as_object_mut() else {
            return Err(format!("'[{segment}]' is a name where a value or an index was given"));
        };
        insert_path(object.entry(segment.clone()).or_insert(Value::Null), rest, leaf)
    }
}

/// Strict percent-decoding: every `%` must be followed by two hex digits and
/// the result must be UTF-8. `+` decodes to a space.
fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = crate::hex_escape(bytes.get(i + 1..i + 3))
                    .ok_or_else(|| format!("invalid percent-escape at byte {i}"))?;
                out.push(hex);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "decoded value is not valid UTF-8".to_string())
}

fn invalid_encoding(target: &str, detail: &str, message: String) -> Violation {
    Violation::new(Location::Body, ErrorClass::InvalidEncoding, Some(detail), target, message)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A body of fields that all have another name costs what it is long:
    /// each pair looked for its name among all the names before it.
    #[test]
    fn many_field_names() {
        let body: String = (0..150_000).map(|n| format!("f{n}=&")).collect();
        let start = std::time::Instant::now();
        let decoded = decode(body.as_bytes(), None, &Value::Null).unwrap();
        assert_eq!(decoded.as_object().unwrap().len(), 150_000);
        // 17 seconds in a release build when it was the square, 0.1 now.
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "{:?}", start.elapsed());
        // A name twice is one field.
        let decoded = decode(b"b=1&a=2&b=3", None, &Value::Null).unwrap();
        assert_eq!(decoded, json!({"a": 2, "b": [1, 3]}));
    }

    #[test]
    fn bracket_paths() {
        assert_eq!(split_bracket_path("a"), Ok(("a".into(), vec![])));
        assert_eq!(split_bracket_path("content[0][name]"), Ok(("content".into(), vec!["0".into(), "name".into()])));
        assert_eq!(split_bracket_path("x[]"), Ok(("x".into(), vec!["".into()])));
        assert_eq!(split_bracket_path("x[a[b]]"), Err("']' follows a ']'".into()));
        for malformed in ["a[b]c", "a[b", "a[b]]", "a[b][c"] {
            assert!(split_bracket_path(malformed).is_err(), "{malformed}");
            let error = &decode(format!("{malformed}=1").as_bytes(), None, &Value::Null).unwrap_err()[0];
            assert_eq!(error.detail.as_deref(), Some("nesting"));
        }
    }

    #[test]
    fn nested_insert() {
        let mut v = Value::Null;
        insert_path(&mut v, &["0".into(), "name".into()], json!(true)).unwrap();
        insert_path(&mut v, &["0".into(), "age".into()], json!(4)).unwrap();
        insert_path(&mut v, &["1".into(), "name".into()], json!(false)).unwrap();
        insert_path(&mut v, &["".into()], json!("appended")).unwrap();
        assert_eq!(v, json!([{"name": true, "age": 4}, {"name": false}, "appended"]));
    }

    /// A place given two values, or a value and a structure, is an error.
    #[test]
    fn a_place_is_given_one_value() {
        let decode_err = |body: &str| decode(body.as_bytes(), None, &Value::Null).unwrap_err()[0].clone();
        for body in ["a[b]=1&a[b]=2", "a=1&a[b]=2", "a[b]=2&a=1", "a[b]=1&a[0]=2", "a[0]=1&a[b]=2", "a[0]=1&a[0]=2"] {
            let error = decode_err(body);
            assert_eq!(
                (error.class, error.detail.as_deref()),
                (ErrorClass::InvalidEncoding, Some("nesting")),
                "{body}"
            );
        }
        assert_eq!(
            decode(b"a[]=1&a[]=2&b[x]=1&b[y]=2", None, &Value::Null).unwrap(),
            json!({"a": [1, 2], "b": {"x": 1, "y": 2}})
        );
        // A field with its own content type, given twice: both documents.
        let media = CompiledMediaType {
            media_type: "application/x-www-form-urlencoded".parse().unwrap(),
            schema: Some(json!({"type": "object", "properties": {"j": {"type": "object"}}})),
            schema_validator: None,
            encoding: Some(json!({"j": {"contentType": "application/json"}})),
        };
        let decoded = decode(b"j=%7B%22a%22%3A1%7D&j=%7B%7D", Some(&media), &Value::Null).unwrap();
        assert_eq!(decoded, json!({"j": [{"a": 1}, {}]}));
    }

    #[test]
    fn sparse_index_and_deep_nesting_are_rejected() {
        let mut v = Value::Null;
        assert!(insert_path(&mut v, &["99999".into()], json!(1)).is_err());
        let deep: Vec<String> = (0..=MAX_NESTING).map(|i| i.to_string()).collect();
        assert!(insert_path(&mut v, &deep, json!(1)).is_err());

        let sparse = decode(b"a[5]=1", None, &Value::Null).unwrap_err();
        assert_eq!(sparse[0].class, ErrorClass::InvalidEncoding);
        let key = format!("a{}=1", "[b]".repeat(MAX_NESTING + 1));
        assert!(decode(key.as_bytes(), None, &Value::Null).is_err());
    }

    #[test]
    fn strict_percent_decoding() {
        assert_eq!(percent_decode("a+b%20c").unwrap(), "a b c");
        assert!(percent_decode("%zz").is_err());
        assert!(percent_decode("%2").is_err());
        // A sign is not a hex digit.
        assert!(percent_decode("%+A").is_err());
        assert!(percent_decode("%-1").is_err());
    }

    #[test]
    fn decode_without_schema_keeps_strings_and_repeats() {
        let v = decode(b"a=1&b=x&b=y", None, &Value::Null).unwrap();
        assert_eq!(v, json!({"a": 1, "b": ["x", "y"]}));
    }
}
