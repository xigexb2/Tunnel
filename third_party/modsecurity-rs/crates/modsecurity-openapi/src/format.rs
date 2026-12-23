//! The `format` keyword: the formats OpenAPI 3.0.4 defines, checked.
//!
//! OpenAPI 3.0.4, Data Type Format: "`format` is treated as a
//! non-validating annotation by default; the ability to validate `format`
//! varies across implementations", and "Support for any registered format
//! is strictly OPTIONAL". This validator checks the formats of the 3.0.4
//! table that constrain a value: `int32` and `int64` (signed 32 and 64 bits),
//! `byte` (base64, RFC 4648) and `date` and `date-time` (RFC 3339 `full-date`
//! and `date-time`). `float`, `double`, `binary` and `password` say nothing a
//! value could break, and any other format is an annotation: "Tools that do
//! not recognize a specific `format` MAY default back to the `type` alone,
//! as if the `format` is not specified." The same holds in 3.1 documents,
//! whose `date` and `date-time` come from JSON Schema.
//!
//! A format constrains only the values of its type: a string is not checked
//! against `int32`, which is for the `type` keyword to refuse ("JSON Schema
//! keywords and formats do NOT implicitly require the expected type").

use std::sync::OnceLock;

use base64::Engine;
use jsonschema::paths::Location;
use jsonschema::{Keyword, ValidationError, Validator};
use serde_json::{Map, Value, json};

/// The factory of the keyword, for `with_keyword("format", ...)`.
pub fn keyword<'a>(
    _: &'a Map<String, Value>,
    value: &'a Value,
    _: Location,
) -> Result<Box<dyn for<'i> Keyword<'i>>, ValidationError<'a>> {
    let format = match value.as_str() {
        Some("int32") => Some(Format::Int32),
        Some("int64") => Some(Format::Int64),
        Some("byte") => Some(Format::Byte),
        Some("date") => Some(Format::Date),
        Some("date-time") => Some(Format::DateTime),
        _ => None,
    };
    Ok(Box::new(Checked(format)))
}

#[derive(Clone, Copy)]
enum Format {
    Int32,
    Int64,
    Byte,
    Date,
    DateTime,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Int32 => "int32",
            Self::Int64 => "int64",
            Self::Byte => "byte",
            Self::Date => "date",
            Self::DateTime => "date-time",
        }
    }

    fn accepts(self, value: &Value) -> bool {
        match (self, value) {
            (Self::Int32, Value::Number(n)) => integer_within(n, i32::MIN.into(), i32::MAX.into()),
            (Self::Int64, Value::Number(n)) => integer_within(n, i64::MIN.into(), i64::MAX.into()),
            (Self::Byte, Value::String(s)) => base64::engine::general_purpose::STANDARD.decode(s).is_ok(),
            (Self::Date, Value::String(_)) => rfc3339("date").is_valid(value),
            (Self::DateTime, Value::String(_)) => rfc3339("date-time").is_valid(value),
            _ => true,
        }
    }
}

/// Whether `n` is an integer from `min` to `max`. OpenAPI 3.0.4: "both `1`
/// and `1.0` are equivalent, and are both considered to be integers", so a
/// float with no fraction counts; one with a fraction is for `type:
/// integer` to refuse, and is in range when its value is.
fn integer_within(n: &serde_json::Number, min: i128, max: i128) -> bool {
    if let Some(i) = n.as_i64() {
        return (min..=max).contains(&i128::from(i));
    }
    if let Some(u) = n.as_u64() {
        return i128::from(u) <= max;
    }
    n.as_f64().is_some_and(|f| f >= min as f64 && f <= max as f64)
}

/// jsonschema's own check of an RFC 3339 format, through a validator of
/// that format alone (its functions are not public).
fn rfc3339(format: &'static str) -> &'static Validator {
    static DATE: OnceLock<Validator> = OnceLock::new();
    static DATE_TIME: OnceLock<Validator> = OnceLock::new();
    let cell = if format == "date" { &DATE } else { &DATE_TIME };
    cell.get_or_init(|| {
        jsonschema::options()
            .should_validate_formats(true)
            .build(&json!({ "format": format }))
            .expect("a schema of one format compiles")
    })
}

/// The keyword of one schema: the format to check, or `None` for one that
/// is an annotation.
struct Checked(Option<Format>);

impl<'i> Keyword<'i> for Checked {
    fn validate(&self, instance: &'i Value) -> Result<(), ValidationError<'i>> {
        match self.0 {
            Some(format) if !format.accepts(instance) => {
                Err(ValidationError::custom(format!("{instance} is not a \"{}\"", format.name())))
            }
            _ => Ok(()),
        }
    }

    fn is_valid(&self, instance: &'i Value) -> bool {
        self.0.is_none_or(|format| format.accepts(instance))
    }
}

/// The format a violation of this keyword names: the last quoted word of
/// its message.
pub fn violated(message: &str) -> Option<&str> {
    message.strip_suffix('"')?.rsplit_once('"').map(|(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepts(format: &str, value: Value) -> bool {
        let validator =
            jsonschema::options().with_keyword("format", keyword).build(&json!({ "format": format })).unwrap();
        let valid = validator.is_valid(&value);
        assert_eq!(valid, validator.validate(&value).is_ok(), "{format} {value}");
        valid
    }

    #[test]
    fn integers() {
        for (format, valid, invalid) in [
            (
                "int32",
                vec![json!(0), json!(-2147483648), json!(2147483647), json!(1.0), json!(-5.5)],
                vec![json!(2147483648_i64), json!(-2147483649_i64), json!(1e10)],
            ),
            (
                "int64",
                vec![json!(i64::MIN), json!(i64::MAX), json!(9.2e18)],
                vec![json!(u64::MAX), json!(1e19), json!(-1e19)],
            ),
        ] {
            for v in valid {
                assert!(accepts(format, v.clone()), "{format} {v}");
            }
            for v in invalid {
                assert!(!accepts(format, v.clone()), "{format} {v}");
            }
            // Not a number: for `type` to judge.
            assert!(accepts(format, json!("99999999999")));
        }
    }

    #[test]
    fn byte() {
        for v in ["", "YQ==", "YWI=", "YWJj", "+/+/"] {
            assert!(accepts("byte", json!(v)), "{v}");
        }
        for v in ["YQ", "YQ=", "Y===", "YW Jj", "YWJj\n", "YWJ-", "YR=="] {
            assert!(!accepts("byte", json!(v)), "{v}");
        }
        assert!(accepts("byte", json!(5)));
    }

    #[test]
    fn dates() {
        assert!(accepts("date", json!("2026-02-28")));
        assert!(accepts("date", json!("2024-02-29")));
        assert!(!accepts("date", json!("2026-02-29")));
        assert!(!accepts("date", json!("2026-2-28")));
        assert!(!accepts("date", json!("2026-02-28T00:00:00Z")));
        assert!(accepts("date-time", json!("2026-12-20T10:00:00Z")));
        assert!(accepts("date-time", json!("2026-12-20t10:00:00.5+02:00")));
        assert!(!accepts("date-time", json!("2026-12-20 10:00:00")));
        assert!(!accepts("date-time", json!("2026-12-20T25:00:00Z")));
        assert!(!accepts("date-time", json!("2026-12-20")));
    }

    /// Other formats are annotations.
    #[test]
    fn others_are_not_checked() {
        for format in ["float", "double", "binary", "password", "email", "uuid", "uri", "ipv4", "x-custom"] {
            assert!(accepts(format, json!("not that")), "{format}");
        }
    }

    #[test]
    fn violated_names_the_format() {
        assert_eq!(violated(r#""x" is not a "date-time""#), Some("date-time"));
        assert_eq!(violated("other"), None);
    }
}
