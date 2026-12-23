//! Reading JSON values strictly.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, EnumAccess, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Parse JSON text into a value, refusing a key twice in an object.
pub fn from_str(text: &str) -> serde_json::Result<Value> {
    from_slice(text.as_bytes())
}

/// Parse JSON bytes into a value, refusing a key twice in an object.
pub fn from_slice(bytes: &[u8]) -> serde_json::Result<Value> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let Json(value) = Json::deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// A JSON value read through serde from JSON or YAML text, refusing what
/// serde_json's own `Value` lets through: a key twice in an object (one
/// reader takes the first, another the last; RFC 8259: "The names within
/// an object SHOULD be unique") and a number JSON cannot hold.
pub struct Json(pub Value);

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor).map(Json)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a value JSON can hold")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }

    fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
        Ok(Value::from(n))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
        Ok(Value::from(n))
    }

    fn visit_f64<E: de::Error>(self, n: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(n)
            .map(Value::Number)
            .ok_or_else(|| E::custom(format!("the number {n} has no JSON form")))
    }

    fn visit_str<E>(self, s: &str) -> Result<Value, E> {
        Ok(Value::String(s.to_string()))
    }

    fn visit_string<E>(self, s: String) -> Result<Value, E> {
        Ok(Value::String(s))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Json(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        // A key is read as a string, which serde_yaml gives as written
        // (`0x1F:` is "0x1F").
        while let Some(key) = map.next_key::<String>()? {
            let Json(value) = map.next_value()?;
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("the key '{key}' is twice in an object")));
            }
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }

    /// serde_yaml gives a tagged value as an enum.
    fn visit_enum<A: EnumAccess<'de>>(self, _: A) -> Result<Value, A::Error> {
        Err(de::Error::custom("a tag is not one of YAML's JSON schema ruleset"))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// As serde_json reads JSON, except that a key twice is an error (the
    /// last one won).
    #[test]
    fn a_key_twice_is_refused() {
        assert_eq!(from_str(r#"{"a": [1, {"b": null}], "c": 1.5}"#).unwrap(), json!({"a": [1, {"b": null}], "c": 1.5}));
        assert!(from_str(r#"{"a": 1, "a": 2}"#).is_err());
        assert!(from_str(r#"[{"x": {"a": 1, "a": 1}}]"#).is_err());
        assert!(from_str(r#"{"a": 1} x"#).is_err());
        assert!(from_str(&format!("{}{}", "[".repeat(200), "]".repeat(200))).is_err());
    }
}
