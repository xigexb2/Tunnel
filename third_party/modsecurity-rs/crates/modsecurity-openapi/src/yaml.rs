//! Reading an OpenAPI document written in YAML into JSON.
//!
//! OpenAPI 3.0.4 (and 3.1.1), Format: "Keys used in YAML maps MUST be
//! limited to a scalar string, as defined by the YAML Failsafe schema
//! ruleset", so a key is its text (`200:` is `"200"`, `0x1F:` is `"0x1F"`);
//! and "Tags MUST be limited to those allowed by YAML's JSON schema
//! ruleset", so a tag is a load error. So are a key twice in a map, which
//! one reader would take first and another last, and a number JSON cannot
//! hold (`.inf`, `.nan`) ([`Json`]).
//!
//! Merge keys (`<<: *base`) are applied. They are YAML 1.1, and OpenAPI
//! recommends YAML 1.2, where `<<` is an ordinary key; but a document that
//! uses them means the merge, and as an ordinary key the merged
//! constraints would be lost without a word.

use serde_json::Value;

use super::error::SpecError;
use super::value::Json;

/// Parse a YAML document into JSON, as the module says.
pub fn parse(text: &str) -> Result<Value, SpecError> {
    let Json(mut value) = serde_yaml::from_str(text).map_err(|e| SpecError::Parse(e.to_string()))?;
    apply_merge_keys(&mut value)?;
    Ok(value)
}

/// Apply the merge keys: the entries of the map (or maps) under `<<` are
/// added to the map that has it, which keeps its own entries, and an
/// earlier map of a list wins over a later one.
fn apply_merge_keys(value: &mut Value) -> Result<(), SpecError> {
    match value {
        Value::Array(items) => items.iter_mut().try_for_each(apply_merge_keys),
        Value::Object(map) => {
            map.values_mut().try_for_each(apply_merge_keys)?;
            let Some(merged) = map.remove("<<") else { return Ok(()) };
            let sources = match merged {
                Value::Object(source) => vec![source],
                Value::Array(items) => items
                    .into_iter()
                    .map(|item| match item {
                        Value::Object(source) => Ok(source),
                        _ => Err(SpecError::Parse("a YAML merge key must name maps".to_string())),
                    })
                    .collect::<Result<_, _>>()?,
                _ => return Err(SpecError::Parse("a YAML merge key must name a map".to_string())),
            };
            for (key, value) in sources.into_iter().flatten() {
                map.entry(key).or_insert(value);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
