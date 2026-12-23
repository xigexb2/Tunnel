//! Document-level rewrites applied before schemas are compiled.
//!
//! * OpenAPI 3.0.x schemas are a dialect of JSON Schema with `nullable` and
//!   boolean `exclusiveMinimum`/`exclusiveMaximum`. They are rewritten into
//!   their Draft 2020-12 equivalents so one validator engine serves both 3.0
//!   and 3.1 documents.
//! * For request validation, `readOnly` properties are removed from `required`,
//!   since a client is not expected to send them.

use serde_json::{Map, Value};

use super::coerce::deref;
use super::error::SpecError;

/// Keys whose values are data, not schemas, and must not be rewritten.
const DATA_KEYS: &[&str] = &["example", "examples", "default", "const", "enum"];

/// Keys whose value is a map from names the document's author chose
/// (property names, component names, paths, media types) to objects. Such a
/// map is not a schema, and its keys are not keywords: a property may be
/// called `nullable`, `default` or `enum`.
const NAME_MAP_KEYS: &[&str] = &[
    // JSON Schema.
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
    // OpenAPI.
    "paths",
    "webhooks",
    "callbacks",
    "responses",
    "content",
    "encoding",
    "headers",
    "variables",
    "schemas",
    "parameters",
    "requestBodies",
    "securitySchemes",
    "links",
    "pathItems",
];

pub fn is_openapi_30(version: &str) -> bool {
    version.starts_with("3.0")
}

/// Rewrite OpenAPI 3.0 schema keywords into JSON Schema 2020-12 form.
pub fn apply_openapi_30(doc: &mut Value) -> Result<(), SpecError> {
    walk_schemas(doc, &mut |obj| {
        if let Some(nullable) = obj.remove("nullable")
            && nullable.as_bool() == Some(true)
        {
            add_null_type(obj);
        }
        rewrite_exclusive_bound(obj, "exclusiveMinimum", "minimum")?;
        rewrite_exclusive_bound(obj, "exclusiveMaximum", "maximum")?;
        Ok(())
    })
}

/// OpenAPI 3.0.4, `nullable`: "This keyword only takes effect if `type` is
/// explicitly defined within the same Schema Object", and "Other Schema
/// Object constraints retain their defined behavior, and therefore may
/// disallow the use of `null` as a value". So only `type` changes: an
/// `enum` without `null` still refuses it.
fn add_null_type(obj: &mut Map<String, Value>) {
    match obj.get_mut("type") {
        Some(Value::String(t)) => {
            let types = vec![Value::String(t.clone()), Value::String("null".into())];
            obj.insert("type".into(), Value::Array(types));
        }
        Some(Value::Array(types)) if !types.iter().any(|t| t == "null") => {
            types.push(Value::String("null".into()));
        }
        _ => {}
    }
}

/// OpenAPI 3.0: `exclusiveMinimum: true` modifies `minimum`. Draft 2020-12:
/// `exclusiveMinimum` is itself the bound.
fn rewrite_exclusive_bound(obj: &mut Map<String, Value>, exclusive: &str, bound: &str) -> Result<(), SpecError> {
    match obj.get(exclusive) {
        None => Ok(()),
        Some(Value::Bool(true)) => {
            obj.remove(exclusive);
            if let Some(limit) = obj.remove(bound) {
                obj.insert(exclusive.to_string(), limit);
            }
            Ok(())
        }
        Some(Value::Bool(false)) => {
            obj.remove(exclusive);
            Ok(())
        }
        Some(other) => {
            Err(SpecError::SchemaCompile(format!("'{exclusive}' must be a boolean in OpenAPI 3.0.x, found {other}")))
        }
    }
}

/// Remove `readOnly` properties from every `required` list.
pub fn strip_read_only_required(doc: &mut Value) {
    // Lookups follow `$ref`, which needs an unmodified view of the document.
    let root = doc.clone();
    let _ = walk_schemas(doc, &mut |obj| {
        let Some(Value::Array(required)) = obj.get("required") else {
            return Ok(());
        };
        let Some(properties) = obj.get("properties") else {
            return Ok(());
        };
        let keep: Vec<Value> = required
            .iter()
            .filter(|name| {
                let read_only = name
                    .as_str()
                    .and_then(|n| properties.get(n))
                    .map(|p| deref(&root, p))
                    .and_then(|p| p.get("readOnly"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                !read_only
            })
            .cloned()
            .collect();
        obj.insert("required".into(), Value::Array(keep));
        Ok(())
    });
}

/// Visit every JSON object in the document that could be a schema, depth
/// first, skipping data-valued keys.
fn walk_schemas<F>(value: &mut Value, visit: &mut F) -> Result<(), SpecError>
where
    F: FnMut(&mut Map<String, Value>) -> Result<(), SpecError>,
{
    match value {
        Value::Object(obj) => {
            for (key, child) in obj.iter_mut() {
                if NAME_MAP_KEYS.contains(&key.as_str()) {
                    walk_name_map(child, visit)?;
                } else if !DATA_KEYS.contains(&key.as_str()) {
                    walk_schemas(child, visit)?;
                }
            }
            visit(obj)
        }
        Value::Array(items) => {
            for item in items {
                walk_schemas(item, visit)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The value of one of [`NAME_MAP_KEYS`]: when it is a map, its values are
/// walked whatever their names, and the map itself is not visited. (The
/// `parameters` of an operation is a list, walked as any other.)
fn walk_name_map<F>(value: &mut Value, visit: &mut F) -> Result<(), SpecError>
where
    F: FnMut(&mut Map<String, Value>) -> Result<(), SpecError>,
{
    match value {
        Value::Object(named) => named.values_mut().try_for_each(|child| walk_schemas(child, visit)),
        other => walk_schemas(other, visit),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// `nullable` adds `null` to `type`, and to nothing else: an `enum`
    /// that does not list `null` refuses it (it was added to the `enum`),
    /// and without a `type` the keyword has no effect.
    #[test]
    fn nullable_changes_the_type_only() {
        let mut doc = json!({"s": {"type": "string", "nullable": true, "enum": ["a"]}});
        apply_openapi_30(&mut doc).unwrap();
        assert_eq!(doc["s"], json!({"type": ["string", "null"], "enum": ["a"]}));

        let mut doc = json!({"s": {"nullable": true, "enum": ["a"]}});
        apply_openapi_30(&mut doc).unwrap();
        assert_eq!(doc["s"], json!({"enum": ["a"]}));
    }

    #[test]
    fn boolean_exclusive_minimum_is_rewritten() {
        let mut doc = json!({"s": {"type": "number", "minimum": 5, "exclusiveMinimum": true}});
        apply_openapi_30(&mut doc).unwrap();
        assert_eq!(doc["s"], json!({"type": "number", "exclusiveMinimum": 5}));
    }

    #[test]
    fn numeric_exclusive_minimum_is_rejected_in_30() {
        let mut doc = json!({"s": {"type": "number", "exclusiveMinimum": 5}});
        assert!(matches!(apply_openapi_30(&mut doc), Err(SpecError::SchemaCompile(_))));
    }

    #[test]
    fn examples_are_not_rewritten() {
        let mut doc = json!({"s": {"type": "string", "example": {"nullable": true}}});
        apply_openapi_30(&mut doc).unwrap();
        assert_eq!(doc["s"]["example"], json!({"nullable": true}));
    }

    /// The names of properties are not keywords: a property called
    /// `nullable` is kept, one called `exclusiveMinimum` is no error, and
    /// the schema of one called `default` or `enum` is rewritten as any
    /// other. (They were taken for the keywords of the `properties` map.)
    #[test]
    fn properties_named_like_keywords() {
        let mut doc = json!({"s": {"type": "object", "properties": {
            "nullable": {"type": "string", "nullable": true},
            "exclusiveMinimum": {"type": "number"},
            "default": {"type": "string", "nullable": true},
            "enum": {"type": "integer", "minimum": 1, "exclusiveMinimum": true},
        }}});
        apply_openapi_30(&mut doc).unwrap();
        assert_eq!(
            doc["s"]["properties"],
            json!({
                "nullable": {"type": ["string", "null"]},
                "exclusiveMinimum": {"type": "number"},
                "default": {"type": ["string", "null"]},
                "enum": {"type": "integer", "exclusiveMinimum": 1},
            })
        );
    }

    /// As above for `required`: the schema of a property called `default`
    /// is visited.
    #[test]
    fn read_only_under_a_property_named_like_a_keyword() {
        let mut doc = json!({"s": {"properties": {"default": {
            "required": ["id"], "properties": {"id": {"readOnly": true}}
        }}}});
        strip_read_only_required(&mut doc);
        assert_eq!(doc["s"]["properties"]["default"]["required"], json!([]));
    }

    #[test]
    fn read_only_is_removed_from_required() {
        let mut doc = json!({"components": {"schemas": {"Id": {"type": "string", "readOnly": true}}},
        "s": {"required": ["id", "name", "ref"], "properties": {
            "id": {"readOnly": true}, "name": {}, "ref": {"$ref": "#/components/schemas/Id"}
        }}});
        strip_read_only_required(&mut doc);
        assert_eq!(doc["s"]["required"], json!(["name"]));
    }
}
