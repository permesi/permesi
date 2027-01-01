//! Compares what the console sends and reads with the published API, for native tests.

use serde_json::Value;
use std::{collections::BTreeSet, error::Error};

/// The fields of an object must be those of its schema: all required ones and no others.
pub(crate) fn matches_schema(name: &str, value: &Value) -> Result<(), Box<dyn Error>> {
    let openapi: Value =
        serde_json::from_str(include_str!("../../../../docs/openapi/permesi.json"))?;
    let schema = openapi
        .pointer(&format!("/components/schemas/{name}"))
        .ok_or("Missing schema")?;
    let known: BTreeSet<&str> = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or("Missing properties")?
        .keys()
        .map(String::as_str)
        .collect();
    let sent: BTreeSet<&str> = value
        .as_object()
        .ok_or("Expected an object")?
        .keys()
        .map(String::as_str)
        .collect();
    assert!(sent.is_subset(&known), "{name}: {sent:?} is not {known:?}");
    let required = schema.get("required").and_then(Value::as_array);
    for field in required.into_iter().flatten().filter_map(Value::as_str) {
        assert!(sent.contains(field), "{name} needs {field}");
    }
    Ok(())
}
