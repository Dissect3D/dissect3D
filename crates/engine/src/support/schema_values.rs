//! Closed schema value matching, shared by catalog declarations and admission.

use dissect3d_api::DeclarationValue as Value;
use std::collections::BTreeMap;

fn has_unknown_schema_keyword(root: &Value, value: &Value, edges: usize) -> bool {
    unknown_schema_keyword(root, value, edges, &mut BTreeMap::new())
}

fn unknown_schema_keyword(
    root: &Value,
    value: &Value,
    edges: usize,
    checked: &mut BTreeMap<(String, usize), bool>,
) -> bool {
    if edges > 16 {
        return true;
    }
    const KNOWN: &[&str] = &[
        "$schema",
        "$defs",
        "$ref",
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "enum",
        "const",
        "default",
        "title",
        "description",
        "x-role",
        "x-media-types",
        "x-representations",
        "x-output-policy",
    ];
    let Some(object) = value.as_object() else {
        return false;
    };
    if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
        let Some(name) = reference.strip_prefix("#/$defs/") else {
            return true;
        };
        let key = (name.to_owned(), edges);
        if let Some(unknown) = checked.get(&key) {
            return *unknown;
        }
        let unknown = root
            .get("$defs")
            .and_then(|defs| defs.get(name))
            .is_none_or(|target| unknown_schema_keyword(root, target, edges + 1, checked));
        checked.insert(key, unknown);
        return unknown;
    }
    object.iter().any(|(key, child)| {
        !KNOWN.contains(&key.as_str())
            || match key.as_str() {
                "properties" | "$defs" => child.as_object().is_some_and(|items| {
                    items
                        .values()
                        .any(|sub| unknown_schema_keyword(root, sub, edges, checked))
                }),
                "items" => unknown_schema_keyword(root, child, edges, checked),
                "x-output-policy" => false,
                _ => false,
            }
    })
}

pub(crate) fn value_matches(
    root: &Value,
    schema: &Value,
    value: &Value,
    depth: usize,
    edges: usize,
) -> Option<bool> {
    if depth > 32 || edges > 16 {
        return Some(false);
    }
    let object = schema.as_object()?;
    // References are structurally checked before any const/default evaluation.
    if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
        let name = reference.strip_prefix("#/$defs/")?;
        let target = root.get("$defs")?.get(name)?;
        return value_matches(root, target, value, depth, edges + 1);
    }
    let mut unknown = has_unknown_schema_keyword(root, schema, edges);
    if let Some(ty) = object.get("type").and_then(Value::as_str)
        && !matches_type(ty, value)
    {
        return Some(false);
    }
    if let Some(c) = object.get("const")
        && c != value
    {
        return Some(false);
    }
    if let Some(list) = object.get("enum").and_then(Value::as_array)
        && !list.contains(value)
    {
        return Some(false);
    }
    if let Some(n) = value.as_number() {
        for (key, rejected) in [
            ("minimum", std::cmp::Ordering::Less),
            ("maximum", std::cmp::Ordering::Greater),
        ] {
            if let Some(bound) = object.get(key)
                && n.compare(bound.as_number()?)? == rejected
            {
                return Some(false);
            }
        }
    }
    if let Some(s) = value.as_str() {
        let len = s.chars().count();
        if object
            .get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|min| (len as u64) < min)
            || object
                .get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|max| (len as u64) > max)
        {
            return Some(false);
        }
    }
    if let Some(items) = value.as_array() {
        if object
            .get("minItems")
            .and_then(Value::as_u64)
            .is_some_and(|min| (items.len() as u64) < min)
            || object
                .get("maxItems")
                .and_then(Value::as_u64)
                .is_some_and(|max| (items.len() as u64) > max)
        {
            return Some(false);
        }
        if let Some(item_schema) = object.get("items") {
            for item in items {
                match value_matches(root, item_schema, item, depth + 1, edges) {
                    Some(false) => return Some(false),
                    None => unknown = true,
                    Some(true) => {}
                }
            }
        }
    }
    if let Some(fields) = value.as_object() {
        if object.get("additionalProperties") == Some(&Value::Bool(false)) {
            let props = object.get("properties").and_then(Value::as_object)?;
            if fields.keys().any(|key| !props.contains_key(key)) {
                return Some(false);
            }
        }
        if let Some(required) = object.get("required").and_then(Value::as_array)
            && required
                .iter()
                .filter_map(Value::as_str)
                .any(|key| !fields.contains_key(key))
        {
            return Some(false);
        }
        if let Some(props) = object.get("properties").and_then(Value::as_object) {
            for (key, subschema) in props {
                if let Some(item) = fields.get(key) {
                    match value_matches(root, subschema, item, depth + 1, edges) {
                        Some(false) => return Some(false),
                        None => unknown = true,
                        Some(true) => {}
                    }
                }
            }
        }
    }
    if unknown { None } else { Some(true) }
}

pub(super) fn matches_type(name: &str, value: &Value) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.as_f64().is_some(),
        _ => false,
    }
}
