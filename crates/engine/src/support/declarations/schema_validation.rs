//! Task schema selection, schema-use and schema-tree validation, and value matching.

use super::*;
use crate::support::schema_values::{matches_type, value_matches};

pub(super) fn schema_for_binding(
    binding: &Value,
    key: &str,
    schemas: &BTreeMap<(String, String), SchemaRecord>,
) -> Result<Value, CatalogError> {
    let reference = &binding[key];
    let id = string(&reference["id"]).ok_or(CatalogError::InvalidPackage)?;
    let version = string(&reference["version"]).ok_or(CatalogError::InvalidPackage)?;
    Ok(schemas
        .get(&(id.to_owned(), version.to_owned()))
        .ok_or(CatalogError::InvalidPackage)?
        .document["schema"]
        .clone())
}
pub(super) fn all_task_schema<'a>(
    tasks: impl Iterator<Item = &'a (TaskKey, TaskBindingRecord)>,
    key: &str,
) -> Value {
    let mut props = Map::new();
    for (_, task) in tasks {
        let reference = &task.binding[key];
        let schema = task.schemas.iter().find(|attachment| {
            attachment.document["id"] == reference["id"]
                && attachment.document["version"] == reference["version"]
        });
        if let Some(schema) = schema
            && let Some(map) = schema.document["schema"]["properties"].as_object()
        {
            let root = &schema.document["schema"];
            props.extend(map.keys().map(|name| {
                let property_type = property_type(root, name)
                    .map_or(Value::Null, |kind| Value::String(kind.to_owned()));
                (
                    name.clone(),
                    Value::Object(BTreeMap::from([("type".into(), property_type)])),
                )
            }));
        }
    }
    Value::Object(BTreeMap::from([(
        "properties".into(),
        Value::Object(props),
    )]))
}

pub(super) fn validate_schema_use(
    schema: &SchemaRecord,
    usage: SchemaUse,
) -> Result<(), CatalogError> {
    let root = &schema.document["schema"];
    if root["type"] != "object"
        || root["additionalProperties"] != false
        || root["properties"].as_object().is_none()
    {
        return Err(CatalogError::InvalidPackage);
    }
    let props = root["properties"]
        .as_object()
        .ok_or(CatalogError::InvalidPackage)?;
    for (name, property) in props {
        match usage {
            SchemaUse::Input => {
                if property["x-role"].as_str() != Some(name.as_str())
                    || string_array(&property["x-media-types"], 1024)
                        .is_none_or(|v| v.is_empty() || v.iter().any(String::is_empty))
                    || string_array(&property["x-representations"], 1024)
                        .is_none_or(|v| v.is_empty() || v.iter().any(String::is_empty))
                    || property["type"] != "array"
                    || property["items"].is_null()
                    || property["minItems"].as_u64().is_none()
                    || property["maxItems"].as_u64().is_none()
                {
                    return Err(CatalogError::InvalidPackage);
                }
            }
            SchemaUse::Output => {
                validate_output_policy(&property["x-output-policy"])?;
            }
            SchemaUse::Parameters => {}
        }
    }
    Ok(())
}

pub(super) fn validate_whole_mesh_schema(
    input: &Value,
    parameters: &Value,
    output: &Value,
) -> Result<(), CatalogError> {
    let mesh_role = serde_json::json!({
        "type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 1,
    });
    let mut input_role = mesh_role.clone();
    input_role["x-role"] = "mesh".into();
    input_role["x-media-types"] = serde_json::json!([dissect3d_api::GLB_MEDIA_TYPE]);
    input_role["x-representations"] = serde_json::json!(["glb"]);
    let mut output_role = mesh_role;
    output_role["x-output-policy"] = serde_json::json!({
        "mandatory": true, "partial_allowed": false, "formats": ["glb"],
    });
    let object = |properties, required| {
        serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object", "additionalProperties": false,
            "required": required, "properties": properties,
        })
    };
    if input
        != &object(
            serde_json::json!({"mesh": input_role}),
            serde_json::json!(["mesh"]),
        )
        || parameters != &object(serde_json::json!({}), serde_json::json!([]))
        || output
            != &object(
                serde_json::json!({"mesh": output_role}),
                serde_json::json!(["mesh"]),
            )
    {
        return Err(CatalogError::InvalidPackage);
    }
    Ok(())
}

fn validate_output_policy(policy: &Value) -> Result<(), CatalogError> {
    if exact_keys(policy, &["mandatory", "partial_allowed", "formats"]) {
        policy_fields(policy)?;
    } else {
        parse_part_set_policy(policy)?;
    }
    Ok(())
}

fn policy_fields(policy: &Value) -> Result<(bool, bool, Vec<String>), CatalogError> {
    let mandatory = policy["mandatory"]
        .as_bool()
        .ok_or(CatalogError::InvalidPackage)?;
    let partial_allowed = policy["partial_allowed"]
        .as_bool()
        .ok_or(CatalogError::InvalidPackage)?;
    let formats = string_array(&policy["formats"], 1024)
        .filter(|formats| !formats.is_empty() && formats.iter().all(|format| !format.is_empty()))
        .ok_or(CatalogError::InvalidPackage)?;
    Ok((mandatory, partial_allowed, formats))
}

fn parse_part_set_policy(policy: &Value) -> Result<PartSetOutputPolicy, CatalogError> {
    require_keys(
        policy,
        &[
            "mandatory",
            "partial_allowed",
            "formats",
            "part_count",
            "segmentation_face_refs",
            "require_unassigned_faces_list",
            "require_non_degenerate_geometry",
            "max_parts",
        ],
    )?;
    let (mandatory, partial_allowed, formats) = policy_fields(policy)?;
    if formats.iter().any(|format| {
        !matches!(
            format.as_str(),
            "obj" | "glb" | "ply" | "stl" | "png" | "webp" | "gif" | "mtl" | "json" | "npy"
        )
    }) {
        return Err(CatalogError::InvalidPackage);
    }
    let count = |value: &Value| {
        value
            .as_u64()
            .filter(|n| (1..=64).contains(n))
            .map(|n| n as u32)
            .ok_or(CatalogError::InvalidPackage)
    };
    let max_parts = count(&policy["max_parts"])?;
    let rule = &policy["part_count"];
    let part_count = match rule["kind"].as_str() {
        Some("exact") if exact_keys(rule, &["kind", "count"]) => {
            let n = count(&rule["count"])?;
            if n > max_parts {
                return Err(CatalogError::InvalidPackage);
            }
            PartCountRule::Exact(n)
        }
        Some("range") if exact_keys(rule, &["kind", "min", "max"]) => {
            let min = count(&rule["min"])?;
            let max = count(&rule["max"])?;
            if min > max || max > max_parts {
                return Err(CatalogError::InvalidPackage);
            }
            PartCountRule::Range { min, max }
        }
        Some("parameter_ref") if exact_keys(rule, &["kind", "parameter"]) => {
            PartCountRule::ParameterRef(ident(&rule["parameter"])?.to_owned())
        }
        _ => return Err(CatalogError::InvalidPackage),
    };
    let segmentation_face_refs = match policy["segmentation_face_refs"].as_str() {
        Some("forbidden") => SegmentationFaceRefs::Forbidden,
        Some("optional") => SegmentationFaceRefs::Optional,
        Some("required") => SegmentationFaceRefs::Required,
        _ => return Err(CatalogError::InvalidPackage),
    };
    Ok(PartSetOutputPolicy {
        mandatory,
        partial_allowed,
        formats,
        part_count,
        segmentation_face_refs,
        max_parts,
        require_unassigned_faces_list: policy["require_unassigned_faces_list"]
            .as_bool()
            .ok_or(CatalogError::InvalidPackage)?,
        require_non_degenerate_geometry: policy["require_non_degenerate_geometry"]
            .as_bool()
            .ok_or(CatalogError::InvalidPackage)?,
    })
}

pub(super) fn part_set_policy_for_binding(
    output: &Value,
    parameters: &Value,
) -> Result<PartSetOutputPolicy, CatalogError> {
    let policy = parse_part_set_policy(&output["properties"]["part_set"]["x-output-policy"])?;
    if let PartCountRule::ParameterRef(name) = &policy.part_count
        && property_type(parameters, name) != Some("integer")
    {
        return Err(CatalogError::InvalidPackage);
    }
    Ok(policy)
}

fn schema_target<'a>(root: &'a Value, mut node: &'a Value) -> Option<&'a Value> {
    for _ in 0..=16 {
        let Some(reference) = node.get("$ref").and_then(Value::as_str) else {
            return Some(node);
        };
        let name = reference.strip_prefix("#/$defs/")?;
        node = root.get("$defs")?.get(name)?;
    }
    None
}

pub(super) fn property_type<'a>(schema: &'a Value, name: &str) -> Option<&'a str> {
    schema_target(schema, schema.get("properties")?.get(name)?)?
        .get("type")?
        .as_str()
}

pub(super) fn validate_schema_tree(
    root: &Value,
    value: &Value,
    unresolved: &mut Vec<String>,
    path: &str,
    depth: usize,
) -> Result<(), ()> {
    if depth > 32 {
        return Err(());
    }
    let object = value.as_object().ok_or(())?;
    if object.len() > 1024 {
        return Err(());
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
    for (key, child) in object {
        if !KNOWN.contains(&key.as_str()) {
            unresolved.push(format!("{path}.{key}"));
        }
        match key.as_str() {
            "$schema" => {
                if child.as_str() != Some("https://json-schema.org/draft/2020-12/schema") {
                    return Err(());
                }
            }
            "$ref" => {
                if child.as_str().is_none() {
                    return Err(());
                }
            }
            "type" => {
                if !matches!(
                    child.as_str(),
                    Some("object" | "array" | "string" | "boolean" | "integer" | "number")
                ) {
                    return Err(());
                }
            }
            "properties" | "$defs" => {
                let map = child.as_object().ok_or(())?;
                if map.len() > 1024 {
                    return Err(());
                }
                for (name, sub) in map {
                    if !valid_name(name) {
                        return Err(());
                    }
                    validate_schema_tree(
                        root,
                        sub,
                        unresolved,
                        &format!("{path}.{key}.{name}"),
                        depth + 1,
                    )?;
                }
            }
            "items" => {
                validate_schema_tree(root, child, unresolved, &format!("{path}.items"), depth + 1)?
            }
            "required" => {
                let vals = strings(child).ok_or(())?;
                if has_duplicates(&vals) {
                    return Err(());
                }
            }
            "additionalProperties" => {
                if child.as_bool() != Some(false) {
                    return Err(());
                }
            }
            "minItems" | "maxItems" | "minLength" | "maxLength" => {
                if safe_integer(child).is_none() {
                    return Err(());
                }
            }
            "minimum" | "maximum" => {
                if child.as_f64().is_none() {
                    return Err(());
                }
            }
            "enum" => {
                let vals = child.as_array().filter(|a| !a.is_empty()).ok_or(())?;
                for i in 0..vals.len() {
                    if vals[..i].contains(&vals[i]) {
                        return Err(());
                    }
                }
            }
            "title" | "description" | "x-role" => {
                if child.as_str().is_none_or(|s| s.len() > 4096) {
                    return Err(());
                }
            }
            "x-media-types" | "x-representations" => {
                if strings(child).is_none_or(|a| a.is_empty()) {
                    return Err(());
                }
            }
            "x-output-policy" => validate_output_policy(child).map_err(|_| ())?,
            _ => {}
        }
    }
    if object.get("type").and_then(Value::as_str) == Some("object") {
        if object.get("additionalProperties") != Some(&Value::Bool(false)) {
            return Err(());
        }
        let props = object
            .get("properties")
            .and_then(Value::as_object)
            .ok_or(())?;
        if let Some(required) = object.get("required").and_then(Value::as_array)
            && required
                .iter()
                .any(|name| name.as_str().is_none_or(|name| !props.contains_key(name)))
        {
            return Err(());
        }
    }
    if object.get("type").and_then(Value::as_str) == Some("array") && object.get("items").is_none()
    {
        return Err(());
    }
    for (min, max) in [
        ("minItems", "maxItems"),
        ("minLength", "maxLength"),
        ("minimum", "maximum"),
    ] {
        if let (Some(a), Some(b)) = (object.get(min), object.get(max)) {
            let ordering = a
                .as_number()
                .ok_or(())?
                .compare(b.as_number().ok_or(())?)
                .ok_or(())?;
            if ordering == std::cmp::Ordering::Greater {
                return Err(());
            }
        }
    }
    if let Some(default) = object.get("default") {
        match value_matches(root, value, default, 0, 0) {
            Some(false) => return Err(()),
            None => unresolved.push(format!("{path}.default")),
            Some(true) => {}
        }
    }
    if let Some(constant) = object.get("const")
        && value_matches(root, value, constant, 0, 0) == Some(false)
    {
        return Err(());
    }
    if let Some(values) = object.get("enum").and_then(Value::as_array)
        && object.get("type").is_some_and(|ty| {
            values
                .iter()
                .any(|v| !matches_type(ty.as_str().unwrap_or_default(), v))
        })
    {
        return Err(());
    }
    Ok(())
}

pub(super) fn validate_schema_refs(root: &Value) -> Result<(), ()> {
    let defs = root
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    fn scan(
        value: &Value,
        defs: &Map<String, Value>,
        stack: &mut Vec<String>,
        edges: usize,
        depth: usize,
        checked: &mut BTreeSet<(String, usize, usize)>,
    ) -> Result<(), ()> {
        let object = value.as_object().ok_or(())?;
        // Count expanded containers, not reference hops or the $defs storage map.
        let depth = depth
            + usize::from(
                matches!(
                    object.get("type").and_then(Value::as_str),
                    Some("object" | "array")
                ) || object.contains_key("properties")
                    || object.contains_key("items"),
            );
        if depth > 32 {
            return Err(());
        }
        if let Some(reference) = object.get("$ref") {
            let reference = reference.as_str().ok_or(())?;
            let name = reference.strip_prefix("#/$defs/").ok_or(())?;
            if name.is_empty() || name.contains('/') || name.contains('~') || !valid_name(name) {
                return Err(());
            }
            let target = defs.get(name).ok_or(())?;
            if object
                .keys()
                .any(|key| !matches!(key.as_str(), "$ref" | "title" | "description"))
            {
                return Err(());
            }
            if edges >= 16 || stack.contains(&name.to_owned()) {
                return Err(());
            }
            // A shared definition has the same result at the same remaining
            // edge/container budgets. Check cycles before consulting this cache.
            let key = (name.to_owned(), edges, depth);
            if checked.contains(&key) {
                return Ok(());
            }
            stack.push(name.to_owned());
            scan(target, defs, stack, edges + 1, depth, checked)?;
            stack.pop();
            checked.insert(key);
        }
        for (key, child) in object {
            if key == "$defs" {
                continue;
            }
            if matches!(key.as_str(), "properties" | "items") {
                if key == "properties" {
                    for sub in child.as_object().ok_or(())?.values() {
                        scan(sub, defs, stack, edges, depth, checked)?;
                    }
                } else {
                    scan(child, defs, stack, edges, depth, checked)?;
                }
            }
        }
        Ok(())
    }
    let mut checked = BTreeSet::new();
    scan(root, &defs, &mut Vec::new(), 0, 0, &mut checked)?;
    for def in defs.values() {
        scan(def, &defs, &mut Vec::new(), 0, 0, &mut checked)?;
    }
    Ok(())
}
