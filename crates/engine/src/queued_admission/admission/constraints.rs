//! Admission rules over the selected task's closed schema and inspected inputs.

use super::METADATA_BYTES_MAX;
use crate::domain::SubmissionError;
use crate::domain::input_policy::opencv_png_alpha_validator;
use crate::submission::media::{AlphaAssessment, ChannelLayout, InspectedMedia};
use crate::support::schema_values::value_matches;
use dissect3d_api::{DeclarationValue as Value, ErrorCode, InputIdentity, SubmissionValue};
use std::{cmp::Ordering, collections::BTreeMap};

pub(crate) fn validate_and_resolve_parameters(
    schema: &Value,
    raw: &BTreeMap<String, SubmissionValue>,
) -> Result<BTreeMap<String, SubmissionValue>, SubmissionError> {
    let props = schema["properties"]
        .as_object()
        .ok_or(ErrorCode::RequiredFeatureUnsupported)?;
    if raw.keys().any(|name| !props.contains_key(name)) {
        return Err(ErrorCode::UnsupportedParameter.into());
    }
    let raw = serde_json::to_vec(raw).map_err(|_| ErrorCode::InvalidInput)?;
    let mut remaining = METADATA_BYTES_MAX
        .checked_sub(raw.len())
        .ok_or(ErrorCode::CapacityExceeded)?;
    let mut object = serde_json::from_slice(&raw).map_err(|_| ErrorCode::InvalidInput)?;
    apply_defaults(schema, schema, &mut object, 0, &mut remaining)?;
    validate_value(schema, &object)?;
    let effective = serde_json::to_vec(&object).map_err(|_| ErrorCode::InvalidInput)?;
    serde_json::from_slice(&effective).map_err(|_| ErrorCode::InvalidInput.into())
}

fn apply_defaults(
    root: &Value,
    schema: &Value,
    value: &mut Value,
    depth: usize,
    remaining: &mut usize,
) -> Result<(), SubmissionError> {
    if depth > 32 {
        return Err(ErrorCode::InvalidInput.into());
    }
    let schema = resolve_reference(root, schema)?;
    match value {
        Value::Object(fields) => {
            if let Some(properties) = schema["properties"].as_object() {
                for (key, property) in properties {
                    let property = resolve_reference(root, property)?;
                    // Defaults apply only to an absent field. Explicit null stays explicit.
                    if let Some(default) = property.get("default")
                        && !fields.contains_key(key)
                    {
                        let bytes =
                            serde_json::to_vec(default).map_err(|_| ErrorCode::InvalidInput)?;
                        let field_bytes =
                            serde_json::to_vec(key).map_err(|_| ErrorCode::InvalidInput)?;
                        // Charge one separator even for the first member to keep
                        // the expansion bound conservative without rescanning it.
                        *remaining = remaining
                            .checked_sub(bytes.len() + field_bytes.len() + 2)
                            .ok_or(ErrorCode::CapacityExceeded)?;
                        fields.insert(key.clone(), default.clone());
                    }
                    if let Some(field) = fields.get_mut(key) {
                        apply_defaults(root, property, field, depth + 1, remaining)?;
                    }
                }
            }
        }
        Value::Array(values) => {
            if let Some(items) = schema.get("items") {
                for value in values {
                    apply_defaults(root, items, value, depth + 1, remaining)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn resolve_reference<'a>(
    root: &'a Value,
    mut schema: &'a Value,
) -> Result<&'a Value, SubmissionError> {
    for _ in 0..=16 {
        let Some(reference) = schema["$ref"].as_str() else {
            return Ok(schema);
        };
        schema = reference
            .strip_prefix("#/$defs/")
            .and_then(|key| root["$defs"].get(key))
            .ok_or(ErrorCode::RequiredFeatureUnsupported)?;
    }
    Err(ErrorCode::RequiredFeatureUnsupported.into())
}

fn to_declaration(value: &impl serde::Serialize) -> Result<Value, SubmissionError> {
    let bytes = serde_json::to_vec(value).map_err(|_| ErrorCode::InvalidInput)?;
    serde_json::from_slice(&bytes).map_err(|_| ErrorCode::InvalidInput.into())
}

fn validate_value(schema: &Value, value: &Value) -> Result<(), SubmissionError> {
    match value_matches(schema, schema, value, 0, 0) {
        Some(true) => Ok(()),
        Some(false) => Err(ErrorCode::InvalidInput.into()),
        None => Err(ErrorCode::RequiredFeatureUnsupported.into()),
    }
}

pub(crate) fn validate_inputs_against_schema(
    schema: &Value,
    inputs: &BTreeMap<String, Vec<InputIdentity>>,
) -> Result<(), SubmissionError> {
    let mut fields = BTreeMap::new();
    for (role, identities) in inputs {
        let property = schema["properties"]
            .get(role)
            .ok_or(ErrorCode::InvalidInput)?;
        let media = property["x-media-types"]
            .as_array()
            .ok_or(ErrorCode::RequiredFeatureUnsupported)?;
        if identities
            .iter()
            .any(|input| !media.iter().any(|allowed| allowed == &input.media_type))
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        fields.insert(
            role.clone(),
            Value::Array(
                identities
                    .iter()
                    .map(|input| Value::String(input.input_id.as_str().to_owned()))
                    .collect(),
            ),
        );
    }
    validate_value(schema, &Value::Object(fields))
}

pub(super) fn validate_input_representations(
    schema: &Value,
    inputs: &BTreeMap<String, Vec<InputIdentity>>,
    inspected: &BTreeMap<String, InspectedMedia>,
) -> Result<(), SubmissionError> {
    let properties = schema["properties"]
        .as_object()
        .ok_or(ErrorCode::RequiredFeatureUnsupported)?;
    for (role, property) in properties {
        let representations = property["x-representations"]
            .as_array()
            .ok_or(ErrorCode::RequiredFeatureUnsupported)?
            .iter()
            .map(|entry| {
                entry
                    .as_str()
                    .and_then(InputRepresentation::parse)
                    .ok_or(ErrorCode::RequiredFeatureUnsupported)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if representations.is_empty() {
            return Err(ErrorCode::RequiredFeatureUnsupported.into());
        }
        for input in inputs.get(role).into_iter().flatten() {
            let value = inspected
                .get(input.input_id.as_str())
                .ok_or(ErrorCode::InputUnavailable)?;
            if !representations
                .iter()
                .any(|representation| representation.matches(&input.media_type, value))
            {
                return Err(ErrorCode::InvalidInput.into());
            }
        }
    }
    Ok(())
}

enum InputRepresentation {
    Format(&'static str),
    PngTruecolor,
    Rgb,
    Rgba,
    Gray,
    Labels,
}

impl InputRepresentation {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "octet-stream" => Self::Format("application/octet-stream"),
            "png" => Self::Format("image/png"),
            "png_truecolor" => Self::PngTruecolor,
            "jpeg" | "jpg" => Self::Format("image/jpeg"),
            "webp" => Self::Format("image/webp"),
            "exr" => Self::Format("image/x-exr"),
            "obj" => Self::Format("model/obj"),
            "glb" | "gltf" => Self::Format("model/gltf-binary"),
            "rgb" => Self::Rgb,
            "rgba" => Self::Rgba,
            "gray" | "grayscale" => Self::Gray,
            "labels" => Self::Labels,
            _ => return None,
        })
    }

    fn matches(&self, media_type: &str, value: &InspectedMedia) -> bool {
        match self {
            Self::Format(expected) => *expected == media_type,
            Self::PngTruecolor => {
                media_type == "image/png"
                    && matches!(
                        value,
                        InspectedMedia::Raster {
                            channels: ChannelLayout::Color,
                            ..
                        }
                    )
            }
            Self::Rgb => matches!(
                value,
                InspectedMedia::Raster {
                    channels: ChannelLayout::Color | ChannelLayout::Indexed,
                    alpha: AlphaAssessment::NoAlpha,
                    ..
                }
            ),
            Self::Rgba => matches!(
                value,
                InspectedMedia::Raster {
                    channels: ChannelLayout::Color | ChannelLayout::Indexed,
                    alpha: AlphaAssessment::ValidBimodalForeground
                        | AlphaAssessment::InvalidEmptyOrUniform
                        | AlphaAssessment::PngWithOpenCv { .. },
                    ..
                }
            ),
            Self::Gray => matches!(
                value,
                InspectedMedia::Raster {
                    channels: ChannelLayout::Luma,
                    alpha: AlphaAssessment::NoAlpha,
                    ..
                }
            ),
            Self::Labels => {
                media_type == "image/x-exr"
                    || (media_type == "image/png"
                        && matches!(
                            value,
                            InspectedMedia::Raster {
                                channels: ChannelLayout::Luma | ChannelLayout::Indexed,
                                alpha: AlphaAssessment::NoAlpha,
                                ..
                            }
                        ))
            }
        }
    }
}

type ConstraintDeclaration = Value;

pub(crate) fn evaluate_constraints(
    constraints: &[ConstraintDeclaration],
    inspected: &BTreeMap<String, Vec<InspectedMedia>>,
    params: &BTreeMap<String, SubmissionValue>,
) -> Result<(), SubmissionError> {
    let params = to_declaration(params)?;
    for constraint in constraints {
        let paths = constraint["fields"]
            .as_array()
            .ok_or(ErrorCode::RequiredFeatureUnsupported)?;
        let values = paths
            .iter()
            .map(|path| match path.as_str().and_then(|s| s.split_once('.')) {
                Some(("inputs", key)) => Ok(Field::Input(inspected.get(key).map(Vec::as_slice))),
                Some(("parameters", key)) => Ok(Field::Parameter(params.get(key))),
                _ => Err(ErrorCode::RequiredFeatureUnsupported.into()),
            })
            .collect::<Result<Vec<_>, SubmissionError>>()?;
        let valid = match (constraint["kind"].as_str(), values.as_slice()) {
            (Some("alignment"), [Field::Input(Some(first)), rest @ ..]) if !rest.is_empty() => {
                first.first().and_then(dimensions).is_some_and(|expected| {
                    first
                        .iter()
                        .all(|media| dimensions(media) == Some(expected))
                        && rest.iter().all(|field| {
                            matches!(field, Field::Input(Some(inputs)) if !inputs.is_empty()
                                && inputs.iter().all(|media| dimensions(media) == Some(expected)))
                        })
                })
            }
            (Some("alignment"), [_, _, ..]) => false,
            (Some("alpha_valid"), [Field::Input(image), Field::Parameter(prep)]) => {
                let opencv = opencv_png_alpha_validator(&constraint["validator"]);
                !prep.is_some_and(|value| value == "alpha_crop")
                    || image.is_some_and(|values| {
                        !values.is_empty()
                            && values.iter().all(|media| {
                                matches!(media, InspectedMedia::Raster { alpha, .. }
                                    if alpha.valid_bimodal(opencv))
                            })
                    })
            }
            (Some("requires"), [first, rest @ ..]) if !rest.is_empty() => {
                !first.present() || rest.iter().all(Field::present)
            }
            (Some("mutually_exclusive"), [_, _, ..]) => {
                values
                    .iter()
                    .filter(|field| field.present())
                    .take(2)
                    .count()
                    <= 1
            }
            (Some("range_relation"), [Field::Parameter(left), Field::Parameter(right)]) => {
                match (left, right) {
                    (Some(left), Some(right)) => left
                        .as_number()
                        .zip(right.as_number())
                        .and_then(|(a, b)| a.compare(b))
                        .is_some_and(|order| order != Ordering::Greater),
                    _ => true,
                }
            }
            _ => return Err(ErrorCode::RequiredFeatureUnsupported.into()),
        };
        if !valid {
            return Err(ErrorCode::InvalidInput.into());
        }
    }
    Ok(())
}

enum Field<'a> {
    Input(Option<&'a [InspectedMedia]>),
    Parameter(Option<&'a Value>),
}

impl Field<'_> {
    fn present(&self) -> bool {
        match self {
            Self::Input(input) => input.is_some_and(|inputs| !inputs.is_empty()),
            Self::Parameter(param) => param.is_some(),
        }
    }
}

fn dimensions(media: &InspectedMedia) -> Option<(u32, u32)> {
    if let InspectedMedia::Raster { width, height, .. } = media {
        Some((*width, *height))
    } else {
        None
    }
}

#[cfg(test)]
#[path = "constraints_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "png_truecolor_tests.rs"]
mod png_truecolor_tests;
