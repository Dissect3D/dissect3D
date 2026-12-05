//! Bounded inspection of the typed input formats admitted by the engine.

use crate::domain::media::{
    MediaError, ParsedMeshStats, check_deadline, parse_glb_reader_until,
    parse_part_set_obj_reader_until,
};
use std::time::Instant;

mod deflate;
mod img_headers;
mod png;

pub(crate) use crate::domain::input_policy::ACCEPTED_INPUT_MEDIA_TYPES;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AlphaAssessment {
    NoAlpha,
    ValidBimodalForeground,
    InvalidEmptyOrUniform,
    UnassessedAlpha,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelLayout {
    Luma,
    Indexed,
    Color,
    Unspecified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InspectedMedia {
    Raster {
        width: u32,
        height: u32,
        alpha: AlphaAssessment,
        channels: ChannelLayout,
    },
    Mesh {
        vertex_count: usize,
        face_count: usize,
        has_non_degenerate_triangle: bool,
    },
    OctetStream,
}
pub(crate) fn inspect_input_bytes(
    media_type: &str,
    bytes: &[u8],
    deadline: Instant,
) -> Result<InspectedMedia, MediaError> {
    check_deadline(deadline)?;
    if bytes.is_empty() || bytes.len() as u64 > crate::domain::input_policy::MAX_INPUT_BYTES {
        return Err(MediaError::Invalid);
    }
    match media_type {
        "application/octet-stream" => Ok(InspectedMedia::OctetStream),
        "image/png" => png::parse(bytes, deadline),
        "image/jpeg" => img_headers::jpeg(bytes, deadline),
        "image/webp" => img_headers::webp(bytes, deadline),
        "image/x-exr" => img_headers::exr(bytes, deadline),
        "model/obj" => parse_part_set_obj_until(bytes, deadline).map(mesh),
        "model/gltf-binary" => parse_glb_until(bytes, deadline).map(mesh),
        _ => Err(MediaError::Invalid),
    }
}

pub(crate) fn parse_part_set_obj_until(
    bytes: &[u8],
    deadline: Instant,
) -> Result<ParsedMeshStats, MediaError> {
    parse_part_set_obj_reader_until(bytes, deadline)
}

pub(crate) fn parse_glb_until(
    bytes: &[u8],
    deadline: Instant,
) -> Result<ParsedMeshStats, MediaError> {
    parse_glb_reader_until(std::io::Cursor::new(bytes), bytes.len() as u64, deadline)
}

fn mesh(stats: ParsedMeshStats) -> InspectedMedia {
    InspectedMedia::Mesh {
        vertex_count: stats.vertex_count,
        face_count: stats.face_count,
        has_non_degenerate_triangle: stats.has_non_degenerate_triangle,
    }
}

fn dimensions(width: u32, height: u32) -> Result<(), MediaError> {
    if width == 0
        || height == 0
        || width > 16_384
        || height > 16_384
        || u64::from(width) * u64::from(height) > 16_777_216
    {
        return Err(MediaError::Invalid);
    }
    Ok(())
}

fn raster(
    width: u32,
    height: u32,
    alpha: AlphaAssessment,
    channels: ChannelLayout,
) -> Result<InspectedMedia, MediaError> {
    dimensions(width, height)?;
    Ok(InspectedMedia::Raster {
        width,
        height,
        alpha,
        channels,
    })
}

#[cfg(test)]
#[path = "media_tests.rs"]
pub(crate) mod tests;
