//! Bounded inspection of the typed input formats admitted by the engine.

use std::time::Instant;

mod deflate;
mod glb;
mod img_headers;
mod part_obj;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ParsedMeshStats {
    pub(crate) vertex_count: usize,
    pub(crate) face_count: usize,
    pub(crate) has_non_degenerate_triangle: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MediaError {
    Invalid,
    Deadline,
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

pub(crate) use glb::parse_reader_until as parse_glb_reader_until;
pub(crate) use part_obj::parse_reader_until as parse_part_set_obj_reader_until;

fn mesh(stats: ParsedMeshStats) -> InspectedMedia {
    InspectedMedia::Mesh {
        vertex_count: stats.vertex_count,
        face_count: stats.face_count,
        has_non_degenerate_triangle: stats.has_non_degenerate_triangle,
    }
}

fn check_deadline(deadline: Instant) -> Result<(), MediaError> {
    if Instant::now() >= deadline {
        Err(MediaError::Deadline)
    } else {
        Ok(())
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

fn non_degenerate([a, b, c]: [[f64; 3]; 3]) -> bool {
    let u = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
    let v = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
    let cross = [
        u[1] * v[2] - u[2] * v[1],
        u[2] * v[0] - u[0] * v[2],
        u[0] * v[1] - u[1] * v[0],
    ];
    cross.iter().all(|axis| axis.is_finite()) && cross.iter().any(|axis| *axis != 0.0)
}
#[cfg(test)]
#[path = "media_tests.rs"]
pub(crate) mod tests;
