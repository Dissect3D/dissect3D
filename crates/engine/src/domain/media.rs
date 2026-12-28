//! Bounded pure geometry parsers shared by admission and publication.

use std::time::Instant;

mod glb;
mod part_obj;

pub(crate) use glb::parse_reader_until as parse_glb_reader_until;
pub(crate) use glb::parse_whole_mesh_until;
pub(crate) use part_obj::parse_generated_reader_until as parse_generated_obj_reader_until;
pub(crate) use part_obj::parse_reader_until as parse_part_set_obj_reader_until;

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

pub(crate) fn check_deadline(deadline: Instant) -> Result<(), MediaError> {
    if Instant::now() >= deadline {
        Err(MediaError::Deadline)
    } else {
        Ok(())
    }
}

fn non_degenerate([a, b, c]: [[f64; 3]; 3]) -> bool {
    triangle_has_area([a, b, c]).unwrap_or(false)
}

fn triangle_has_area([a, b, c]: [[f64; 3]; 3]) -> Option<bool> {
    let u = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
    let v = [c[0] - a[0], c[1] - a[1], c[2] - a[2]];
    let cross = [
        u[1] * v[2] - u[2] * v[1],
        u[2] * v[0] - u[0] * v[2],
        u[0] * v[1] - u[1] * v[0],
    ];
    cross
        .iter()
        .all(|axis| axis.is_finite())
        .then(|| cross.iter().any(|axis| *axis != 0.0))
}

#[cfg(test)]
#[path = "media_properties.rs"]
mod boundary_properties;
