//! Streaming OBJ geometry inspection for typed inputs and part-set artifacts.

use super::{MediaError, ParsedMeshStats, check_deadline, triangle_has_area};
use crate::domain::{input_policy::MAX_INPUT_BYTES, publication_policy::PART_SET_FILE_BYTES_MAX};
use std::{
    io::{BufRead, BufReader, Read},
    time::Instant,
};

const MAX_LINE_BYTES: usize = 65_536;
pub(super) const MAX_VERTICES: usize = 2_000_000;
pub(super) const MAX_FACES: usize = 1_000_000;
const GENERATED_MAX_VERTICES: usize = 2_500_000;
const GENERATED_MAX_FACES: usize = 5_000_000;

#[derive(Clone, Copy)]
enum Profile {
    Strict,
    GeneratedImageCount,
}

pub(crate) fn parse_reader_until(
    reader: impl Read,
    deadline: Instant,
) -> Result<ParsedMeshStats, MediaError> {
    parse_obj(reader, deadline, Profile::Strict).map(|(stats, _)| stats)
}

/// Inspect a generated image-count OBJ, returning whether it retains zero-area faces.
pub(crate) fn parse_generated_reader_until(
    reader: impl Read,
    deadline: Instant,
) -> Result<(ParsedMeshStats, bool), MediaError> {
    parse_obj(reader, deadline, Profile::GeneratedImageCount)
}

fn parse_obj(
    reader: impl Read,
    deadline: Instant,
    profile: Profile,
) -> Result<(ParsedMeshStats, bool), MediaError> {
    let (max_bytes, max_vertices, max_faces) = match profile {
        Profile::Strict => (MAX_INPUT_BYTES, MAX_VERTICES, MAX_FACES),
        Profile::GeneratedImageCount => (
            PART_SET_FILE_BYTES_MAX,
            GENERATED_MAX_VERTICES,
            GENERATED_MAX_FACES,
        ),
    };
    let mut reader = BufReader::new(reader).take(max_bytes + 1);
    let mut line = Vec::new();
    let mut vertices = Vec::new();
    let (mut textures, mut normals, mut faces) = (0, 0, 0);
    let mut zero_area_faces = 0;
    loop {
        check_deadline(deadline)?;
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| MediaError::Invalid)?;
        if n == 0 {
            break;
        }
        if n > MAX_LINE_BYTES || reader.limit() == 0 || line.contains(&0) {
            return Err(MediaError::Invalid);
        }
        let text = std::str::from_utf8(&line).map_err(|_| MediaError::Invalid)?;
        let mut words = text
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        let Some(directive) = words.next() else {
            continue;
        };
        match directive {
            "v" => {
                if vertices.len() == max_vertices {
                    return Err(MediaError::Invalid);
                }
                let (mut coordinates, count) = numbers::<7>(words, 3)?;
                if !matches!(count, 3 | 4 | 6 | 7) {
                    return Err(MediaError::Invalid);
                }
                if count == 4 {
                    let weight = coordinates[3];
                    if weight == 0.0 {
                        return Err(MediaError::Invalid);
                    }
                    for value in &mut coordinates[..3] {
                        *value /= weight;
                        if !value.is_finite() {
                            return Err(MediaError::Invalid);
                        }
                    }
                }
                vertices.push([coordinates[0], coordinates[1], coordinates[2]]);
            }
            "vt" => {
                if textures == MAX_VERTICES {
                    return Err(MediaError::Invalid);
                }
                numbers::<3>(words, 1)?;
                textures += 1;
            }
            "vn" => {
                if normals == MAX_VERTICES {
                    return Err(MediaError::Invalid);
                }
                numbers::<3>(words, 3)?;
                normals += 1;
            }
            "f" => {
                if faces == max_faces {
                    return Err(MediaError::Invalid);
                }
                if !face(words, &vertices, textures, normals, profile)? {
                    if matches!(profile, Profile::Strict) {
                        return Err(MediaError::Invalid);
                    }
                    zero_area_faces += 1;
                }
                faces += 1;
            }
            "o" | "g" | "s" | "usemtl" => {}
            "mtllib" => {
                for name in words {
                    // A caller may package an explicit companion MTL. A mesh
                    // cannot direct a worker to an absolute or traversing path.
                    if name == "." || name == ".." || name.contains(['/', '\\', ':']) {
                        return Err(MediaError::Invalid);
                    }
                }
            }
            _ => return Err(MediaError::Invalid),
        }
    }
    if faces == zero_area_faces || vertices.len() < 3 {
        return Err(MediaError::Invalid);
    }
    Ok((
        ParsedMeshStats {
            vertex_count: vertices.len(),
            face_count: faces,
            has_non_degenerate_triangle: true,
        },
        zero_area_faces != 0,
    ))
}

fn numbers<'a, const N: usize>(
    words: impl Iterator<Item = &'a str>,
    min: usize,
) -> Result<([f64; N], usize), MediaError> {
    let mut values = [0.0; N];
    let mut count = 0;
    for word in words {
        if count == N || word.len() > 64 {
            return Err(MediaError::Invalid);
        }
        let value = word.parse::<f64>().map_err(|_| MediaError::Invalid)?;
        if !value.is_finite() {
            return Err(MediaError::Invalid);
        }
        values[count] = value;
        count += 1;
    }
    if count < min {
        return Err(MediaError::Invalid);
    }
    Ok((values, count))
}

fn face<'a>(
    mut words: impl Iterator<Item = &'a str>,
    vertices: &[[f64; 3]],
    textures: usize,
    normals: usize,
    profile: Profile,
) -> Result<bool, MediaError> {
    let mut next = || {
        let word = words.next().ok_or(MediaError::Invalid)?;
        corner(word, vertices.len(), textures, normals)
    };
    let first = next()?;
    let second = next()?;
    let third = next()?;
    if first == second || first == third || second == third {
        return Err(MediaError::Invalid);
    }

    let triangle = |previous, vertex| {
        match triangle_has_area([vertices[first], vertices[previous], vertices[vertex]]) {
            Some(has_area) => Ok(has_area),
            // The strict parser has always treated a nonfinite fan triangle as
            // having no area while still inspecting the rest of the polygon.
            None if matches!(profile, Profile::Strict) => Ok(false),
            None => Err(MediaError::Invalid),
        }
    };
    let mut area = triangle(second, third)?;
    // Triangles need only three index comparisons. Allocate a set for polygons.
    let Some(fourth) = words.next() else {
        return Ok(area);
    };
    let mut previous = third;
    let mut distinct = std::collections::BTreeSet::from([first, second, third]);
    for word in std::iter::once(fourth).chain(words) {
        let vertex = corner(word, vertices.len(), textures, normals)?;
        if !distinct.insert(vertex) {
            return Err(MediaError::Invalid);
        }
        area |= triangle(previous, vertex)?;
        previous = vertex;
    }
    Ok(area)
}

fn corner(
    word: &str,
    vertices: usize,
    textures: usize,
    normals: usize,
) -> Result<usize, MediaError> {
    let mut parts = word.split('/');
    let vertex = index(parts.next().ok_or(MediaError::Invalid)?, vertices)?;
    match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => {}
        (Some(texture), None, None) => {
            index(texture, textures)?;
        }
        (Some(texture), Some(normal), None) => {
            if !texture.is_empty() {
                index(texture, textures)?;
            }
            index(normal, normals)?;
        }
        _ => return Err(MediaError::Invalid),
    }
    Ok(vertex)
}

fn index(word: &str, available: usize) -> Result<usize, MediaError> {
    if word.len() > 16 {
        return Err(MediaError::Invalid);
    }
    let n = word.parse::<i64>().map_err(|_| MediaError::Invalid)?;
    let offset = if n < 0 { available as i64 + n } else { n - 1 };
    usize::try_from(offset)
        .ok()
        .filter(|&i| i < available)
        .ok_or(MediaError::Invalid)
}
