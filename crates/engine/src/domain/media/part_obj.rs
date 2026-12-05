//! Streaming OBJ geometry inspection for typed inputs and part-set artifacts.

use super::{MediaError, ParsedMeshStats, check_deadline, non_degenerate};
use crate::domain::input_policy::MAX_INPUT_BYTES;
use std::{
    io::{BufRead, BufReader, Read},
    time::Instant,
};

const MAX_LINE_BYTES: usize = 65_536;
pub(super) const MAX_VERTICES: usize = 2_000_000;
pub(super) const MAX_FACES: usize = 1_000_000;

pub(crate) fn parse_reader_until(
    reader: impl Read,
    deadline: Instant,
) -> Result<ParsedMeshStats, MediaError> {
    let mut reader = BufReader::new(reader).take(MAX_INPUT_BYTES + 1);
    let mut line = Vec::new();
    let mut vertices = Vec::new();
    let (mut textures, mut normals, mut faces) = (0, 0, 0);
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
                if vertices.len() == MAX_VERTICES {
                    return Err(MediaError::Invalid);
                }
                let mut coordinates = numbers(words, 3, 7)?;
                if !matches!(coordinates.len(), 3 | 4 | 6 | 7) {
                    return Err(MediaError::Invalid);
                }
                if coordinates.len() == 4 {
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
                numbers(words, 1, 3)?;
                textures += 1;
            }
            "vn" => {
                if normals == MAX_VERTICES {
                    return Err(MediaError::Invalid);
                }
                numbers(words, 3, 3)?;
                normals += 1;
            }
            "f" => {
                if faces == MAX_FACES {
                    return Err(MediaError::Invalid);
                }
                face(words, &vertices, textures, normals)?;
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
    if faces == 0 || vertices.len() < 3 {
        return Err(MediaError::Invalid);
    }
    Ok(ParsedMeshStats {
        vertex_count: vertices.len(),
        face_count: faces,
        has_non_degenerate_triangle: true,
    })
}

fn numbers<'a>(
    words: impl Iterator<Item = &'a str>,
    min: usize,
    max: usize,
) -> Result<Vec<f64>, MediaError> {
    let mut values = Vec::with_capacity(max);
    for word in words {
        if values.len() == max || word.len() > 64 {
            return Err(MediaError::Invalid);
        }
        let value = word.parse::<f64>().map_err(|_| MediaError::Invalid)?;
        if !value.is_finite() {
            return Err(MediaError::Invalid);
        }
        values.push(value);
    }
    if values.len() < min {
        return Err(MediaError::Invalid);
    }
    Ok(values)
}

fn face<'a>(
    mut words: impl Iterator<Item = &'a str>,
    vertices: &[[f64; 3]],
    textures: usize,
    normals: usize,
) -> Result<(), MediaError> {
    let mut next = || {
        let word = words.next().ok_or(MediaError::Invalid)?;
        corner(word, vertices.len(), textures, normals)
    };
    let first = next()?;
    let mut previous = next()?;
    let mut distinct = std::collections::BTreeSet::from([first, previous]);
    if distinct.len() != 2 {
        return Err(MediaError::Invalid);
    }
    let mut area = false;
    for word in words {
        let vertex = corner(word, vertices.len(), textures, normals)?;
        if !distinct.insert(vertex) {
            return Err(MediaError::Invalid);
        }
        area |= non_degenerate([vertices[first], vertices[previous], vertices[vertex]]);
        previous = vertex;
    }
    if !area {
        return Err(MediaError::Invalid);
    }
    Ok(())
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
