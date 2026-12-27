//! Embedded glTF 2.0 triangle inspection. Only metadata and the geometry table
//! are held in memory, independent of the binary chunk's full byte length.

use super::{
    MediaError, ParsedMeshStats, check_deadline, non_degenerate,
    part_obj::{MAX_FACES, MAX_VERTICES},
};
use crate::domain::input_policy::MAX_INPUT_BYTES;
use dissect3d_api::DeclarationValue as Value;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::time::Instant;

const MAX_JSON: usize = 4 * 1024 * 1024;
const MAX_TABLE_ENTRIES: usize = 65_536;

#[cfg(test)]
#[path = "whole_mesh_tests.rs"]
mod whole_mesh_tests;

pub(crate) fn parse_reader_until(
    reader: impl Read + Seek,
    length: u64,
    deadline: Instant,
) -> Result<ParsedMeshStats, MediaError> {
    parse(reader, length, deadline, false)
}

pub(crate) fn parse_whole_mesh_until(
    bytes: &[u8],
    deadline: Instant,
) -> Result<ParsedMeshStats, MediaError> {
    if bytes.len() as u64 > dissect3d_api::RP01_ARTIFACT_BYTES_MAX {
        return Err(MediaError::Invalid);
    }
    parse(
        std::io::Cursor::new(bytes),
        bytes.len() as u64,
        deadline,
        true,
    )
}

type PositionBounds = [[f64; 3]; 2];

fn parse(
    reader: impl Read + Seek,
    length: u64,
    deadline: Instant,
    whole_mesh: bool,
) -> Result<ParsedMeshStats, MediaError> {
    check_deadline(deadline)?;
    if !(28..=MAX_INPUT_BYTES).contains(&length) {
        return Err(MediaError::Invalid);
    }
    let mut reader = BufReader::new(reader);
    let header = take::<12>(&mut reader)?;
    if header[..8] != *b"glTF\x02\x00\x00\x00" || read32(&header, 8) as u64 != length {
        return Err(MediaError::Invalid);
    }
    let meta = take::<8>(&mut reader)?;
    let json_size = read32(&meta, 0) as usize;
    if &meta[4..] != b"JSON"
        || !(4..=MAX_JSON).contains(&json_size)
        || !json_size.is_multiple_of(4)
        || json_size as u64 + 28 > length
    {
        return Err(MediaError::Invalid);
    }
    let mut json = vec![0; json_size];
    reader
        .read_exact(&mut json)
        .map_err(|_| MediaError::Invalid)?;
    let root: Value = serde_json::from_slice(&json).map_err(|_| MediaError::Invalid)?;
    let bounds = whole_mesh.then(|| whole_mesh_bounds(&root)).transpose()?;
    drop(json);
    let binary = take::<8>(&mut reader)?;
    let binary_size = read32(&binary, 0) as u64;
    let binary_offset = 28 + json_size as u64;
    if &binary[4..] != b"BIN\x00"
        || !binary_size.is_multiple_of(4)
        || binary_offset + binary_size != length
    {
        return Err(MediaError::Invalid);
    }
    let buffers = array(&root["buffers"])?;
    let [buffer] = buffers else {
        return Err(MediaError::Invalid);
    };
    let declared = integer(buffer, "byteLength")?;
    if root["asset"]["version"] != "2.0"
        || root["asset"]
            .get("minVersion")
            .is_some_and(|version| version != "2.0")
        || root
            .get("extensionsRequired")
            .is_some_and(|v| v.as_array().is_none_or(|a| !a.is_empty()))
        || buffer.get("uri").is_some()
        || declared > binary_size
        || binary_size - declared > 3
    {
        return Err(MediaError::Invalid);
    }
    let views = array(&root["bufferViews"])?;
    let views = views
        .iter()
        .map(|view| View::parse(view, declared, deadline))
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(images) = root.get("images") {
        for image in array(images)? {
            if image.get("uri").is_some() || reference(&views, image, "bufferView").is_err() {
                return Err(MediaError::Invalid);
            }
        }
    }
    let accessors = array(&root["accessors"])?
        .iter()
        .map(|accessor| Accessor::parse(accessor, &views, deadline))
        .collect::<Result<Vec<_>, _>>()?;
    let mut stats = ParsedMeshStats {
        vertex_count: 0,
        face_count: 0,
        has_non_degenerate_triangle: false,
    };
    for mesh in array(&root["meshes"])? {
        let primitives = array(&mesh["primitives"])?;
        if primitives.is_empty() {
            return Err(MediaError::Invalid);
        }
        for primitive in primitives {
            check_deadline(deadline)?;
            let positions = reference(&accessors, &primitive["attributes"], "POSITION")?;
            if positions.kind != "VEC3" || positions.component != 5126 || positions.normalized {
                return Err(MediaError::Invalid);
            }
            let attributes = primitive["attributes"]
                .as_object()
                .ok_or(MediaError::Invalid)?;
            for name in attributes.keys() {
                if reference(&accessors, &primitive["attributes"], name)?.count != positions.count {
                    return Err(MediaError::Invalid);
                }
            }
            let indices = primitive
                .get("indices")
                .map(|_| reference(&accessors, primitive, "indices"))
                .transpose()?;
            inspect_primitive(
                &mut reader,
                binary_offset,
                positions,
                indices,
                (optional_integer(primitive, "mode", 4)?, bounds),
                &mut stats,
                deadline,
            )?;
        }
    }
    if !stats.has_non_degenerate_triangle {
        return Err(MediaError::Invalid);
    }
    Ok(stats)
}

/// The portable profile carries one identity-transformed, position-only mesh
/// in the default scene. Refuse unsupported content instead of stripping it.
fn whole_mesh_bounds(root: &Value) -> Result<PositionBounds, MediaError> {
    fn keys(value: &Value, names: &[&str]) -> bool {
        value.as_object().is_some_and(|map| {
            map.len() == names.len() && names.iter().all(|name| map.contains_key(*name))
        })
    }
    fn single(value: &Value) -> Result<&Value, MediaError> {
        let [item] = array(value)? else {
            return Err(MediaError::Invalid);
        };
        Ok(item)
    }
    let scene = single(&root["scenes"])?;
    let node = single(&root["nodes"])?;
    let mesh = single(&root["meshes"])?;
    let primitive = single(&mesh["primitives"])?;
    let position = single(&root["accessors"])?;
    let view = single(&root["bufferViews"])?;
    let buffer = single(&root["buffers"])?;
    let zero = |value: &Value| value.as_u64() == Some(0);
    if !keys(
        root,
        &[
            "asset",
            "scene",
            "scenes",
            "nodes",
            "meshes",
            "accessors",
            "bufferViews",
            "buffers",
        ],
    ) || !keys(&root["asset"], &["version"])
        || !zero(&root["scene"])
        || !keys(scene, &["nodes"])
        || !zero(single(&scene["nodes"])?)
        || !keys(node, &["mesh"])
        || !zero(&node["mesh"])
        || !keys(mesh, &["primitives"])
        || !keys(primitive, &["attributes"])
        || !keys(&primitive["attributes"], &["POSITION"])
        || !zero(&primitive["attributes"]["POSITION"])
        || !keys(
            position,
            &["bufferView", "componentType", "count", "type", "min", "max"],
        )
        || !keys(view, &["buffer", "byteLength"])
        || !keys(buffer, &["byteLength"])
        || integer(position, "count")?.checked_mul(12) != Some(integer(view, "byteLength")?)
        || view["byteLength"] != buffer["byteLength"]
    {
        return Err(MediaError::Invalid);
    }
    let bound = |name| {
        let [x, y, z] = array(&position[name])? else {
            return Err(MediaError::Invalid);
        };
        let coord = |v: &Value| {
            v.as_f64()
                .map(|v| f64::from(v as f32))
                .filter(|v| v.is_finite())
                .ok_or(MediaError::Invalid)
        };
        Ok([coord(x)?, coord(y)?, coord(z)?])
    };
    Ok([bound("min")?, bound("max")?])
}

#[derive(Clone, Copy)]
struct View {
    offset: u64,
    length: u64,
    stride: Option<u64>,
}

impl View {
    fn parse(value: &Value, buffer_size: u64, deadline: Instant) -> Result<Self, MediaError> {
        check_deadline(deadline)?;
        let offset = optional_integer(value, "byteOffset", 0)?;
        let length = integer(value, "byteLength")?;
        let stride = value
            .get("byteStride")
            .map(|_| integer(value, "byteStride"))
            .transpose()?;
        if integer(value, "buffer")? != 0
            || length == 0
            || offset > buffer_size
            || length > buffer_size - offset
            || stride.is_some_and(|stride| !(4..=252).contains(&stride) || stride % 4 != 0)
        {
            return Err(MediaError::Invalid);
        }
        Ok(Self {
            offset,
            length,
            stride,
        })
    }
}

struct Accessor<'a> {
    kind: &'a str,
    component: u64,
    normalized: bool,
    count: usize,
    offset: u64,
    stride: usize,
}

impl<'a> Accessor<'a> {
    fn parse(value: &'a Value, views: &[View], deadline: Instant) -> Result<Self, MediaError> {
        check_deadline(deadline)?;
        if value.get("sparse").is_some() {
            return Err(MediaError::Invalid);
        }
        let view = reference(views, value, "bufferView")?;
        let offset = optional_integer(value, "byteOffset", 0)?;
        let count = integer(value, "count")?;
        let component = integer(value, "componentType")?;
        let element = match component {
            5120 | 5121 => 1u64,
            5122 | 5123 => 2,
            5125 | 5126 => 4,
            _ => return Err(MediaError::Invalid),
        };
        let kind = value["type"].as_str().ok_or(MediaError::Invalid)?;
        let size = match kind {
            "SCALAR" => element,
            "VEC2" => element * 2,
            "VEC3" => element * 3,
            "VEC4" => element * 4,
            "MAT2" => (element * 2).div_ceil(4) * 8,
            "MAT3" => (element * 3).div_ceil(4) * 12,
            "MAT4" => element * 16,
            _ => return Err(MediaError::Invalid),
        };
        let stride = view.stride.unwrap_or(size);
        let necessary = count
            .checked_sub(1)
            .and_then(|n| n.checked_mul(stride))
            .and_then(|n| n.checked_add(size))
            .ok_or(MediaError::Invalid)?;
        if offset > view.length
            || necessary > view.length - offset
            || stride < size
            || stride % element != 0
            || offset % element != 0
            || (view.offset + offset) % element != 0
        {
            return Err(MediaError::Invalid);
        }
        let normalized = value
            .get("normalized")
            .map(|v| v.as_bool().ok_or(MediaError::Invalid))
            .transpose()?
            .unwrap_or(false);
        Ok(Self {
            kind,
            component,
            normalized,
            count: count as usize,
            offset: view.offset + offset,
            stride: stride as usize,
        })
    }
}

fn inspect_primitive(
    reader: &mut (impl Read + Seek),
    binary: u64,
    coordinates: &Accessor<'_>,
    indices: Option<&Accessor<'_>>,
    (mode, bounds): (u64, Option<PositionBounds>),
    stats: &mut ParsedMeshStats,
    deadline: Instant,
) -> Result<(), MediaError> {
    let count = indices.map_or(coordinates.count, |indices| indices.count);
    let faces = match mode {
        4 if count.is_multiple_of(3) => count / 3,
        5 | 6 => count.saturating_sub(2),
        _ => return Err(MediaError::Invalid),
    };
    if faces == 0
        || faces > MAX_FACES - stats.face_count
        || coordinates.count > MAX_VERTICES - stats.vertex_count
    {
        return Err(MediaError::Invalid);
    }
    let vertices = accessor_elements(reader, binary, coordinates, 12, deadline, |data| {
        let vertex = [0, 4, 8].map(|offset| f64::from(f32::from_bits(read32(data, offset))));
        if !vertex.iter().all(|coord| coord.is_finite()) {
            return Err(MediaError::Invalid);
        }
        Ok(vertex)
    })?;
    if let Some(expected) = bounds {
        let mut min = vertices[0];
        let mut max = vertices[0];
        for vertex in &vertices {
            for i in 0..3 {
                min[i] = min[i].min(vertex[i]);
                max[i] = max[i].max(vertex[i]);
            }
        }
        if expected != [min, max] {
            return Err(MediaError::Invalid);
        }
    }
    let ordered = if let Some(indices) = indices {
        if indices.kind != "SCALAR" || indices.normalized {
            return Err(MediaError::Invalid);
        }
        let width = match indices.component {
            5121 => 1,
            5123 => 2,
            5125 => 4,
            _ => return Err(MediaError::Invalid),
        };
        Some(accessor_elements(
            reader,
            binary,
            indices,
            width,
            deadline,
            |data| {
                let mut word = [0; 4];
                word[..width].copy_from_slice(data);
                let index = u32::from_le_bytes(word) as usize;
                if index >= vertices.len() {
                    return Err(MediaError::Invalid);
                }
                Ok(index)
            },
        )?)
    } else {
        None
    };
    let vertex = |index| vertices[ordered.as_ref().map_or(index, |indices| indices[index])];
    for face in 0..faces {
        if face % 1024 == 0 {
            check_deadline(deadline)?;
        }
        let indices = match mode {
            4 => [face * 3, face * 3 + 1, face * 3 + 2],
            5 => [face, face + 1, face + 2],
            _ => [0, face + 1, face + 2],
        };
        let non_degenerate = non_degenerate(indices.map(vertex));
        if bounds.is_some() && !non_degenerate {
            return Err(MediaError::Invalid);
        }
        stats.has_non_degenerate_triangle |= non_degenerate;
    }
    stats.vertex_count += coordinates.count;
    stats.face_count += faces;
    Ok(())
}

fn accessor_elements<T>(
    reader: &mut (impl Read + Seek),
    binary: u64,
    accessor: &Accessor<'_>,
    width: usize,
    deadline: Instant,
    inspect: impl Fn(&[u8]) -> Result<T, MediaError>,
) -> Result<Vec<T>, MediaError> {
    reader
        .seek(SeekFrom::Start(binary + accessor.offset))
        .map_err(|_| MediaError::Invalid)?;
    let mut values = Vec::with_capacity(accessor.count);
    let mut element = [0; 252];
    for i in 0..accessor.count {
        if i % 1024 == 0 {
            check_deadline(deadline)?;
        }
        let read = if i + 1 == accessor.count {
            width
        } else {
            accessor.stride
        };
        reader
            .read_exact(&mut element[..read])
            .map_err(|_| MediaError::Invalid)?;
        values.push(inspect(&element[..width])?);
    }
    Ok(values)
}

fn array(value: &Value) -> Result<&[Value], MediaError> {
    value
        .as_array()
        .filter(|items| items.len() <= MAX_TABLE_ENTRIES)
        .map(Vec::as_slice)
        .ok_or(MediaError::Invalid)
}

fn reference<'a, T>(records: &'a [T], value: &Value, name: &str) -> Result<&'a T, MediaError> {
    usize::try_from(integer(value, name)?)
        .ok()
        .and_then(|index| records.get(index))
        .ok_or(MediaError::Invalid)
}

fn optional_integer(value: &Value, key: &str, default: u64) -> Result<u64, MediaError> {
    value
        .get(key)
        .map_or(Ok(default), |v| v.as_u64().ok_or(MediaError::Invalid))
}

fn integer(value: &Value, key: &str) -> Result<u64, MediaError> {
    value[key].as_u64().ok_or(MediaError::Invalid)
}

fn take<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], MediaError> {
    let mut bytes = [0; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| MediaError::Invalid)?;
    Ok(bytes)
}

fn read32(bytes: &[u8], start: usize) -> u32 {
    u32::from_le_bytes([
        bytes[start],
        bytes[start + 1],
        bytes[start + 2],
        bytes[start + 3],
    ])
}
