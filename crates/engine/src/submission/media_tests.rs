use super::*;
use std::time::Duration;

pub(super) fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    out.extend(tag);
    out.extend(data);
    let crc = tag.iter().chain(data).fold(!0u32, |crc, &b| {
        (0..8).fold(crc ^ u32::from(b), |c, _| {
            if c & 1 == 1 {
                (c >> 1) ^ 0xedb88320
            } else {
                c >> 1
            }
        })
    });
    out.extend((!crc).to_be_bytes());
}

pub(crate) fn png(color: u8, width: u32, rows: &[u8], corrupt: bool) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = width.to_be_bytes().to_vec();
    ihdr.extend(1u32.to_be_bytes());
    ihdr.extend([8, color, 0, 0, 0]);
    png_chunk(&mut out, b"IHDR", &ihdr);
    let len = rows.len() as u16;
    let mut idat = vec![0x78, 0x01, 1];
    idat.extend(len.to_le_bytes());
    idat.extend((!len).to_le_bytes());
    idat.extend(rows);
    let (a, b) = rows.iter().fold((1u32, 0u32), |(a, b), &byte| {
        let a = (a + u32::from(byte)) % 65_521;
        (a, (b + a) % 65_521)
    });
    idat.extend(((b << 16) + a + u32::from(corrupt)).to_be_bytes());
    png_chunk(&mut out, b"IDAT", &idat);
    png_chunk(&mut out, b"IEND", &[]);
    out
}

#[test]
fn png_checks_alpha_histogram_and_zlib_integrity() {
    use AlphaAssessment::*;
    for (color, rows, alpha) in [
        (2, &[0, 10, 20, 30, 10, 20, 30][..], NoAlpha),
        (
            6,
            &[0, 10, 20, 30, 0, 10, 20, 30, 255][..],
            ValidBimodalForeground,
        ),
        (
            6,
            &[0, 10, 20, 30, 0, 10, 20, 30, 0][..],
            InvalidEmptyOrUniform,
        ),
        (
            6,
            &[0, 10, 20, 30, 255, 10, 20, 30, 255][..],
            InvalidEmptyOrUniform,
        ),
        (
            6,
            &[1, 10, 20, 30, 0, 0, 0, 0, 255][..],
            ValidBimodalForeground,
        ),
    ] {
        assert_eq!(
            inspect_input_bytes("image/png", &png(color, 2, rows, false), deadline()),
            Ok(InspectedMedia::Raster {
                width: 2,
                height: 1,
                alpha,
                channels: ChannelLayout::Color,
            })
        );
    }
    for bytes in [png(2, 2, &[0; 7], true), png(2, u32::MAX, &[0; 7], false)] {
        assert!(inspect_input_bytes("image/png", &bytes, deadline()).is_err());
    }
}

#[test]
fn zlib_checks_dynamic_and_fixed_huffman_streams() {
    // Generated with Python zlib for 64 identical filter-zero RGB scanlines.
    let vectors = [
        "789cedcf5109002014c0c097db5cc6318c21fc3884c102dc66edf375c3050d6841035ad0801634a0050d6841035ad0801634a0050d6841035ad0801634a0050d6841035ad0801634a0050d6841035ad0801634a0050d6841035ad0801634a0050d6841035ad0801634a0050d6841035ad080163c760130c4a1e1",
        "780163a8da72674823860177c1a80706da05a31e1868178c7a60a05d30ea818176c1a80706da05a31e1868178c7a60a05d30ea818176c1a80706da05a31e1868178c7a60a05d30ea818176c1a80706da05a31e1868178c7a60a05d30ea818176c1a80706da05a31e1868178c7a60a05d30ea818176c1a80706da05a31e1868178c7a60a05d30ea818176c1a80706da05a31e1868178c7a60a05d30ea818176c1a80706da05a31e1868178c7a60a05d4021020030c4a1e1",
    ];
    let row = [&[0][..], &[122, 180, 220].repeat(64)].concat();
    let expected = row.repeat(64);
    for hex in vectors {
        let zlib = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            deflate::inflate(&zlib, expected.len(), deadline()),
            Ok(expected.clone())
        );
        assert!(deflate::inflate(&zlib, expected.len() - 1, deadline()).is_err());
    }
}

pub(crate) fn webp(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let mut bytes = b"RIFF\0\0\0\0WEBP".to_vec();
    for (tag, chunk) in chunks {
        bytes.extend(*tag);
        bytes.extend((chunk.len() as u32).to_le_bytes());
        bytes.extend(*chunk);
        if chunk.len() % 2 != 0 {
            bytes.push(0);
        }
    }
    let length = (bytes.len() - 8) as u32;
    bytes[4..8].copy_from_slice(&length.to_le_bytes());
    bytes
}

#[test]
fn webp_assesses_raw_alpha_and_rejects_truncated_planes() {
    let frame = [0x30, 0, 0, 0x9d, 1, 0x2a, 3, 0, 2, 0, 0];
    let canvas = [0x10, 0, 0, 0, 2, 0, 0, 1, 0, 0];
    let samples: &[(u8, &[u8], AlphaAssessment)] = &[
        (
            0,
            &[0, 255, 255, 0, 255, 255],
            AlphaAssessment::ValidBimodalForeground,
        ),
        (
            1,
            &[0, 255, 0, 0, 255, 0],
            AlphaAssessment::ValidBimodalForeground,
        ),
        (
            2,
            &[0, 255, 0, 0, 0, 0],
            AlphaAssessment::ValidBimodalForeground,
        ),
        (
            3,
            &[0, 255, 0, 0, 0, 0],
            AlphaAssessment::ValidBimodalForeground,
        ),
        (0, &[255; 6], AlphaAssessment::InvalidEmptyOrUniform),
        (0, &[0; 6], AlphaAssessment::InvalidEmptyOrUniform),
    ];
    for &(filter, pixels, expected) in samples {
        let alpha = [&[filter << 2][..], pixels].concat();
        let bytes = webp(&[(b"VP8X", &canvas), (b"ALPH", &alpha), (b"VP8 ", &frame)]);
        assert!(matches!(
            inspect_input_bytes("image/webp", &bytes, deadline()),
            Ok(InspectedMedia::Raster { alpha, .. }) if alpha == expected
        ));
    }
    let short = webp(&[
        (b"VP8X", &canvas),
        (b"ALPH", &[0, 0, 255]),
        (b"VP8 ", &frame),
    ]);
    assert!(inspect_input_bytes("image/webp", &short, deadline()).is_err());
    let compressed = webp(&[
        (b"VP8X", &canvas),
        (b"ALPH", &[1, 0, 255]),
        (b"VP8 ", &frame),
    ]);
    assert!(matches!(
        inspect_input_bytes("image/webp", &compressed, deadline()),
        Ok(InspectedMedia::Raster {
            alpha: AlphaAssessment::UnassessedAlpha,
            ..
        })
    ));
}

const JPEG: [u8; 28] = [
    0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 0, 2, 0, 3, 1, 1, 0x11, 0, 0xff, 0xda, 0, 8, 1, 1, 0, 0, 63,
    0, 0x05, 0xff, 0xd9,
];

#[test]
fn jpeg_requires_baseline_precision_and_known_scan_components() {
    for (offset, value) in [(6, 16), (13, 0), (14, 4), (20, 2), (21, 0x22)] {
        let mut jpeg = JPEG;
        jpeg[offset] = value;
        assert!(
            inspect_input_bytes("image/jpeg", &jpeg, deadline()).is_err(),
            "offset {offset}"
        );
    }
}

#[test]
fn decodes_bounded_jpeg_webp_and_exr_headers() {
    let vp8 = [0x30, 0, 0, 0x9d, 1, 0x2a, 3, 0, 2, 0, 0];
    let vp8l = [0x2f, 2, 64, 0, 0, 0];
    let vp8x = [0, 0, 0, 0, 2, 0, 0, 1, 0, 0];
    let mut exr = vec![0x76, 0x2f, 0x31, 1, 2, 0, 0, 0];
    exr.extend(b"dataWindow\0box2i\0\x10\0\0\0");
    for edge in [-2i32, -4, 0, -3] {
        exr.extend(edge.to_le_bytes());
    }
    exr.push(0);
    for (kind, bytes, alpha) in [
        ("image/jpeg", JPEG.to_vec(), AlphaAssessment::NoAlpha),
        (
            "image/webp",
            webp(&[(b"VP8 ", &vp8)]),
            AlphaAssessment::NoAlpha,
        ),
        (
            "image/webp",
            webp(&[(b"VP8L", &vp8l)]),
            AlphaAssessment::UnassessedAlpha,
        ),
        (
            "image/webp",
            webp(&[(b"VP8X", &vp8x), (b"VP8 ", &vp8)]),
            AlphaAssessment::NoAlpha,
        ),
        ("image/x-exr", exr, AlphaAssessment::NoAlpha),
    ] {
        let channels = match kind {
            "image/jpeg" => ChannelLayout::Luma,
            "image/webp" => ChannelLayout::Color,
            _ => ChannelLayout::Unspecified,
        };
        assert_eq!(
            inspect_input_bytes(kind, &bytes, deadline()),
            Ok(InspectedMedia::Raster {
                width: 3,
                height: 2,
                alpha,
                channels,
            })
        );
        assert!(inspect_input_bytes(kind, &bytes[..bytes.len() - 1], deadline()).is_err());
    }
}

#[test]
fn part_set_obj_checks_indices_and_triangle_area() {
    let valid = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nf -3 -2 -1\n";
    let stats = parse_part_set_obj_until(valid, deadline()).unwrap();
    assert_eq!(stats.vertex_count, 3);
    assert_eq!(stats.face_count, 1);
    assert!(stats.has_non_degenerate_triangle);
    for invalid in [
        &b"v 0 0 0\n"[..],
        &b"v 0 0 0\nv 1 0 0\nv 2 0 0\nf 1 2 3\n"[..],
        &b"v NaN 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n"[..],
        &b"v 0 0 0\nv 1 0 0\nv 0 1 0\nf -4 -2 -1\n"[..],
    ] {
        assert!(parse_part_set_obj_until(invalid, deadline()).is_err());
    }
}

pub(crate) fn glb(uri: bool, offset: usize, first: f32) -> Vec<u8> {
    let mut buffer = serde_json::json!({"byteLength": 36});
    if uri {
        buffer["uri"] = serde_json::json!("external.bin");
    }
    let mut json = serde_json::to_vec(&serde_json::json!({
        "asset": {"version": "2.0"},
        "buffers": [buffer],
        "bufferViews": [{"buffer":0,"byteLength":36}],
        "accessors": [{"bufferView":0,"byteOffset":offset,"componentType":5126,"count":3,"type":"VEC3"}],
        "meshes": [{"primitives":[{"attributes":{"POSITION":0}}]}]
    })).unwrap();
    while !json.len().is_multiple_of(4) {
        json.push(b' ');
    }
    let mut bytes = b"glTF".to_vec();
    bytes.extend(2u32.to_le_bytes());
    bytes.extend(((12 + 8 + json.len() + 8 + 36) as u32).to_le_bytes());
    bytes.extend((json.len() as u32).to_le_bytes());
    bytes.extend(b"JSON");
    bytes.extend(json);
    bytes.extend(36u32.to_le_bytes());
    bytes.extend(b"BIN\0");
    for coord in [first, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
        bytes.extend(coord.to_le_bytes());
    }
    bytes
}

pub(crate) fn indexed_glb(indices: [u8; 6]) -> Vec<u8> {
    let mut json = serde_json::to_vec(&serde_json::json!({
        "asset": {"version": "2.0"},
        "buffers": [{"byteLength": 42}],
        "bufferViews": [{"buffer":0,"byteLength":36},{"buffer":0,"byteOffset":36,"byteLength":6}],
        "accessors": [
            {"bufferView":0,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[1,1,0]},
            {"bufferView":1,"componentType":5121,"count":6,"type":"SCALAR"}
        ],
        "meshes": [{"primitives":[{"attributes":{"POSITION":0},"indices":1}]}],
        "nodes": [{"mesh":0}],
        "scenes": [{"nodes":[0]}],
        "scene": 0
    })).unwrap();
    while !json.len().is_multiple_of(4) {
        json.push(b' ');
    }
    let positions = glb(false, 0, 0.0);
    let mut bytes = b"glTF".to_vec();
    bytes.extend(2u32.to_le_bytes());
    bytes.extend(((28 + json.len() + 44) as u32).to_le_bytes());
    bytes.extend((json.len() as u32).to_le_bytes());
    bytes.extend(b"JSON");
    bytes.extend(json);
    bytes.extend(44u32.to_le_bytes());
    bytes.extend(b"BIN\0");
    bytes.extend(&positions[positions.len() - 36..]);
    bytes.extend(indices);
    bytes.extend([0, 0]);
    bytes
}

#[test]
fn glb_keeps_degenerate_face_indices_and_checks_every_index() {
    for indices in [[0, 0, 1, 0, 1, 2], [0, 1, 2, 0, 0, 1]] {
        let stats = parse_glb_until(&indexed_glb(indices), deadline()).unwrap();
        assert_eq!((stats.vertex_count, stats.face_count), (3, 2));
    }
    for indices in [[0, 0, 1, 0, 1, 1], [0, 1, 2, 0, 0, 3]] {
        assert!(parse_glb_until(&indexed_glb(indices), deadline()).is_err());
    }
}

#[test]
fn glb_reads_embedded_triangles_and_rejects_hostile_geometry() {
    let stats = parse_glb_until(&glb(false, 0, 0.0), deadline()).unwrap();
    assert_eq!((stats.vertex_count, stats.face_count), (3, 1));
    assert!(stats.has_non_degenerate_triangle);
    for invalid in [
        glb(true, 0, 0.0),
        glb(false, 4, 0.0),
        glb(false, 0, f32::NAN),
    ] {
        assert!(parse_glb_until(&invalid, deadline()).is_err());
    }
}
