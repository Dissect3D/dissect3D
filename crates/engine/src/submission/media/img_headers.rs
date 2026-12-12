//! Structural JPEG, WebP and OpenEXR inspection. JPEG and WebP compressed
//! pixels are not interpreted by their dimension and container inspectors.

use super::{
    AlphaAssessment, ChannelLayout, InspectedMedia, MediaError, check_deadline, dimensions,
    png::alpha_histogram, raster,
};
use std::time::Instant;

pub(super) fn jpeg(mut bytes: &[u8], deadline: Instant) -> Result<InspectedMedia, MediaError> {
    bytes = bytes.strip_prefix(b"\xff\xd8").ok_or(MediaError::Invalid)?;
    let mut frame: Option<JpegFrame> = None;
    let mut scan = false;
    let mut entropy_bytes = false;
    loop {
        check_deadline(deadline)?;
        bytes = if scan {
            let index = bytes.iter().take(65_536).position(|&byte| byte == 0xff);
            let Some(index) = index else {
                if bytes.len() <= 65_536 {
                    return Err(MediaError::Invalid);
                }
                entropy_bytes = true;
                bytes = &bytes[65_536..];
                continue;
            };
            entropy_bytes |= index != 0;
            &bytes[index..]
        } else {
            bytes
        };
        let remaining = bytes.strip_prefix(&[0xff]).ok_or(MediaError::Invalid)?;
        let fill = remaining
            .iter()
            .take(65_536)
            .take_while(|&&x| x == 0xff)
            .count();
        let (&marker, rest) = remaining
            .get(fill..)
            .and_then(|b| b.split_first())
            .ok_or(MediaError::Invalid)?;
        bytes = rest;
        if scan && (marker == 0 || (0xd0..=0xd7).contains(&marker)) {
            entropy_bytes |= marker == 0;
            continue;
        }
        if scan && !entropy_bytes {
            return Err(MediaError::Invalid);
        }
        if marker == 0xd9 {
            let frame = frame.ok_or(MediaError::Invalid)?;
            if !bytes.is_empty() || !frame.all_components_scanned() {
                return Err(MediaError::Invalid);
            }
            return raster(
                frame.width,
                frame.height,
                AlphaAssessment::NoAlpha,
                frame.channels,
            );
        }
        if matches!(marker, 0x00 | 0x01 | 0xd0..=0xd8 | 0xff) {
            return Err(MediaError::Invalid);
        }
        scan = false;
        let length =
            u16::from_be_bytes(bytes.first_chunk().copied().ok_or(MediaError::Invalid)?) as usize;
        let segment = bytes.get(2..length).ok_or(MediaError::Invalid)?;
        bytes = &bytes[length..];
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            if frame.is_some() {
                return Err(MediaError::Invalid);
            }
            frame = Some(JpegFrame::parse(marker, segment)?);
        } else if marker == 0xda {
            frame
                .as_mut()
                .ok_or(MediaError::Invalid)?
                .start_scan(segment)?;
            entropy_bytes = false;
            scan = true;
        }
    }
}

struct JpegFrame {
    marker: u8,
    precision: u8,
    width: u32,
    height: u32,
    channels: ChannelLayout,
    order: [u8; 256],
    sample_units: [u8; 256],
    scanned: [bool; 256],
}

impl JpegFrame {
    fn parse(marker: u8, segment: &[u8]) -> Result<Self, MediaError> {
        let &[precision, h1, h2, w1, w2, count, ref records @ ..] = segment else {
            return Err(MediaError::Invalid);
        };
        let lossless = matches!(marker, 0xc3 | 0xcb);
        let valid_precision = match marker {
            0xc0 => precision == 8,
            0xc1 | 0xc2 | 0xc9 | 0xca => matches!(precision, 8 | 12),
            0xc3 | 0xcb => (2..=16).contains(&precision),
            // Differential JPEG uses hierarchical frames, outside this single frame reader.
            _ => false,
        };
        if !valid_precision || count == 0 || records.len() != usize::from(count) * 3 {
            return Err(MediaError::Invalid);
        }
        let width = u32::from(u16::from_be_bytes([w1, w2]));
        let height = u32::from(u16::from_be_bytes([h1, h2]));
        dimensions(width, height)?;
        let channels = match count {
            1 => ChannelLayout::Luma,
            3 => ChannelLayout::Color,
            _ => ChannelLayout::Unspecified,
        };
        let mut order = [0; 256];
        let mut sample_units = [0; 256];
        for (index, &[id, sampling, table]) in records.as_chunks::<3>().0.iter().enumerate() {
            let id = usize::from(id);
            let (horizontal, vertical) = (sampling >> 4, sampling & 15);
            if order[id] != 0
                || !(1..=4).contains(&horizontal)
                || !(1..=4).contains(&vertical)
                || table > if lossless { 0 } else { 3 }
            {
                return Err(MediaError::Invalid);
            }
            order[id] = (index + 1) as u8;
            sample_units[id] = horizontal * vertical;
        }
        Ok(Self {
            marker,
            precision,
            width,
            height,
            channels,
            order,
            sample_units,
            scanned: [false; 256],
        })
    }

    fn start_scan(&mut self, segment: &[u8]) -> Result<(), MediaError> {
        let (&count, remaining) = segment.split_first().ok_or(MediaError::Invalid)?;
        if !(1..=4).contains(&count) || remaining.len() != usize::from(count) * 2 + 3 {
            return Err(MediaError::Invalid);
        }
        let (selectors, scan_parameters) = remaining.split_at(usize::from(count) * 2);
        let &[first, last, approx] = scan_parameters else {
            return Err(MediaError::Invalid);
        };
        let (high, low) = (approx >> 4, approx & 15);
        let lossless = matches!(self.marker, 0xc3 | 0xcb);
        let progressive = matches!(self.marker, 0xc2 | 0xca);
        let valid_parameters = if progressive {
            first <= last
                && last <= 63
                && (first != 0 || last == 0)
                && (first == 0 || count == 1)
                && low <= 13
                && high <= 13
                && (high == 0 || high == low + 1)
        } else if lossless {
            (1..=7).contains(&first) && last == 0 && high == 0 && low < self.precision
        } else {
            first == 0 && last == 63 && approx == 0
        };
        if !valid_parameters {
            return Err(MediaError::Invalid);
        }
        let max_table = match self.marker {
            0xc0 => 1,
            0xc9..=0xcb => 15,
            _ => 3,
        };
        let mut previous = 0;
        let mut sample_units = 0;
        for &[id, table] in selectors.as_chunks::<2>().0 {
            let id = usize::from(id);
            let (dc, ac) = (table >> 4, table & 15);
            if self.order[id] <= previous
                || (!progressive && self.scanned[id])
                || dc > max_table
                || ac > max_table
                || ((lossless || (progressive && first == 0)) && ac != 0)
            {
                return Err(MediaError::Invalid);
            }
            previous = self.order[id];
            sample_units += self.sample_units[id];
            self.scanned[id] = true;
        }
        if count > 1 && sample_units > 10 {
            return Err(MediaError::Invalid);
        }
        Ok(())
    }

    fn all_components_scanned(&self) -> bool {
        self.order
            .iter()
            .zip(self.scanned)
            .all(|(&index, scanned)| index == 0 || scanned)
    }
}

pub(super) fn webp(bytes: &[u8], deadline: Instant) -> Result<InspectedMedia, MediaError> {
    if bytes.get(..4) != Some(b"RIFF")
        || bytes.get(8..12) != Some(b"WEBP")
        || read_le_u32(bytes, 4)? as usize != bytes.len().saturating_sub(8)
    {
        return Err(MediaError::Invalid);
    }
    let mut bytes = &bytes[12..];
    let mut canvas = None;
    let mut image = None;
    let mut alpha_chunk = None;
    let mut first = true;
    while !bytes.is_empty() {
        check_deadline(deadline)?;
        let (tag, length) = bytes.split_first_chunk::<4>().ok_or(MediaError::Invalid)?;
        let length = read_le_u32(length, 0)? as usize;
        let data = bytes.get(8..8 + length).ok_or(MediaError::Invalid)?;
        bytes = bytes.get(8 + length..).ok_or(MediaError::Invalid)?;
        if !length.is_multiple_of(2) {
            bytes = bytes.strip_prefix(&[0]).ok_or(MediaError::Invalid)?;
        }
        match tag {
            b"VP8X"
                if first && data.len() == 10 && data[0] & !0x3c == 0 && data[1..4] == [0; 3] =>
            {
                canvas = Some((
                    1 + le24(&data[4..7]),
                    1 + le24(&data[7..10]),
                    data[0] & 0x10 != 0,
                ));
            }
            b"VP8 " if image.is_none() && (first || canvas.is_some()) => {
                if data.len() < 11
                    || data[0] & 1 != 0
                    || data[0] & 0x10 == 0
                    || data[3..6] != [0x9d, 1, 0x2a]
                    || le24(&data[..3]) >> 5 > (data.len() - 10) as u32
                {
                    return Err(MediaError::Invalid);
                }
                let width = u32::from(u16::from_le_bytes([data[6], data[7]]) & 0x3fff);
                let height = u32::from(u16::from_le_bytes([data[8], data[9]]) & 0x3fff);
                image = Some((width, height, Some(alpha_chunk.is_some())));
            }
            b"VP8L" if image.is_none() && alpha_chunk.is_none() && (first || canvas.is_some()) => {
                if data.len() < 6 || data[0] != 0x2f {
                    return Err(MediaError::Invalid);
                }
                let bits = read_le_u32(data, 1)?;
                if bits >> 29 != 0 {
                    return Err(MediaError::Invalid);
                }
                image = Some((
                    1 + (bits & 0x3fff),
                    1 + ((bits >> 14) & 0x3fff),
                    // VP8L alpha_is_used is an encoder hint. Only decoding
                    // the pixel data can establish whether alpha is used.
                    None,
                ));
            }
            b"ALPH"
                if canvas.is_some()
                    && image.is_none()
                    && alpha_chunk.is_none()
                    && data.len() > 1 =>
            {
                if data[0] & 3 > 1 || (data[0] >> 4) & 3 > 1 {
                    return Err(MediaError::Invalid);
                }
                alpha_chunk = Some(data);
            }
            b"ICCP" | b"EXIF" | b"XMP " if canvas.is_some() => {}
            b"VP8X" | b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ANMF" => {
                return Err(MediaError::Invalid);
            }
            _ if !first => {}
            _ => return Err(MediaError::Invalid),
        }
        first = false;
    }
    let (width, height, alpha_present) = image.ok_or(MediaError::Invalid)?;
    if canvas.is_some_and(|(w, h, declared_alpha)| {
        (w, h) != (width, height) || alpha_present.is_some_and(|alpha| alpha != declared_alpha)
    }) {
        return Err(MediaError::Invalid);
    }
    dimensions(width, height)?;
    let alpha = match alpha_chunk {
        Some([header, data @ ..]) if header & 3 == 0 => raw_webp_alpha(
            data,
            (header >> 2) & 3,
            width as usize,
            height as usize,
            deadline,
        )?,
        _ if alpha_present == Some(false) => AlphaAssessment::NoAlpha,
        _ => AlphaAssessment::UnassessedAlpha,
    };
    raster(width, height, alpha, ChannelLayout::Color)
}

fn raw_webp_alpha(
    bytes: &[u8],
    filter: u8,
    width: usize,
    height: usize,
    deadline: Instant,
) -> Result<AlphaAssessment, MediaError> {
    if bytes.len() != width * height {
        return Err(MediaError::Invalid);
    }
    if filter == 0 {
        return alpha_histogram(bytes, width, height, 255, deadline);
    }
    let mut plane: Vec<u8> = Vec::new();
    plane
        .try_reserve_exact(bytes.len())
        .map_err(|_| MediaError::Invalid)?;
    for (y, row) in bytes.chunks_exact(width).enumerate() {
        check_deadline(deadline)?;
        for (x, &residual) in row.iter().enumerate() {
            let i = plane.len();
            let left = if x > 0 { plane[i - 1] } else { 0 };
            let above = if y > 0 { plane[i - width] } else { 0 };
            let prediction = match (filter, x, y) {
                (1 | 3, 0, _) | (2, _, 1..) => above,
                (1, _, _) | (2 | 3, _, 0) => left,
                _ => {
                    let upper_left = plane[i - width - 1];
                    (i16::from(left) + i16::from(above) - i16::from(upper_left)).clamp(0, 255) as u8
                }
            };
            plane.push(prediction.wrapping_add(residual));
        }
    }
    alpha_histogram(&plane, width, height, 255, deadline)
}

pub(super) fn exr(bytes: &[u8], deadline: Instant) -> Result<InspectedMedia, MediaError> {
    const EXR_HEADER_MAX: usize = 65_536;
    let version = read_le_u32(bytes, 4)?;
    if read_le_u32(bytes, 0)? != 20_000_630 || version & !0x600 != 2 {
        return Err(MediaError::Invalid);
    }
    let mut bytes = &bytes[8..bytes.len().min(EXR_HEADER_MAX)];
    let mut size = None;
    let mut names = std::collections::BTreeSet::new();
    while bytes.first().is_some_and(|&first| first != 0) {
        check_deadline(deadline)?;
        let (name, rest) = c_string(bytes)?;
        if !names.insert(name) {
            return Err(MediaError::Invalid);
        }
        let (kind, rest) = c_string(rest)?;
        let length = read_le_u32(rest, 0)? as usize;
        let data = rest.get(4..4 + length).ok_or(MediaError::Invalid)?;
        bytes = &rest[4 + length..];
        if name == b"dataWindow" {
            if kind != b"box2i" || data.len() != 16 {
                return Err(MediaError::Invalid);
            }
            let x = read_le_u32(data, 0)? as i32;
            let y = read_le_u32(data, 4)? as i32;
            let right = read_le_u32(data, 8)? as i32;
            let bottom = read_le_u32(data, 12)? as i32;
            size = Some((
                u32::try_from(i64::from(right) - i64::from(x) + 1)
                    .map_err(|_| MediaError::Invalid)?,
                u32::try_from(i64::from(bottom) - i64::from(y) + 1)
                    .map_err(|_| MediaError::Invalid)?,
            ));
        }
    }
    if bytes.first() != Some(&0) {
        return Err(MediaError::Invalid);
    }
    let (width, height) = size.ok_or(MediaError::Invalid)?;
    raster(
        width,
        height,
        AlphaAssessment::NoAlpha,
        ChannelLayout::Unspecified,
    )
}

fn c_string(bytes: &[u8]) -> Result<(&[u8], &[u8]), MediaError> {
    let end = bytes
        .iter()
        .take(256)
        .position(|&b| b == 0)
        .ok_or(MediaError::Invalid)?;
    if end == 0 {
        return Err(MediaError::Invalid);
    }
    Ok((&bytes[..end], &bytes[end + 1..]))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32, MediaError> {
    bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk)
        .copied()
        .map(u32::from_le_bytes)
        .ok_or(MediaError::Invalid)
}

fn le24(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0])
}
