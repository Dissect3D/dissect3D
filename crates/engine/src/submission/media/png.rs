//! PNG container, filters, Adam7 and bounded alpha validation.

use super::{
    AlphaAssessment, ChannelLayout, InspectedMedia, MediaError, check_deadline, deflate,
    dimensions, opencv_alpha, raster,
};
use std::{borrow::Cow, time::Instant};

const ADAM7: [(usize, usize, usize, usize); 7] = [
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
];

struct Header {
    width: u32,
    height: u32,
    bits: u8,
    color: u8,
    channels: u8,
    interlaced: bool,
}

impl Header {
    fn parse(bytes: &[u8]) -> Result<Self, MediaError> {
        let &[
            w0,
            w1,
            w2,
            w3,
            h0,
            h1,
            h2,
            h3,
            bits,
            color,
            0,
            0,
            interlace @ 0..=1,
        ] = bytes
        else {
            return Err(MediaError::Invalid);
        };
        let width = u32::from_be_bytes([w0, w1, w2, w3]);
        let height = u32::from_be_bytes([h0, h1, h2, h3]);
        dimensions(width, height)?;
        let channels = match (color, bits) {
            (0, 1 | 2 | 4 | 8 | 16) | (3, 1 | 2 | 4 | 8) => 1,
            (2, 8 | 16) => 3,
            (4, 8 | 16) => 2,
            (6, 8 | 16) => 4,
            _ => return Err(MediaError::Invalid),
        };
        Ok(Self {
            width,
            height,
            bits,
            color,
            channels,
            interlaced: interlace == 1,
        })
    }
}

pub(super) fn parse(
    mut bytes: &[u8],
    deadline: Instant,
    check_opencv_alpha: bool,
) -> Result<InspectedMedia, MediaError> {
    bytes = bytes
        .strip_prefix(b"\x89PNG\r\n\x1a\n")
        .ok_or(MediaError::Invalid)?;
    let (kind, data) = chunk(&mut bytes, deadline)?;
    if kind != b"IHDR" {
        return Err(MediaError::Invalid);
    }
    let header = Header::parse(data)?;
    let mut palette_size = 0;
    let mut transparency = None;
    let mut compressed = None::<Cow<'_, [u8]>>;
    let mut ended_data = false;
    loop {
        let (kind, data) = chunk(&mut bytes, deadline)?;
        match kind {
            b"PLTE" if compressed.is_none() && transparency.is_none() && palette_size == 0 => {
                if data.is_empty()
                    || data.len() % 3 != 0
                    || data.len() > 768
                    || matches!(header.color, 0 | 4)
                {
                    return Err(MediaError::Invalid);
                }
                palette_size = data.len() / 3;
                if header.color == 3 && palette_size > (1 << header.bits) {
                    return Err(MediaError::Invalid);
                }
            }
            b"tRNS" if compressed.is_none() && transparency.is_none() => {
                let valid = match header.color {
                    0 => data.len() == 2 && u32::from(sample(data, 0, 16)) < 1 << header.bits,
                    2 => {
                        data.len() == 6
                            && (0..3).all(|i| u32::from(sample(data, i, 16)) < 1 << header.bits)
                    }
                    3 => !data.is_empty() && data.len() <= palette_size,
                    _ => false,
                };
                if !valid {
                    return Err(MediaError::Invalid);
                }
                transparency = Some(data);
            }
            b"IDAT" if !ended_data && (header.color != 3 || palette_size != 0) => {
                if let Some(compressed) = &mut compressed {
                    let owned = compressed.to_mut();
                    owned
                        .try_reserve(data.len())
                        .map_err(|_| MediaError::Invalid)?;
                    owned.extend(data);
                } else {
                    compressed = Some(Cow::Borrowed(data));
                }
            }
            b"IEND" if data.is_empty() && bytes.is_empty() => break,
            b"tRNS" | b"acTL" | b"fcTL" | b"fdAT" => return Err(MediaError::Invalid),
            _ if kind[0].is_ascii_lowercase() => ended_data |= compressed.is_some(),
            _ => return Err(MediaError::Invalid),
        }
    }
    let compressed = compressed.ok_or(MediaError::Invalid)?;
    let alpha = decode(
        header,
        palette_size,
        transparency,
        &compressed,
        deadline,
        check_opencv_alpha,
    )?;
    Ok(alpha)
}

fn chunk<'a>(
    bytes: &mut &'a [u8],
    deadline: Instant,
) -> Result<(&'a [u8; 4], &'a [u8]), MediaError> {
    check_deadline(deadline)?;
    let (len, rest) = bytes.split_first_chunk::<4>().ok_or(MediaError::Invalid)?;
    let (kind, rest) = rest.split_first_chunk::<4>().ok_or(MediaError::Invalid)?;
    let len = u32::from_be_bytes(*len) as usize;
    let (data, tail) = rest.split_at_checked(len).ok_or(MediaError::Invalid)?;
    let (checksum, tail) = tail.split_first_chunk::<4>().ok_or(MediaError::Invalid)?;
    *bytes = tail;
    if !kind.iter().all(u8::is_ascii_alphabetic)
        || kind[2].is_ascii_lowercase()
        || crc32(kind, data, deadline)?.to_be_bytes() != *checksum
    {
        return Err(MediaError::Invalid);
    }
    Ok((kind, data))
}

fn crc32(kind: &[u8], data: &[u8], deadline: Instant) -> Result<u32, MediaError> {
    const POLYNOMIAL: u32 = 0xedb88320;
    const TABLE: [u32; 256] = {
        let mut values = [0; 256];
        let mut n = 0;
        while n < 256 {
            let mut value = n as u32;
            let mut i = 0;
            while i < 8 {
                value = (value >> 1) ^ (POLYNOMIAL * (value & 1));
                i += 1;
            }
            values[n] = value;
            n += 1;
        }
        values
    };
    let mut crc = !0u32;
    let update = |crc: u32, b: u8| (crc >> 8) ^ TABLE[usize::from(crc as u8 ^ b)];
    for &b in kind {
        crc = update(crc, b);
    }
    for batch in data.chunks(65_536) {
        check_deadline(deadline)?;
        for &b in batch {
            crc = update(crc, b);
        }
    }
    Ok(!crc)
}

fn decode(
    header: Header,
    palette_size: usize,
    transparency: Option<&[u8]>,
    compressed: &[u8],
    deadline: Instant,
    check_opencv_alpha: bool,
) -> Result<InspectedMedia, MediaError> {
    let (width, height) = (header.width as usize, header.height as usize);
    let passes = if header.interlaced {
        &ADAM7[..]
    } else {
        &[(0, 0, 1, 1)][..]
    };
    let pixel_bits = usize::from(header.bits) * usize::from(header.channels);
    let bytes_per_pixel = pixel_bits.div_ceil(8);
    let passes = passes
        .iter()
        .filter_map(|&(x, y, dx, dy)| {
            let cols = width.saturating_sub(x).div_ceil(dx);
            let rows = height.saturating_sub(y).div_ceil(dy);
            (cols > 0 && rows > 0).then_some((x, y, dx, dy, cols, rows))
        })
        .collect::<Vec<_>>();
    let expected = passes
        .iter()
        .map(|&(_, _, _, _, cols, rows)| ((cols * pixel_bits).div_ceil(8) + 1) * rows)
        .sum();
    let mut decoded = deflate::inflate(compressed, expected, deadline)?;
    let has_alpha = matches!(header.color, 4 | 6) || transparency.is_some();
    let alpha_max = if header.bits == 16 && matches!(header.color, 4 | 6) {
        65_535
    } else {
        255
    };
    let mut alpha = if has_alpha {
        vec![0u16; width * height]
    } else {
        Vec::new()
    };
    let mut offset = 0;
    for (x, y, dx, dy, cols, rows) in passes {
        let stride = (cols * pixel_bits).div_ceil(8);
        let mut previous = vec![0u8; stride];
        for line in 0..rows {
            check_deadline(deadline)?;
            let filter = decoded[offset];
            let row = &mut decoded[offset + 1..offset + 1 + stride];
            unfilter(filter, row, &previous, bytes_per_pixel)?;
            if has_alpha || header.color == 3 {
                for col in 0..cols {
                    let value = match header.color {
                        3 => {
                            let i = usize::from(sample(row, col, header.bits));
                            if i >= palette_size {
                                return Err(MediaError::Invalid);
                            }
                            transparency
                                .and_then(|values| values.get(i))
                                .map_or(255, |&a| u16::from(a))
                        }
                        4 | 6 => sample(
                            row,
                            col * usize::from(header.channels) + usize::from(header.channels - 1),
                            header.bits,
                        ),
                        _ => {
                            let key = transparency.ok_or(MediaError::Invalid)?;
                            let channels = usize::from(header.channels);
                            let transparent = (0..channels).all(|c| {
                                sample(row, col * channels + c, header.bits) == sample(key, c, 16)
                            });
                            if transparent { 0 } else { 255 }
                        }
                    };
                    if has_alpha {
                        alpha[(y + line * dy) * width + x + col * dx] = value;
                    }
                }
            }
            previous.copy_from_slice(row);
            offset += stride + 1;
        }
    }
    let assessment = if has_alpha {
        let legacy = alpha_histogram(&alpha, width, height, alpha_max, deadline)?;
        if check_opencv_alpha {
            let opencv_valid = match (header.color, header.bits) {
                (2, 16) => {
                    // OpenCV expands truecolor tRNS to a 16-bit alpha channel.
                    alpha.iter_mut().for_each(|value| *value *= 257);
                    opencv_alpha::valid(&alpha, width, height, 65_535, deadline)?
                }
                (2 | 6, _) => {
                    opencv_alpha::valid(&alpha, width, height, alpha_max as u16, deadline)?
                }
                _ => false,
            };
            AlphaAssessment::PngWithOpenCv {
                legacy_valid: legacy == AlphaAssessment::ValidBimodalForeground,
                opencv_valid,
            }
        } else {
            legacy
        }
    } else {
        AlphaAssessment::NoAlpha
    };
    let channels = match header.color {
        0 | 4 => ChannelLayout::Luma,
        3 => ChannelLayout::Indexed,
        _ => ChannelLayout::Color,
    };
    raster(header.width, header.height, assessment, channels)
}

fn sample(row: &[u8], index: usize, bits: u8) -> u16 {
    match bits {
        16 => u16::from_be_bytes([row[index * 2], row[index * 2 + 1]]),
        8 => u16::from(row[index]),
        _ => {
            let bit = index * usize::from(bits);
            let shift = 8 - bits - (bit % 8) as u8;
            u16::from((row[bit / 8] >> shift) & ((1 << bits) - 1))
        }
    }
}

fn unfilter(filter: u8, row: &mut [u8], up: &[u8], bpp: usize) -> Result<(), MediaError> {
    if filter > 4 {
        return Err(MediaError::Invalid);
    }
    for i in 0..row.len() {
        let left = if i >= bpp { row[i - bpp] } else { 0 };
        let top = up[i];
        let upper_left = if i >= bpp { up[i - bpp] } else { 0 };
        let delta = match filter {
            0 => 0,
            1 => left,
            2 => top,
            3 => ((u16::from(left) + u16::from(top)) / 2) as u8,
            _ => paeth(left, top, upper_left),
        };
        row[i] = row[i].wrapping_add(delta);
    }
    Ok(())
}

fn paeth(left: u8, top: u8, corner: u8) -> u8 {
    let a = i16::from(top) - i16::from(corner);
    let b = i16::from(left) - i16::from(corner);
    let c = a + b;
    if a.abs() <= b.abs() && a.abs() <= c.abs() {
        left
    } else if b.abs() <= c.abs() {
        top
    } else {
        corner
    }
}

pub(super) fn alpha_histogram<T: Copy>(
    alpha: &[T],
    width: usize,
    height: usize,
    max: u64,
    deadline: Instant,
) -> Result<AlphaAssessment, MediaError>
where
    u64: From<T>,
{
    // The thresholds follow PartCrafter's load_image in src/utils/image_utils.py
    // (local source inspected 2026-12-13). Cap the longest edge at 2,000 pixels
    // with area resampling and require at least 1% of pixels in each extreme
    // bin of a 20-bin histogram to distinguish foreground and background.
    let scale = width.max(height).max(2000);
    let (cols, rows) = (width * 2000 / scale, height * 2000 / scale);
    if cols == 0 || rows == 0 {
        return Ok(AlphaAssessment::InvalidEmptyOrUniform);
    }
    let (mut dark, mut light) = (0, 0);
    let pixel_area = (width * height) as u64;
    for y in 0..rows {
        check_deadline(deadline)?;
        for x in 0..cols {
            let value = if scale == 2000 {
                u64::from(alpha[y * width + x])
            } else {
                let (left, right) = (x * width, (x + 1) * width);
                let (top, bottom) = (y * height, (y + 1) * height);
                let mut total = 0u64;
                for source_y in top / rows..bottom.div_ceil(rows) {
                    let row_weight = bottom.min((source_y + 1) * rows) - top.max(source_y * rows);
                    for source_x in left / cols..right.div_ceil(cols) {
                        let col_weight =
                            right.min((source_x + 1) * cols) - left.max(source_x * cols);
                        total += u64::from(alpha[source_y * width + source_x])
                            * (row_weight * col_weight) as u64;
                    }
                }
                let quotient = total / pixel_area;
                let remainder = total % pixel_area;
                quotient
                    + (remainder * 2 > pixel_area
                        || (remainder * 2 == pixel_area && !quotient.is_multiple_of(2)))
                        as u64
            } * 255
                / max;
            dark += usize::from(value < 13);
            light += usize::from(value >= 244);
        }
    }
    let minimum = (cols * rows).div_ceil(100);
    Ok(if dark >= minimum && light >= minimum {
        AlphaAssessment::ValidBimodalForeground
    } else {
        AlphaAssessment::InvalidEmptyOrUniform
    })
}
