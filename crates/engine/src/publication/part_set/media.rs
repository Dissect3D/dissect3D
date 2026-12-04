//! Recognize optional artifact formats without buffering or decoding bulk payloads.

use super::{CapturedArtifact, PublicationError, budget};
use serde::de::IgnoredAny;
use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom},
    time::Instant,
};

const HEADER_BYTES_MAX: usize = 65_536;

pub(super) fn recognize(
    artifact: &CapturedArtifact,
    format: &str,
    deadline: Instant,
) -> Result<bool, PublicationError> {
    let mut source = Source {
        file: &artifact.file,
        length: artifact.length,
        deadline,
    };
    let recognized = match format {
        "png" => source.png(),
        "webp" => source.webp(),
        "gif" => source.gif(),
        "glb" => source.glb(),
        "stl" => source.stl(),
        "npy" => source.npy(),
        "json" => source.json(0, source.length),
        "obj" | "mtl" | "ply" => source.text_format(format),
        _ => return Ok(false),
    };
    budget(deadline)?;
    match recognized {
        Ok(result) => Ok(result),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
            ) =>
        {
            Ok(false)
        }
        Err(_) => Err(PublicationError::Storage),
    }
}

struct Source<'a> {
    file: &'a File,
    length: u64,
    deadline: Instant,
}

impl Source<'_> {
    fn at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
        check_time(self.deadline)?;
        if offset.saturating_add(buffer.len() as u64) > self.length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buffer)
    }

    fn bytes<const N: usize>(&mut self, offset: u64) -> io::Result<[u8; N]> {
        let mut buffer = [0; N];
        self.at(offset, &mut buffer)?;
        Ok(buffer)
    }

    fn prefix(&mut self) -> io::Result<Vec<u8>> {
        let mut buffer = vec![0; self.length.min(HEADER_BYTES_MAX as u64) as usize];
        self.at(0, &mut buffer)?;
        Ok(buffer)
    }

    fn png(&mut self) -> io::Result<bool> {
        if &self.bytes::<16>(0)? != b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR" {
            return Ok(false);
        }
        let header = self.bytes::<13>(16)?;
        let bits = header[8];
        let color = header[9];
        let valid_depth = match color {
            0 => matches!(bits, 1 | 2 | 4 | 8 | 16),
            2 | 4 | 6 => matches!(bits, 8 | 16),
            3 => matches!(bits, 1 | 2 | 4 | 8),
            _ => false,
        };
        if !(1..=0x7fff_ffff).contains(&be32(&header[..4]))
            || !(1..=0x7fff_ffff).contains(&be32(&header[4..8]))
            || !valid_depth
            || !matches!(header[10..], [0, 0, 0 | 1])
            || png_header_checksum(&header) != be32(&self.bytes::<4>(29)?)
        {
            return Ok(false);
        }
        let mut offset = 33;
        let mut data = false;
        while offset < self.length {
            let header = self.bytes::<8>(offset)?;
            let size = u64::from(be32(&header[..4]));
            let end = offset + 12 + size;
            if size > 0x7fff_ffff || end > self.length {
                return Ok(false);
            }
            match &header[4..] {
                b"IDAT" => data |= size > 0,
                b"IEND" => {
                    return Ok(data
                        && size == 0
                        && end == self.length
                        && self.bytes::<4>(offset + 8)? == [0xae, 0x42, 0x60, 0x82]);
                }
                b"IHDR" => return Ok(false),
                name if !name.iter().all(u8::is_ascii_alphabetic) => return Ok(false),
                _ => {}
            }
            offset = end;
        }
        Ok(false)
    }

    fn webp(&mut self) -> io::Result<bool> {
        let header = self.bytes::<12>(0)?;
        if &header[..4] != b"RIFF"
            || &header[8..] != b"WEBP"
            || u64::from(le32(&header[4..8])) + 8 != self.length
        {
            return Ok(false);
        }
        let mut offset = 12;
        let mut image = false;
        while offset < self.length {
            let chunk = self.bytes::<8>(offset)?;
            let size = u64::from(le32(&chunk[4..]));
            let payload = offset + 8;
            let end = payload + size + size % 2;
            if end > self.length {
                return Ok(false);
            }
            image |= match &chunk[..4] {
                b"VP8 " if size > 10 => self.bytes::<3>(payload + 3)? == [0x9d, 0x01, 0x2a],
                b"VP8L" if size > 5 => {
                    let header = self.bytes::<5>(payload)?;
                    header[0] == 0x2f && header[4] & 0xe0 == 0
                }
                b"ANMF" if size >= 24 => {
                    let first = self.bytes::<4>(payload + 16)?;
                    matches!(&first, b"VP8 " | b"VP8L" | b"ALPH")
                }
                _ => false,
            };
            offset = end;
        }
        Ok(image)
    }

    fn gif(&mut self) -> io::Result<bool> {
        let header = self.bytes::<13>(0)?;
        if !matches!(&header[..6], b"GIF87a" | b"GIF89a")
            || header[6..8] == [0, 0]
            || header[8..10] == [0, 0]
        {
            return Ok(false);
        }
        let mut offset = 13 + gif_palette_bytes(header[10]);
        let mut image = false;
        while offset < self.length {
            match self.bytes::<1>(offset)?[0] {
                0x3b => return Ok(image && offset + 1 == self.length),
                0x21 => offset = self.gif_subblocks(offset + 2)?,
                0x2c => {
                    let frame = self.bytes::<9>(offset + 1)?;
                    let code = offset + 10 + gif_palette_bytes(frame[8]);
                    if frame[4..6] == [0, 0]
                        || frame[6..8] == [0, 0]
                        || !matches!(self.bytes::<2>(code)?, [2..=8, 1..=255])
                    {
                        return Ok(false);
                    }
                    offset = self.gif_subblocks(code + 1)?;
                    image = true;
                }
                _ => return Ok(false),
            }
        }
        Ok(false)
    }

    fn gif_subblocks(&mut self, mut offset: u64) -> io::Result<u64> {
        loop {
            let count = self.bytes::<1>(offset)?[0];
            offset += 1 + u64::from(count);
            if count == 0 {
                return Ok(offset);
            }
        }
    }

    fn glb(&mut self) -> io::Result<bool> {
        let header = self.bytes::<20>(0)?;
        if &header[..8] != b"glTF\x02\0\0\0"
            || u64::from(le32(&header[8..12])) != self.length
            || &header[16..] != b"JSON"
        {
            return Ok(false);
        }
        let length = u64::from(le32(&header[12..16]));
        if length == 0 || length % 4 != 0 || 20 + length > self.length || !self.json(20, length)? {
            return Ok(false);
        }
        let mut offset = 20 + length;
        while offset < self.length {
            let chunk = self.bytes::<8>(offset)?;
            let length = u64::from(le32(&chunk[..4]));
            if length % 4 != 0 || &chunk[4..] == b"JSON" {
                return Ok(false);
            }
            offset += 8 + length;
        }
        Ok(offset == self.length)
    }

    fn text_format(&mut self, format: &str) -> io::Result<bool> {
        let bytes = self.prefix()?;
        let lines = complete_lines(&bytes, self.length);
        if format == "ply" {
            // The header is text even when the records immediately after it
            // are binary and cannot be interpreted as UTF-8.
            let mut lines = lines.split(|&byte| byte == b'\n').map(<[u8]>::trim_ascii);
            return Ok(lines.next() == Some(b"ply")
                && matches!(
                    lines.next(),
                    Some(
                        b"format ascii 1.0"
                            | b"format binary_little_endian 1.0"
                            | b"format binary_big_endian 1.0"
                    )
                )
                && lines.any(|line| line == b"end_header"));
        }
        let Ok(text) = std::str::from_utf8(lines) else {
            return Ok(false);
        };
        Ok(match format {
            "obj" => text.lines().any(|line| {
                let mut words = line.split_ascii_whitespace();
                words.next() == Some("v")
                    && words
                        .by_ref()
                        .take(3)
                        .filter_map(|n| n.parse::<f64>().ok())
                        .filter(|n| n.is_finite())
                        .count()
                        == 3
            }),
            "mtl" => text.lines().any(|line| {
                let mut words = line.split_ascii_whitespace();
                words.next() == Some("newmtl") && words.next().is_some()
            }),
            _ => false,
        })
    }

    fn stl(&mut self) -> io::Result<bool> {
        if self.length >= 84 {
            let triangles = u64::from(le32(&self.bytes::<4>(80)?));
            if triangles > 0 && 84 + 50 * triangles == self.length {
                return Ok(true);
            }
        }
        let bytes = self.prefix()?;
        let prefix = complete_lines(&bytes, self.length);
        let Ok(text) = std::str::from_utf8(prefix) else {
            return Ok(false);
        };
        if text.split_ascii_whitespace().next() != Some("solid")
            || !text
                .lines()
                .any(|line| line.trim_start().starts_with("facet normal "))
        {
            return Ok(false);
        }
        let mut tail = vec![0; self.length.min(HEADER_BYTES_MAX as u64) as usize];
        self.at(self.length - tail.len() as u64, &mut tail)?;
        Ok(tail
            .trim_ascii_end()
            .rsplit(|&byte| byte == b'\n')
            .next()
            .is_some_and(|line| {
                line.split(|byte| byte.is_ascii_whitespace())
                    .find(|word| !word.is_empty())
                    == Some(b"endsolid")
            }))
    }

    fn npy(&mut self) -> io::Result<bool> {
        let magic = self.bytes::<8>(0)?;
        if &magic[..6] != b"\x93NUMPY" || magic[7] != 0 {
            return Ok(false);
        }
        let (start, size) = match magic[6] {
            1 => (10, usize::from(u16::from_le_bytes(self.bytes::<2>(8)?))),
            2 | 3 => (12, le32(&self.bytes::<4>(8)?) as usize),
            _ => return Ok(false),
        };
        if !(1..=HEADER_BYTES_MAX).contains(&size) {
            return Ok(false);
        }
        let mut header = vec![0; size];
        self.at(start, &mut header)?;
        let dictionary = header.trim_ascii();
        Ok(header.ends_with(b"\n")
            && dictionary.starts_with(b"{")
            && dictionary.ends_with(b"}")
            && [b"'descr'".as_slice(), b"'fortran_order'", b"'shape'"]
                .iter()
                .all(|key| {
                    dictionary
                        .windows(key.len())
                        .any(|candidate| candidate == *key)
                }))
    }

    fn json(&mut self, offset: u64, length: u64) -> io::Result<bool> {
        self.file.seek(SeekFrom::Start(offset))?;
        let source = JsonSource {
            inner: self.file.take(length),
            deadline: self.deadline,
            nesting: 0,
            quoted: false,
            escaped: false,
            utf8_tail: [0; 4],
            tail_len: 0,
        };
        match serde_json::from_reader::<_, IgnoredAny>(BufReader::new(source)) {
            Ok(_) => Ok(true),
            Err(error) if error.is_io() => Err(error.into()),
            Err(_) => Ok(false),
        }
    }
}

// serde_json can discard strings without buffering them, but IgnoredAny
// uses an internal stack for nesting. Limit that stack before forwarding bytes.
struct JsonSource<R> {
    inner: R,
    deadline: Instant,
    nesting: u8,
    quoted: bool,
    escaped: bool,
    utf8_tail: [u8; 4],
    tail_len: usize,
}

impl<R: Read> Read for JsonSource<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        check_time(self.deadline)?;
        let count = self.inner.read(output)?;
        self.check_utf8(&output[..count])?;
        for &byte in &output[..count] {
            if self.quoted {
                if self.escaped {
                    self.escaped = false;
                } else if byte == b'\\' {
                    self.escaped = true;
                } else if byte == b'"' {
                    self.quoted = false;
                }
            } else {
                match byte {
                    b'"' => self.quoted = true,
                    b'{' | b'[' if self.nesting == 128 => {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    b'{' | b'[' => self.nesting += 1,
                    b'}' | b']' => self.nesting = self.nesting.saturating_sub(1),
                    _ => {}
                }
            }
        }
        Ok(count)
    }
}

impl<R> JsonSource<R> {
    fn check_utf8(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        if self.tail_len != 0 {
            if bytes.is_empty() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            while let Some((&byte, rest)) = bytes.split_first() {
                bytes = rest;
                self.utf8_tail[self.tail_len] = byte;
                self.tail_len += 1;
                match std::str::from_utf8(&self.utf8_tail[..self.tail_len]) {
                    Ok(_) => {
                        self.tail_len = 0;
                        break;
                    }
                    Err(e) if e.error_len().is_none() => {}
                    Err(_) => return Err(io::ErrorKind::InvalidData.into()),
                }
            }
            if self.tail_len != 0 {
                return Ok(());
            }
        }
        match std::str::from_utf8(bytes) {
            Ok(_) => Ok(()),
            Err(e) if e.error_len().is_none() => {
                let tail = &bytes[e.valid_up_to()..];
                self.utf8_tail[..tail.len()].copy_from_slice(tail);
                self.tail_len = tail.len();
                Ok(())
            }
            Err(_) => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

fn check_time(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn complete_lines(bytes: &[u8], total: u64) -> &[u8] {
    if bytes.len() as u64 == total {
        bytes
    } else {
        bytes
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(&[], |i| &bytes[..=i])
    }
}

fn gif_palette_bytes(flags: u8) -> u64 {
    if flags & 0x80 == 0 {
        0
    } else {
        6 << (flags & 7)
    }
}

fn png_header_checksum(header: &[u8; 13]) -> u32 {
    !b"IHDR".iter().chain(header).fold(!0, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |value, _| {
            (value >> 1) ^ (0xedb8_8320 * (value & 1))
        })
    })
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
