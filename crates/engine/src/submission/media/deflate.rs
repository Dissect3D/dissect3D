//! RFC 1950/1951 decoding limited to a caller-computed PNG scanline size.

use super::{MediaError, check_deadline};
use std::time::Instant;

pub(super) fn inflate(
    zlib: &[u8],
    expected: usize,
    deadline: Instant,
) -> Result<Vec<u8>, MediaError> {
    let (&cmf, header) = zlib.split_first().ok_or(MediaError::Invalid)?;
    let (&flg, data) = header.split_first().ok_or(MediaError::Invalid)?;
    if cmf & 15 != 8
        || cmf >> 4 > 7
        || flg & 32 != 0
        || u16::from_be_bytes([cmf, flg]) % 31 != 0
        || data.len() < 5
    {
        return Err(MediaError::Invalid);
    }
    let window = 1usize << ((cmf >> 4) + 8);
    let (stream, adler) = data.split_at(data.len() - 4);
    let mut bits = Bits {
        data: stream,
        pos: 0,
    };
    let mut output = Vec::new();
    output
        .try_reserve_exact(expected)
        .map_err(|_| MediaError::Invalid)?;
    loop {
        check_deadline(deadline)?;
        let last = bits.take(1)? != 0;
        match bits.take(2)? {
            0 => stored(&mut bits, &mut output, expected)?,
            1 => {
                let mut sizes = [8; 288];
                sizes[144..256].fill(9);
                sizes[256..280].fill(7);
                let lit = Huffman::new(&sizes, false)?;
                let dist = Huffman::new(&[5; 32], false)?;
                compressed(
                    &mut bits,
                    &lit,
                    &dist,
                    &mut output,
                    expected,
                    window,
                    deadline,
                )?;
            }
            2 => {
                let (lit, dist) = dynamic(&mut bits)?;
                compressed(
                    &mut bits,
                    &lit,
                    &dist,
                    &mut output,
                    expected,
                    window,
                    deadline,
                )?;
            }
            _ => return Err(MediaError::Invalid),
        }
        if last {
            break;
        }
    }
    if bits.pos.div_ceil(8) != stream.len() || output.len() != expected {
        return Err(MediaError::Invalid);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for batch in output.chunks(5_552) {
        check_deadline(deadline)?;
        for &byte in batch {
            a += u32::from(byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    if ((b << 16) | a).to_be_bytes() != adler {
        return Err(MediaError::Invalid);
    }
    Ok(output)
}

fn stored(bits: &mut Bits<'_>, output: &mut Vec<u8>, maximum: usize) -> Result<(), MediaError> {
    bits.pos = bits.pos.div_ceil(8) * 8;
    let len = bits.take(16)?;
    if bits.take(16)? != !len || output.len() + usize::from(len) > maximum {
        return Err(MediaError::Invalid);
    }
    let begin = bits.pos / 8;
    let end = begin + usize::from(len);
    output.extend_from_slice(bits.data.get(begin..end).ok_or(MediaError::Invalid)?);
    bits.pos = end * 8;
    Ok(())
}

fn dynamic(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman), MediaError> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let lit_count = 257 + usize::from(bits.take(5)?);
    let dist_count = 1 + usize::from(bits.take(5)?);
    let code_count = 4 + usize::from(bits.take(4)?);
    if lit_count > 286 {
        return Err(MediaError::Invalid);
    }
    let mut sizes = [0u8; 19];
    for &symbol in &ORDER[..code_count] {
        sizes[symbol] = bits.take(3)? as u8;
    }
    let huffman = Huffman::new(&sizes, false)?;
    let mut lengths = Vec::with_capacity(lit_count + dist_count);
    while lengths.len() < lit_count + dist_count {
        let (length, count) = match huffman.decode(bits)? {
            literal @ 0..=15 => (literal as u8, 1),
            16 => (
                *lengths.last().ok_or(MediaError::Invalid)?,
                3 + usize::from(bits.take(2)?),
            ),
            17 => (0, 3 + usize::from(bits.take(3)?)),
            18 => (0, 11 + usize::from(bits.take(7)?)),
            _ => return Err(MediaError::Invalid),
        };
        let end = lengths.len() + count;
        if end > lit_count + dist_count {
            return Err(MediaError::Invalid);
        }
        lengths.resize(end, length);
    }
    if lengths[256] == 0 {
        return Err(MediaError::Invalid);
    }
    let (lit, dist) = lengths.split_at(lit_count);
    Ok((Huffman::new(lit, true)?, Huffman::new(dist, true)?))
}

fn compressed(
    bits: &mut Bits<'_>,
    lit: &Huffman,
    dist: &Huffman,
    output: &mut Vec<u8>,
    maximum: usize,
    window: usize,
    deadline: Instant,
) -> Result<(), MediaError> {
    const LENGTH_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    let mut terms = 0u32;
    loop {
        if terms.is_multiple_of(1024) {
            check_deadline(deadline)?;
        }
        terms += 1;
        match lit.decode(bits)? {
            byte @ 0..=255 if output.len() < maximum => output.push(byte as u8),
            256 => return Ok(()),
            length @ 257..=285 => {
                let i = usize::from(length - 257);
                let extra = if i == 28 {
                    0
                } else {
                    (i / 4).saturating_sub(1) as u8
                };
                let length = usize::from(LENGTH_BASE[i] + bits.take(extra)?);
                let distance = usize::from(dist.decode(bits)?);
                let base = *DIST_BASE.get(distance).ok_or(MediaError::Invalid)?;
                let extra = (distance / 2).saturating_sub(1) as u8;
                let distance = usize::from(base + bits.take(extra)?);
                if distance > window || distance > output.len() || output.len() + length > maximum {
                    return Err(MediaError::Invalid);
                }
                for _ in 0..length {
                    output.push(output[output.len() - distance]);
                }
            }
            _ => return Err(MediaError::Invalid),
        }
    }
}

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Bits<'_> {
    fn peek(&self) -> u32 {
        let offset = self.pos / 8;
        let mut word = [0; 4];
        let available = self.data.len().saturating_sub(offset).min(3);
        if available != 0 {
            word[..available].copy_from_slice(&self.data[offset..offset + available]);
        }
        u32::from_le_bytes(word) >> (self.pos % 8)
    }

    fn take(&mut self, width: u8) -> Result<u16, MediaError> {
        let end = self.pos + usize::from(width);
        if end > self.data.len() * 8 {
            return Err(MediaError::Invalid);
        }
        let value = self.peek() & ((1 << width) - 1);
        self.pos = end;
        Ok(value as u16)
    }
}

struct Huffman {
    table: Vec<(u16, u8)>,
    width: u8,
}

impl Huffman {
    fn new(sizes: &[u8], allow_empty_or_single: bool) -> Result<Self, MediaError> {
        let mut counts = [0i32; 16];
        for &size in sizes.iter().filter(|&&n| n != 0) {
            counts[usize::from(size)] += 1;
        }
        let width = sizes.iter().copied().max().unwrap_or(0);
        let mut slots = 1;
        for &count in &counts[1..=usize::from(width)] {
            slots = slots * 2 - count;
            if slots < 0 {
                return Err(MediaError::Invalid);
            }
        }
        if slots != 0 && !(allow_empty_or_single && width <= 1) {
            return Err(MediaError::Invalid);
        }
        let mut next = [0u16; 16];
        for size in 1..=usize::from(width) {
            next[size] = (next[size - 1] + counts[size - 1] as u16) << 1;
        }
        let mut table = vec![(0, 0); 1 << width];
        for (symbol, &size) in sizes.iter().enumerate().filter(|(_, n)| **n != 0) {
            let code = &mut next[usize::from(size)];
            let prefix = usize::from(code.reverse_bits() >> (16 - size));
            *code += 1;
            for i in (prefix..table.len()).step_by(1 << size) {
                table[i] = (symbol as u16, size);
            }
        }
        Ok(Self { table, width })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, MediaError> {
        let mask = (1 << self.width) - 1;
        let (value, size) = self.table[(bits.peek() & mask) as usize];
        let end = bits.pos + usize::from(size);
        if size == 0 || end > bits.data.len() * 8 {
            return Err(MediaError::Invalid);
        }
        bits.pos = end;
        Ok(value)
    }
}
