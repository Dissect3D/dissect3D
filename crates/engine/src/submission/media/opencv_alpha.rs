//! Alpha classification for the pinned OpenCV 4.11 INTER_AREA PNG path.
//! The engine evaluates only alpha. It does not run the image-conditioning
//! pipeline or depend on the adapter's native libraries.

use super::{MediaError, check_deadline};
use std::time::Instant;

const EDGE_CAP: usize = 2000;

pub(super) fn valid(
    alpha: &[u16],
    width: usize,
    height: usize,
    max: u16,
    deadline: Instant,
) -> Result<bool, MediaError> {
    let longest = width.max(height);
    let scale = EDGE_CAP as f64 / longest as f64;
    let (cols, rows) = if longest > EDGE_CAP {
        // Match the integer extents passed by PartCrafter, including the
        // rounding of the floating-point extent before truncation.
        (
            (width as f64 * scale) as usize,
            (height as f64 * scale) as usize,
        )
    } else {
        (width, height)
    };
    if cols == 0 || rows == 0 {
        return Ok(false);
    }

    let mut histogram = Extremes::default();
    let normalization = u32::from(max) / 255;
    let mut count = |sample| histogram.count(sample / normalization);
    if cols == width && rows == height {
        for row in alpha.chunks_exact(width) {
            check_deadline(deadline)?;
            row.iter().for_each(|&sample| count(u32::from(sample)));
        }
    } else if width.is_multiple_of(cols) && height.is_multiple_of(rows) {
        integer_area(
            alpha,
            width,
            cols,
            width / cols,
            height / rows,
            deadline,
            count,
        )?;
    } else {
        fractional_area(alpha, width, height, cols, rows, deadline, count)?;
    }
    let minimum = (cols * rows).div_ceil(100);
    Ok(histogram.dark >= minimum && histogram.light >= minimum)
}

#[derive(Default)]
struct Extremes {
    dark: usize,
    light: usize,
}

impl Extremes {
    fn count(&mut self, sample: u32) {
        self.dark += usize::from(sample < 13);
        self.light += usize::from(sample >= 244);
    }
}

fn integer_area(
    alpha: &[u16],
    width: usize,
    cols: usize,
    block_width: usize,
    block_height: usize,
    deadline: Instant,
    mut count: impl FnMut(u32),
) -> Result<(), MediaError> {
    let reciprocal = 1.0f32 / (block_width * block_height) as f32;
    let two_by_two = block_width == 2 && block_height == 2;
    for block_row in alpha.chunks_exact(block_height * width) {
        check_deadline(deadline)?;
        for x in 0..cols {
            let start = x * block_width;
            let sum: u32 = block_row
                .chunks_exact(width)
                .flat_map(|row| row[start..start + block_width].iter().copied())
                .map(u32::from)
                .sum();
            let sample = if two_by_two {
                // OpenCV's four-channel 2x fast path rounds half upwards.
                (sum + 2) / 4
            } else {
                (sum as f32 * reciprocal).round_ties_even() as u32
            };
            count(sample);
        }
    }
    Ok(())
}

// OpenCV builds separate f32 overlap weights from each f64 source interval.
// Its generic area kernel ignores edge overlaps of 0.001 source pixels or less.
fn overlaps(source: usize, destination: usize) -> Vec<Vec<(usize, f32)>> {
    let scale = 1.0 / (destination as f64 / source as f64);
    (0..destination)
        .map(|position| {
            let left = position as f64 * scale;
            let right = left + scale;
            let width = scale.min(source as f64 - left);
            let first = left.floor() as usize;
            let end = (right.ceil() as usize).min(source);
            (first..end)
                .filter_map(|pixel| {
                    let overlap = right.min((pixel + 1) as f64) - left.max(pixel as f64);
                    (overlap > 0.001).then_some((pixel, (overlap / width) as f32))
                })
                .collect()
        })
        .collect()
}

fn fractional_area(
    alpha: &[u16],
    width: usize,
    height: usize,
    cols: usize,
    rows: usize,
    deadline: Instant,
    mut count: impl FnMut(u32),
) -> Result<(), MediaError> {
    let x_weights = overlaps(width, cols);
    let y_weights = overlaps(height, rows);
    // Use the same separable accumulation order as the native area kernel.
    let mut sums = vec![0f32; cols];
    for y_row in y_weights {
        check_deadline(deadline)?;
        sums.fill(0.0);
        for (y, vertical) in y_row {
            let row = &alpha[y * width..][..width];
            for (sum, x_column) in sums.iter_mut().zip(&x_weights) {
                let horizontal = x_column
                    .iter()
                    .map(|&(x, weight)| f32::from(row[x]) * weight)
                    .sum::<f32>();
                *sum += horizontal * vertical;
            }
        }
        sums.iter()
            .for_each(|sample| count(sample.round_ties_even() as u32));
    }
    Ok(())
}
