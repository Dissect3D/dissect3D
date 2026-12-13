//! Byte accounting for local submission inputs.

const MAX_INPUT_BYTES: u64 = 268_435_456;
const MAX_TOTAL_BYTES: u64 = 1_073_741_824;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SizeError {
    Overflow,
    OutOfBounds,
}

pub(super) fn checked_total(total: u64, length: u64) -> Result<u64, SizeError> {
    let total = total.checked_add(length).ok_or(SizeError::Overflow)?;
    if !(1..=MAX_INPUT_BYTES).contains(&length) || total > MAX_TOTAL_BYTES {
        return Err(SizeError::OutOfBounds);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::{SizeError, checked_total};

    #[test]
    fn accepts_one_byte_and_the_exact_per_input_limit() {
        assert_eq!(checked_total(0, 1), Ok(1));
        assert_eq!(checked_total(0, 268_435_456), Ok(268_435_456));
    }

    #[test]
    fn rejects_empty_and_oversized_inputs() {
        assert_eq!(checked_total(0, 0), Err(SizeError::OutOfBounds));
        assert_eq!(checked_total(0, 268_435_457), Err(SizeError::OutOfBounds));
    }

    #[test]
    fn enforces_the_inclusive_aggregate_limit() {
        assert_eq!(checked_total(1_073_741_823, 1), Ok(1_073_741_824));
        assert_eq!(checked_total(1_073_741_824, 1), Err(SizeError::OutOfBounds));
    }

    #[test]
    fn reports_overflow_before_checking_bounds() {
        assert_eq!(checked_total(u64::MAX, 1), Err(SizeError::Overflow));
        assert_eq!(checked_total(1, u64::MAX), Err(SizeError::Overflow));
    }
}
