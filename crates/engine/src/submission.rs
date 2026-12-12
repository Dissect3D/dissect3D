//! Engine-owned bounded admission, equivalence and durable submission orchestration.

pub(crate) mod admission;
#[cfg(all(test, feature = "test-support"))]
mod cli_fault_tests;
mod constraints;
#[cfg(all(test, feature = "test-support"))]
mod crash_tests;
pub(crate) mod equivalence;
pub(crate) mod media;
pub(crate) mod obj;
#[cfg(all(test, feature = "test-support"))]
mod process_harness;
pub(crate) mod service;
#[cfg(test)]
pub(crate) mod test_support;

mod schema;

pub(crate) use crate::domain::SubmissionError;

impl From<crate::CoreError> for SubmissionError {
    fn from(error: crate::CoreError) -> Self {
        use dissect3d_api::ErrorCode;
        match error {
            crate::CoreError::Unauthorized => ErrorCode::Unauthorized.into(),
            crate::CoreError::NotFound => ErrorCode::InputUnavailable.into(),
            crate::CoreError::Busy => ErrorCode::Busy.into(),
            crate::CoreError::CapacityExceeded(limit) => Self {
                code: ErrorCode::CapacityExceeded,
                limit: Some(limit),
            },
            _ => ErrorCode::StoreUnavailable.into(),
        }
    }
}

#[cfg(all(test, feature = "test-support"))]
mod execution_submission_tests;
