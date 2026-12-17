//! Engine-owned bounded admission, equivalence and durable submission orchestration.

pub(crate) use crate::queued_admission::admission;
#[cfg(all(test, feature = "test-support"))]
mod cli_fault_tests;
#[cfg(all(test, feature = "test-support"))]
mod crash_tests;
pub(crate) mod media;
pub(crate) mod obj;
#[cfg(all(test, feature = "test-support"))]
mod process_harness;
pub(crate) mod service;
#[cfg(test)]
pub(crate) mod test_support;

pub(crate) use crate::domain::SubmissionError;

#[cfg(all(test, feature = "test-support"))]
mod execution_submission_tests;
