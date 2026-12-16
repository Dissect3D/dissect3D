//! Shared engine vocabulary below the store.
//!
//! Items here are used by both the store and the services above it, so neither
//! owns them. This module depends only on `dissect3d-api` and small leaf
//! dependencies; it must not import the store or any service module.
//! `submission::SubmissionError` and `inputs::policy` re-export their items;
//! publication callers import `domain::publication_policy` directly.

pub(crate) mod adapter_platform;
pub(crate) mod attempt_observation;
pub(crate) mod attempt_outcome;
pub(crate) mod conformance;
pub(crate) mod equivalence;
pub(crate) mod input_policy;
pub(crate) mod media;
pub(crate) mod operations;
pub(crate) mod preparation;
pub(crate) mod publication_policy;
pub(crate) mod qualification_observation;
pub(crate) mod resources;
mod submission_error;

pub(crate) use submission_error::SubmissionError;
