//! Read-only admission facts retaining the issuer's input pins.

use crate::domain::equivalence::{CanonicalSubmission, VerifiedInputMap};
use dissect3d_api::ResolvedJob;
use std::collections::BTreeSet;

pub(crate) struct VerifiedCandidate<Pins> {
    facts: AdmissionFacts,
    validated_input_ids: BTreeSet<String>,
    _pinned_inputs: Pins,
}

pub(crate) struct AdmissionFacts {
    pub(crate) installed_catalog_revision: Option<String>,
    pub(crate) canonical: CanonicalSubmission,
    pub(crate) resolved: ResolvedJob,
    pub(crate) original_inputs: VerifiedInputMap,
    pub(crate) request_bytes: usize,
    pub(crate) binding_bytes: usize,
    pub(crate) metadata_bytes: usize,
    pub(crate) response_bytes: usize,
}

impl<Pins> VerifiedCandidate<Pins> {
    pub(super) fn new(
        facts: AdmissionFacts,
        validated_input_ids: BTreeSet<String>,
        pinned_inputs: Pins,
    ) -> Self {
        Self {
            facts,
            validated_input_ids,
            _pinned_inputs: pinned_inputs,
        }
    }

    pub(crate) fn facts(&self) -> &AdmissionFacts {
        &self.facts
    }

    pub(crate) fn has_complete_input_validation(&self) -> bool {
        self.validated_input_ids
            .iter()
            .eq(self.facts.original_inputs.keys())
    }
}
