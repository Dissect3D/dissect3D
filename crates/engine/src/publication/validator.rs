//! Validators receive only the closed capture and verified input snapshot.
//! Storage, cleanup and settlement stay with the publication service.
use super::{
    ClosedCandidate, PublicationError, ValidatedPublication, VerifiedInputSet,
    capture::{ClosedPartSetCandidate, VerifiedPartSetInputs},
    part_set::{PartSetValidationError, validate_part_set},
    validate_candidate,
};
use crate::{
    domain::{adapter_platform::PartSetPublishContext, publication_policy::PublicationLimitsMode},
    store::execution::DispatchRecord,
};
use std::time::Instant;

pub(crate) struct ValidationContext<'a> {
    pub(super) dispatch: &'a DispatchRecord,
    pub(super) part_set: Option<&'a PartSetPublishContext>,
    pub(super) deadline: Instant,
}

pub(crate) enum CapturedCandidate {
    Buffered(ClosedCandidate, VerifiedInputSet),
    Streaming(ClosedPartSetCandidate, VerifiedPartSetInputs),
}

pub(crate) trait OutputValidator: Sync {
    fn buffered_format(&self) -> Option<&'static str> {
        None
    }
    fn identity(&self) -> (&'static str, &'static str);
    fn accepts(&self, task: &str, schema: &str, policy: PublicationLimitsMode) -> bool;
    fn validate(
        &self,
        candidate: CapturedCandidate,
        context: &ValidationContext<'_>,
    ) -> Result<ValidatedPublication, PartSetValidationError>;
}

pub(crate) struct PartSet;
pub(crate) static PART_SET: PartSet = PartSet;

impl OutputValidator for PartSet {
    fn identity(&self) -> (&'static str, &'static str) {
        (
            dissect3d_api::PART_SET_VALIDATOR_ID,
            dissect3d_api::PART_SET_VALIDATOR_REVISION,
        )
    }
    fn accepts(&self, task: &str, schema: &str, policy: PublicationLimitsMode) -> bool {
        task.starts_with("dissect3d.part_set.")
            && task.ends_with("@1")
            && schema == "part-set-1.0"
            && policy == PublicationLimitsMode::PartSet10
    }
    fn validate(
        &self,
        candidate: CapturedCandidate,
        context: &ValidationContext<'_>,
    ) -> Result<ValidatedPublication, PartSetValidationError> {
        let CapturedCandidate::Streaming(closed, inputs) = candidate else {
            return Err(PublicationError::InvalidCandidate.into());
        };
        let policy = context.part_set.ok_or(PublicationError::InvalidCandidate)?;
        validate_part_set(context.dispatch, closed, inputs, policy, context.deadline)
            .map(|validated| ValidatedPublication::PartSet10(Box::new(validated)))
    }
}

pub(crate) struct MeshCopy;
pub(crate) static MESH_COPY: MeshCopy = MeshCopy;

impl OutputValidator for MeshCopy {
    fn buffered_format(&self) -> Option<&'static str> {
        Some("obj")
    }
    fn identity(&self) -> (&'static str, &'static str) {
        (super::OUTPUT_VALIDATOR_ID, super::OUTPUT_VALIDATOR_REVISION)
    }
    fn accepts(&self, task: &str, schema: &str, policy: PublicationLimitsMode) -> bool {
        task == "dissect3d.test.mesh-copy@1"
            && schema == dissect3d_api::RESULT_CONTRACT
            && policy == PublicationLimitsMode::Rp01
    }
    fn validate(
        &self,
        candidate: CapturedCandidate,
        context: &ValidationContext<'_>,
    ) -> Result<ValidatedPublication, PartSetValidationError> {
        let CapturedCandidate::Buffered(closed, inputs) = candidate else {
            return Err(PublicationError::InvalidCandidate.into());
        };
        Ok(ValidatedPublication::Buffered(Box::new(
            validate_candidate(context.dispatch, &closed, &inputs)?,
        )))
    }
}

pub(crate) struct WholeMesh;
pub(crate) static WHOLE_MESH: WholeMesh = WholeMesh;

impl OutputValidator for WholeMesh {
    fn identity(&self) -> (&'static str, &'static str) {
        super::CopyProfile::WholeMesh.validator()
    }

    fn accepts(&self, task: &str, schema: &str, policy: PublicationLimitsMode) -> bool {
        task == "dissect3d.mesh.glb-copy@1"
            && schema == dissect3d_api::WHOLE_MESH_SCHEMA
            && policy == PublicationLimitsMode::Rp01
    }

    fn validate(
        &self,
        candidate: CapturedCandidate,
        context: &ValidationContext<'_>,
    ) -> Result<ValidatedPublication, PartSetValidationError> {
        let CapturedCandidate::Buffered(closed, inputs) = candidate else {
            return Err(PublicationError::InvalidCandidate.into());
        };
        let deadline = context
            .deadline
            .min(Instant::now() + super::VALIDATION_BUDGET);
        Ok(ValidatedPublication::Buffered(Box::new(
            super::validate_copy(
                context.dispatch,
                &closed,
                &inputs,
                deadline,
                super::CopyProfile::WholeMesh,
            )?,
        )))
    }
}
