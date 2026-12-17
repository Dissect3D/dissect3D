//! Strict wire shape for the untrusted worker description.

use super::{PartFiles, PartSetPublishContext, ValidationResult, finding};
use dissect3d_api::{
    DeclarationValue, PartSetAppearance, PartSetCoordinates, PartSetMaterialSlot, PartSetMaterials,
    PartSetProvenance, ResolvedJob, SubmissionValue,
};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Description {
    pub(super) description_version: String,
    pub(super) task_shape: String,
    pub(super) parts: Vec<DescriptionPart>,
    #[serde(default)]
    pub(super) auxiliary_files: Vec<AuxiliaryFile>,
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) unassigned_input_faces: Option<Vec<u64>>,
    #[serde(default, deserialize_with = "optional_present")]
    pub(super) segmentation_target_filename: Option<Option<String>>,
    #[serde(default, deserialize_with = "optional_present")]
    pub(super) normalization_transform: Option<Option<[DeclarationValue; 16]>>,
    #[serde(default, deserialize_with = "optional_present")]
    pub(super) inverse_normalization_transform: Option<Option<[DeclarationValue; 16]>>,
    pub(super) coordinates: DescriptionCoordinates,
    pub(super) materials: DescriptionMaterials,
    pub(super) provenance_notes: ProvenanceNotes,
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) task_extensions: Option<BTreeMap<String, DeclarationValue>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DescriptionPart {
    pub(super) component_id: String,
    pub(super) part_index: u32,
    #[serde(deserialize_with = "nullable")]
    pub(super) filename: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub(super) format: Option<String>,
    pub(super) role: String,
    pub(super) status: String,
    #[serde(deserialize_with = "nullable")]
    pub(super) failure_reason: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub(super) parent_id: Option<String>,
    pub(super) local_transform: [DeclarationValue; 16],
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) bounds_aabb: Option<[DeclarationValue; 6]>,
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) appearance: Option<PartSetAppearance>,
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) source_face_indices: Option<Vec<u64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DescriptionCoordinates {
    pub(super) axes: String,
    pub(super) handedness: String,
    pub(super) units: String,
    pub(super) scale_assumption: String,
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) space: Option<String>,
}

impl DescriptionCoordinates {
    pub(super) fn into_manifest(self) -> PartSetCoordinates {
        PartSetCoordinates {
            axes: self.axes,
            handedness: self.handedness,
            units: self.units,
            scale_assumption: self.scale_assumption,
            space: self.space,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AuxiliaryFile {
    pub(super) filename: String,
    pub(super) role: String,
    pub(super) format: String,
    pub(super) mandatory: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DescriptionMaterials {
    pub(super) status: String,
    pub(super) filenames: Vec<String>,
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) slots: Option<Vec<DescriptionSlot>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DescriptionSlot {
    pub(super) slot: String,
    #[serde(deserialize_with = "nullable")]
    pub(super) filename: Option<String>,
}

impl DescriptionMaterials {
    pub(super) fn resolve(self, files: &PartFiles) -> ValidationResult<PartSetMaterials> {
        let artifact_ids = self
            .filenames
            .iter()
            .map(|name| files.artifact_id(name))
            .collect::<Result<_, _>>()?;
        let slots = self
            .slots
            .map(|slots| {
                slots
                    .into_iter()
                    .map(|slot| {
                        Ok(PartSetMaterialSlot {
                            slot: slot.slot,
                            artifact_id: slot
                                .filename
                                .as_deref()
                                .map(|name| files.artifact_id(name))
                                .transpose()?,
                        })
                    })
                    .collect::<ValidationResult<Vec<_>>>()
            })
            .transpose()?;
        Ok(PartSetMaterials {
            status: self.status,
            artifact_ids,
            slots,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProvenanceNotes {
    #[serde(deserialize_with = "nullable")]
    pub(super) preprocessing_path: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub(super) effective_seed: Option<SubmissionValue>,
    #[serde(default, deserialize_with = "optional_non_null")]
    pub(super) pipeline_stages: Option<Vec<String>>,
    pub(super) declared_cpu_fallbacks: Vec<String>,
    pub(super) transformations: Vec<String>,
    pub(super) reproducibility_limits: Vec<String>,
}

impl ProvenanceNotes {
    pub(super) fn resolve(
        self,
        resolved: ResolvedJob,
        ctx: &PartSetPublishContext,
    ) -> ValidationResult<PartSetProvenance> {
        if self.declared_cpu_fallbacks.len() > 64
            || self
                .declared_cpu_fallbacks
                .iter()
                .any(|op| !ctx.declared_cpu_fallbacks.contains(op))
        {
            return Err(finding("undeclared_fallback_in_provenance", None, None));
        }
        Ok(PartSetProvenance {
            input_identities: resolved.inputs.values().flatten().cloned().collect(),
            resolved,
            effective_seed: self.effective_seed,
            preprocessing_path: self.preprocessing_path,
            pipeline_stages: self.pipeline_stages,
            declared_cpu_fallbacks: ctx.declared_cpu_fallbacks.clone(),
            intentional_modifications: ctx.intentional_modifications.clone(),
            conformance_kit_version: ctx.conformance_kit_version.clone(),
            transformations: self.transformations,
            reproducibility_limits: self.reproducibility_limits,
        })
    }
}

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

fn optional_present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    nullable(d).map(Some)
}

fn optional_non_null<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[cfg(test)]
#[path = "fallback_policy_tests.rs"]
mod fallback_policy_tests;
