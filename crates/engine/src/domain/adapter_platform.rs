//! Shared types for adapter declarations and output validation.
//!
//! Shared by the store (persisted validation findings) and the catalog,
//! admission and publication services above it, so none of them owns these
//! types.
use dissect3d_api::{SelectionSnapshot, SubmittedTask, ValidationFinding};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;

pub(crate) const LEGACY_RESOLUTION_BYTES_MAX: usize = 65_536;
pub(crate) const EFFECTIVE_PARAMETERS_BYTES_MAX: usize = 65_536;

use super::publication_policy::CandidatePolicy;

#[derive(Clone, Copy)]
pub(crate) struct HostCapabilities {
    pub(crate) resolution_bytes: usize,
    pub(crate) candidate_limit_field: bool,
}

/// Reviewed six-file closure identities. A worker report cannot grant capabilities.
pub(crate) fn host_capabilities(digest: &str) -> HostCapabilities {
    match digest {
        "d112561950ed417d730657dece502582a3ca6962c4c84b5d56e1e84b92cb88b5" => HostCapabilities {
            resolution_bytes: 1_048_576,
            candidate_limit_field: true,
        },
        "66f53048115a57e62a7c58ace1e59b0927f5043a272da85775a71d803b05f2f2" => HostCapabilities {
            resolution_bytes: 1_048_576,
            candidate_limit_field: false,
        },
        _ => HostCapabilities {
            resolution_bytes: LEGACY_RESOLUTION_BYTES_MAX,
            candidate_limit_field: false,
        },
    }
}

pub(crate) fn resolution_byte_ceiling_for_host_digest(digest: &str) -> usize {
    host_capabilities(digest).resolution_bytes
}

/// Serialize the exact handle document, retaining the existing key order.
/// The digest must come from bytes verified against sealed inventory.
pub(crate) fn bounded_prepared_resolution(
    selection: &SelectionSnapshot,
    task_shape: impl AsRef<str>,
    declared_cpu_fallbacks: &[String],
    asset_files: &BTreeMap<String, Vec<PathBuf>>,
    verified_host_digest: &str,
    policy: CandidatePolicy,
) -> Result<Vec<u8>, ()> {
    serialize_prepared_resolution(
        selection,
        task_shape,
        declared_cpu_fallbacks,
        asset_files,
        verified_host_digest,
        policy,
    )
    .map_err(|_| ())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolutionError {
    TooLarge,
    Encoding,
    UnsupportedPolicy,
}

pub(crate) fn serialize_prepared_resolution(
    selection: &SelectionSnapshot,
    task_shape: impl AsRef<str>,
    declared_cpu_fallbacks: &[String],
    asset_files: &BTreeMap<String, Vec<PathBuf>>,
    verified_host_digest: &str,
    policy: CandidatePolicy,
) -> Result<Vec<u8>, ResolutionError> {
    #[derive(serde::Serialize)]
    struct PreparedResolution<'a> {
        asset_files: &'a BTreeMap<String, Vec<PathBuf>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        candidate_file_limit: Option<std::num::NonZeroU16>,
        declared_cpu_fallbacks: &'a [String],
        resolution_version: &'static str,
        runtime_ref: &'a str,
        support_ref: &'a str,
        task: &'a SubmittedTask,
        task_shape: &'a str,
        variant: &'a str,
    }

    let capabilities = host_capabilities(verified_host_digest);
    if !capabilities.candidate_limit_field && policy.artifact_limit.get() > 64 {
        return Err(ResolutionError::UnsupportedPolicy);
    }
    let mut writer = ResolutionWriter {
        bytes: Vec::new(),
        ceiling: capabilities.resolution_bytes,
    };
    serde_json::to_writer(
        &mut writer,
        &PreparedResolution {
            asset_files,
            candidate_file_limit: capabilities
                .candidate_limit_field
                .then_some(policy.artifact_limit),
            declared_cpu_fallbacks,
            resolution_version: "ap-prepared-1.0",
            runtime_ref: &selection.runtime_ref,
            support_ref: &selection.support_ref,
            task: &selection.task,
            task_shape: task_shape.as_ref(),
            variant: &selection.variant,
        },
    )
    .map_err(|error| {
        if error.is_io() {
            // ResolutionWriter only returns I/O errors on overflow.
            ResolutionError::TooLarge
        } else {
            ResolutionError::Encoding
        }
    })?;
    Ok(writer.bytes)
}

struct ResolutionWriter {
    bytes: Vec<u8>,
    ceiling: usize,
}

impl Write for ResolutionWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.ceiling - self.bytes.len() {
            return Err(io::Error::other("prepared resolution is too large"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The shared Python host evaluates PEP 604 union annotations at import time.
pub(crate) fn supports_host_python(version: &str) -> bool {
    let mut parts = version.split('.');
    parts.next() == Some("3")
        && parts
            .next()
            .and_then(|minor| minor.parse::<u16>().ok())
            .is_some_and(|minor| minor >= 10)
}

/// The four wire shapes understood by the part-set geometry validator only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TaskShape {
    ImagePartCount,
    ImagePartMask,
    MeshPartSegmentation,
    MeshPartCompletion,
}

impl TaskShape {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ImagePartCount => "image_part_count",
            Self::ImagePartMask => "image_part_mask",
            Self::MeshPartSegmentation => "mesh_part_segmentation",
            Self::MeshPartCompletion => "mesh_part_completion",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "image_part_count" => Self::ImagePartCount,
            "image_part_mask" => Self::ImagePartMask,
            "mesh_part_segmentation" => Self::MeshPartSegmentation,
            "mesh_part_completion" => Self::MeshPartCompletion,
            _ => return None,
        })
    }
}

impl AsRef<str> for TaskShape {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// `adapter.entrypoint` for `managed_python` execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdapterEntrypoint {
    pub(crate) module: String,
    pub(crate) class_name: String,
}

/// Closed tagged `x-output-policy.part_count` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PartCountRule {
    Exact(u32),
    Range { min: u32, max: u32 },
    ParameterRef(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SegmentationFaceRefs {
    Forbidden,
    Optional,
    Required,
}

/// A part-set output's declared `x-output-policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartSetOutputPolicy {
    pub(crate) mandatory: bool,
    pub(crate) partial_allowed: bool,
    pub(crate) formats: Vec<String>,
    pub(crate) part_count: PartCountRule,
    pub(crate) segmentation_face_refs: SegmentationFaceRefs,
    pub(crate) require_unassigned_faces_list: bool,
    pub(crate) require_non_degenerate_geometry: bool,
    pub(crate) max_parts: u32,
}

/// Facts `dissect3d.part_set.validator@1` needs from the resolved support,
/// threaded on the attempt so publication never reads the catalog itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartSetPublishContext {
    pub(crate) task_shape: TaskShape,
    pub(crate) output_policy: PartSetOutputPolicy,
    pub(crate) declared_cpu_fallbacks: Vec<String>,
    pub(crate) intentional_modifications: Vec<String>,
    pub(crate) conformance_kit_version: Option<String>,
    /// Test-only `--inject-manifest-required-feature`.
    #[cfg(feature = "test-support")]
    pub(crate) extra_required_features: Vec<String>,
}

/// Most findings one attempt records (`part-set-manifest.schema.json`).
pub(crate) const VALIDATION_FINDINGS_MAX: usize = 128;
/// The `validation_findings_json` column's `CHECK` bound.
pub(crate) const VALIDATION_FINDINGS_JSON_BYTES_MAX: usize = 32_768;

/// Findings that do not fit the bounded, closed finding shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvalidFindings;

/// Bounded part-set validation findings carried on a finalization and
/// persisted as `validation_findings_json` (`NULL` when empty).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ValidationFindings(Vec<ValidationFinding>);

impl ValidationFindings {
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn from_invalid_test_input(findings: Vec<ValidationFinding>) -> Self {
        Self(findings)
    }

    pub(crate) fn new(findings: Vec<ValidationFinding>) -> Result<Self, InvalidFindings> {
        let findings = Self(findings);
        findings.to_json_opt()?;
        Ok(findings)
    }

    pub(crate) fn into_vec(self) -> Vec<ValidationFinding> {
        self.0
    }

    /// Canonical stored form: `None` for no findings, otherwise bounded JSON.
    pub(crate) fn to_json_opt(&self) -> Result<Option<String>, InvalidFindings> {
        if self.0.is_empty() {
            return Ok(None);
        }
        if self.0.len() > VALIDATION_FINDINGS_MAX
            || !dissect3d_api::validation_findings_valid(&self.0)
        {
            return Err(InvalidFindings);
        }
        let json = serde_json::to_string(&self.0).map_err(|_| InvalidFindings)?;
        if json.len() > VALIDATION_FINDINGS_JSON_BYTES_MAX {
            return Err(InvalidFindings);
        }
        Ok(Some(json))
    }

    /// Decode a stored column; a corrupt value fails closed.
    pub(crate) fn from_json_opt(json: Option<&str>) -> Result<Self, InvalidFindings> {
        let Some(json) = json else {
            return Ok(Self::default());
        };
        if json.len() > VALIDATION_FINDINGS_JSON_BYTES_MAX {
            return Err(InvalidFindings);
        }
        let findings: Vec<ValidationFinding> = dissect3d_api::decode_submission_json(
            json.as_bytes(),
            VALIDATION_FINDINGS_JSON_BYTES_MAX,
        )
        .map_err(|_| InvalidFindings)?;
        if findings.is_empty() {
            return Err(InvalidFindings);
        }
        Self::new(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(code: &str) -> ValidationFinding {
        ValidationFinding {
            severity: "error".to_owned(),
            code: code.to_owned(),
            component_id: Some("part_0".to_owned()),
            part_index: Some(0),
        }
    }

    #[test]
    fn task_shapes_round_trip_the_closed_enum() {
        for shape in dissect3d_api::SUPPORTED_TASK_SHAPES {
            assert_eq!(TaskShape::parse(shape).map(TaskShape::as_str), Some(shape));
        }
        assert_eq!(TaskShape::parse("video_4d"), None);
    }

    #[test]
    fn findings_store_as_null_or_bounded_json() {
        assert_eq!(ValidationFindings::default().to_json_opt(), Ok(None));
        assert_eq!(
            ValidationFindings::from_json_opt(None),
            Ok(ValidationFindings::default())
        );
        let findings = ValidationFindings::new(vec![finding("degenerate_geometry")]).unwrap();
        let json = findings.to_json_opt().unwrap().unwrap();
        assert_eq!(
            ValidationFindings::from_json_opt(Some(&json)).unwrap(),
            findings
        );
        assert_eq!(findings.clone().into_vec().len(), 1);
        assert_eq!(
            ValidationFindings::new(vec![finding("x"); VALIDATION_FINDINGS_MAX + 1]),
            Err(InvalidFindings)
        );
        let mut bad = finding("x");
        bad.severity = "fatal".to_owned();
        assert_eq!(ValidationFindings::new(vec![bad]), Err(InvalidFindings));
        // 128 maximal findings exceed the 32 KiB column bound.
        let long = ValidationFinding {
            severity: "warning".to_owned(),
            code: "c".repeat(128),
            component_id: Some("p".repeat(64)),
            part_index: Some(63),
        };
        assert_eq!(
            ValidationFindings::new(vec![long; VALIDATION_FINDINGS_MAX]),
            Err(InvalidFindings)
        );
        for corrupt in ["[]", "{", "[{\"severity\":\"error\"}]"] {
            assert_eq!(
                ValidationFindings::from_json_opt(Some(corrupt)),
                Err(InvalidFindings)
            );
        }
    }
}
