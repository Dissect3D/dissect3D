//! Below-store adapter-platform vocabulary (FEAT-15, `CR-CAT-02`, `CR-JL-02`).
//!
//! Shared by the store (persisted validation findings) and the catalog,
//! admission and publication services above it, so none of them owns these
//! types. Depends only on `dissect3d-api` and the standard library.
use dissect3d_api::ValidationFinding;

/// Closed `support.tasks[].task_shape` enum (`C-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "controlled catalog declarations are composed in test support"
    )
)]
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

    #[cfg(any(test, feature = "test-support"))]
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

/// `adapter.entrypoint` for `managed_python` execution (`C-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdapterEntrypoint {
    pub(crate) module: String,
    pub(crate) class_name: String,
}

/// Closed tagged `x-output-policy.part_count` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "controlled catalog declarations are composed in test support"
    )
)]
pub(crate) enum PartCountRule {
    Exact(u32),
    Range { min: u32, max: u32 },
    ParameterRef(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "controlled catalog declarations are composed in test support"
    )
)]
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
    /// Test-only `--inject-manifest-required-feature` (`C-06`, `S-09`).
    #[cfg(feature = "test-support")]
    pub(crate) extra_required_features: Vec<String>,
}

/// Most findings one attempt records (`part-set-manifest.schema.json`).
pub(crate) const VALIDATION_FINDINGS_MAX: usize = 128;
/// The `validation_findings_json` column's `CHECK` bound (`CR-SM-02`).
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
