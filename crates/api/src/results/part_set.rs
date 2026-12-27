//! Closed `result_publication.part-set-1.0` manifest interpretation
//! (`part-set-manifest.schema.json`). The `rp-0.1` records in the
//! parent module stay untouched; the two closed shapes never share a struct.
use super::{
    WHOLE_MESH_FEATURE, bounded, id, invalid, required_nullable, same_shape,
    validate_result_filename,
};
use crate::{
    ContentDigest, DeclarationValue, InputIdentity, JobId, MANIFEST_BYTES_MAX, RESULT_FEATURE,
    ResolvedJob, ResultManifest, SubmissionDecodeError, SubmissionValue,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::capabilities::PART_SET_MANIFEST_FEATURE;

pub const PART_SET_VALIDATOR_ID: &str = "dissect3d.part_set.validator";
pub const PART_SET_VALIDATOR_REVISION: &str = "1";
pub const PART_SET_POLICY: &str = "part-set-declaration-v1";
/// Per-file size limit for a published part-set artifact.
pub const PART_SET_ARTIFACT_BYTES_MAX: u64 = 268_435_456;
/// The `rp-0.1` mesh-copy artifact ceiling, kept for client download limits.
pub const RP01_ARTIFACT_BYTES_MAX: u64 = 1_048_576;

const FILES_MAX: usize = 64;
const COMPONENTS_MAX: usize = 64;
const PART_INDEX_MAX: u32 = 63;
const FACE_INDICES_MAX: usize = 1_000_000;
const FINDINGS_MAX: usize = 128;
const FILE_ROLES: [&str; 13] = [
    "part_mesh",
    "assembled_mesh",
    "primary_mesh",
    "textured_mesh",
    "segmented_mesh",
    "segmentation_map",
    "bounding_boxes",
    "point_cloud",
    "splat_cloud",
    "material_map",
    "exploded_view",
    "preview",
    "mesh",
];
const FILE_FORMATS: [&str; 10] = [
    "obj", "glb", "ply", "stl", "png", "webp", "gif", "mtl", "json", "npy",
];
const FIDELITIES: [&str; 7] = [
    "generated_part",
    "segmented_part",
    "completed_part",
    "assembled_scene",
    "textured_mesh",
    "auxiliary_artifact",
    "byte_preserving_copy",
];
const AVAILABILITY: [&str; 3] = ["available", "data_deleted", "artifact_unavailable"];
const COMPONENT_STATUS: [&str; 4] = ["valid", "missing", "failed", "unusable"];
const HANDEDNESS: [&str; 3] = ["right_handed", "left_handed", "unknown"];
const SPACES: [&str; 4] = ["input", "canonical", "exploded", "unknown"];
const MATERIAL_STATUS: [&str; 3] = ["none", "present", "unknown"];
const MATERIAL_SLOTS: [&str; 9] = [
    "albedo",
    "metallic",
    "roughness",
    "metallic_roughness",
    "normal",
    "ao",
    "emissive",
    "mtl",
    "embedded_pbr",
];
const SEVERITIES: [&str; 3] = ["info", "warning", "error"];

/// One part-set validation finding, separate from the `rp-0.1` `ResultFinding`.
/// Used in part-set manifests and on `ExecutionJobSnapshot.validation_findings`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationFinding {
    pub severity: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_index: Option<u32>,
}

impl ValidationFinding {
    pub fn is_valid(&self) -> bool {
        SEVERITIES.contains(&self.severity.as_str())
            && bounded(&self.code, 128)
            && self.component_id.as_deref().is_none_or(|s| bounded(s, 64))
            && self.part_index.is_none_or(|i| i <= PART_INDEX_MAX)
    }
}

/// Validate a finding list against the shared `0..=128` bound.
pub fn validation_findings_valid(findings: &[ValidationFinding]) -> bool {
    findings.len() <= FINDINGS_MAX && findings.iter().all(ValidationFinding::is_valid)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetManifest {
    pub manifest_version: String,
    pub required_features: Vec<String>,
    pub result_id: String,
    pub job_id: JobId,
    pub attempt_id: String,
    pub publication_id: String,
    pub published_at_ms: u64,
    pub files: Vec<PartSetFile>,
    pub components: Vec<PartSetComponent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segmentation: Option<PartSetSegmentation>,
    pub assembly: PartSetAssembly,
    pub coordinates: PartSetCoordinates,
    pub materials: PartSetMaterials,
    pub provenance: PartSetProvenance,
    pub validation: PartSetValidation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_extensions: Option<BTreeMap<String, DeclarationValue>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetFile {
    pub artifact_id: String,
    pub filename: String,
    pub role: String,
    pub format: String,
    pub media_type: String,
    pub byte_length: u64,
    pub sha256: ContentDigest,
    pub mandatory: bool,
    pub availability: String,
    pub fidelity: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetComponent {
    pub component_id: String,
    pub part_index: u32,
    pub artifact_ids: Vec<String>,
    #[serde(deserialize_with = "required_nullable")]
    pub parent_id: Option<String>,
    pub status: String,
    #[serde(deserialize_with = "required_nullable")]
    pub failure_reason: Option<String>,
    pub local_transform: [DeclarationValue; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds_aabb: Option<[DeclarationValue; 6]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appearance: Option<PartSetAppearance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_face_indices: Option<Vec<u64>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetAppearance {
    pub has_uvs: bool,
    pub has_vertex_colors: bool,
    pub has_textures: bool,
}

/// Optional nullable keys keep "absent" (`None`) distinct from an explicit
/// `null` (`Some(None)`) so a decoded manifest re-encodes without key changes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetSegmentation {
    pub input_role: String,
    #[serde(
        default,
        deserialize_with = "present_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub target_artifact_id: Option<Option<String>>,
    pub input_face_count: u64,
    pub assigned_face_count: u64,
    pub unassigned_input_faces: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetAssembly {
    pub matrix_storage: String,
    pub vectors: String,
    pub composition: String,
    #[serde(
        default,
        deserialize_with = "present_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub normalization_transform: Option<Option<[DeclarationValue; 16]>>,
    #[serde(
        default,
        deserialize_with = "present_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub inverse_normalization_transform: Option<Option<[DeclarationValue; 16]>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetCoordinates {
    pub axes: String,
    pub handedness: String,
    pub units: String,
    pub scale_assumption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetMaterials {
    pub status: String,
    pub artifact_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<Vec<PartSetMaterialSlot>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetMaterialSlot {
    pub slot: String,
    #[serde(deserialize_with = "required_nullable")]
    pub artifact_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetProvenance {
    pub resolved: ResolvedJob,
    pub input_identities: Vec<InputIdentity>,
    #[serde(deserialize_with = "required_nullable")]
    pub effective_seed: Option<SubmissionValue>,
    #[serde(deserialize_with = "required_nullable")]
    pub preprocessing_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline_stages: Option<Vec<String>>,
    pub declared_cpu_fallbacks: Vec<String>,
    pub intentional_modifications: Vec<String>,
    #[serde(deserialize_with = "required_nullable")]
    pub conformance_kit_version: Option<String>,
    pub transformations: Vec<String>,
    pub reproducibility_limits: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartSetValidation {
    pub validator_id: String,
    pub validator_revision: String,
    pub policy: String,
    pub geometry_valid: bool,
    pub part_count_valid: bool,
    #[serde(deserialize_with = "required_nullable")]
    pub segmentation_valid: Option<bool>,
    pub partial: bool,
    pub missing_components: Vec<String>,
    pub findings: Vec<ValidationFinding>,
}

fn present_nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::deserialize(d).map(Some)
}

fn require(valid: bool) -> Result<(), SubmissionDecodeError> {
    if valid { Ok(()) } else { Err(invalid()) }
}

fn finite(values: &[DeclarationValue]) -> bool {
    values.iter().all(|value| {
        value
            .as_number()
            .and_then(|number| number.as_f64())
            .is_some_and(f64::is_finite)
    })
}

fn safe_name(value: &str, max: usize) -> bool {
    value.len() <= max
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn media_type(value: &str) -> bool {
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$&^_.+-".contains(&b))
    };
    value.len() <= 128
        && value
            .split_once('/')
            .is_some_and(|(a, b)| token(a) && token(b))
}

fn strings(values: &[String], max_items: usize, max_chars: usize) -> bool {
    values.len() <= max_items && values.iter().all(|s| bounded(s, max_chars))
}

fn extension_key(key: &str) -> bool {
    let Some((name, version)) = key.split_once('/') else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && version
            .split_once('.')
            .is_some_and(|(major, minor)| digits(major) && digits(minor))
}

fn kit_version(value: &str) -> bool {
    value.split_once('.').is_some_and(|(major, minor)| {
        [major, minor]
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    })
}

impl PartSetManifest {
    /// Closed schema checks plus referential integrity: every artifact
    /// reference resolves to one listed file, and component identities are
    /// unique. Unknown extra `required_features` are schema-valid here; the
    /// client-side dispatcher refuses them.
    pub fn validate(&self) -> Result<(), SubmissionDecodeError> {
        self.provenance.resolved.validate().map_err(|_| invalid())?;
        let features: BTreeSet<&str> = self.required_features.iter().map(String::as_str).collect();
        require(
            self.manifest_version == crate::MANIFEST_VERSION
                && (1..=8).contains(&self.required_features.len())
                && features.len() == self.required_features.len()
                && features.contains(PART_SET_MANIFEST_FEATURE)
                && self.required_features.iter().all(|f| bounded(f, 128))
                && id(&self.result_id, "res_")
                && id(&self.attempt_id, "att_")
                && id(&self.publication_id, "pub_")
                && (1..=FILES_MAX).contains(&self.files.len())
                && (1..=COMPONENTS_MAX).contains(&self.components.len()),
        )?;
        let mut artifacts = BTreeSet::new();
        let mut filenames = BTreeSet::new();
        for file in &self.files {
            validate_result_filename(&file.filename)?;
            require(
                id(&file.artifact_id, "art_")
                    && artifacts.insert(file.artifact_id.as_str())
                    && filenames.insert(file.filename.to_ascii_lowercase())
                    && FILE_ROLES.contains(&file.role.as_str())
                    && FILE_FORMATS.contains(&file.format.as_str())
                    && media_type(&file.media_type)
                    && (1..=PART_SET_ARTIFACT_BYTES_MAX).contains(&file.byte_length)
                    && AVAILABILITY.contains(&file.availability.as_str())
                    && FIDELITIES.contains(&file.fidelity.as_str()),
            )?;
        }
        let resolves = |artifact: &str| id(artifact, "art_") && artifacts.contains(artifact);
        let mut parents = BTreeMap::new();
        let mut part_indices = BTreeSet::new();
        for c in &self.components {
            require(
                safe_name(&c.component_id, 64)
                    && parents
                        .insert(c.component_id.as_str(), c.parent_id.as_deref())
                        .is_none()
                    && c.part_index <= PART_INDEX_MAX
                    && part_indices.insert(c.part_index)
                    && c.artifact_ids.len() <= 8
                    && c.artifact_ids.iter().all(|a| resolves(a))
                    && c.parent_id.as_deref().is_none_or(|p| safe_name(p, 64))
                    && COMPONENT_STATUS.contains(&c.status.as_str())
                    && c.failure_reason.as_deref().is_none_or(|r| bounded(r, 128))
                    && finite(&c.local_transform)
                    && c.bounds_aabb.as_ref().is_none_or(|b| finite(b))
                    && c.source_face_indices
                        .as_ref()
                        .is_none_or(|f| f.len() <= FACE_INDICES_MAX),
            )?;
        }
        for mut parent in parents.values().copied() {
            let mut depth = 0;
            while let Some(id) = parent {
                // A chain in an acyclic graph reaches a root within this count.
                require(depth < parents.len())?;
                parent = *parents.get(id).ok_or_else(invalid)?;
                depth += 1;
            }
        }
        if let Some(s) = &self.segmentation {
            require(
                bounded(&s.input_role, 64)
                    && s.target_artifact_id
                        .as_ref()
                        .is_none_or(|t| t.as_deref().is_none_or(resolves))
                    && s.input_face_count >= 1
                    && s.unassigned_input_faces.len() <= FACE_INDICES_MAX,
            )?;
        }
        let a = &self.assembly;
        let transform = |t: &Option<Option<[DeclarationValue; 16]>>| {
            t.as_ref()
                .is_none_or(|t| t.as_ref().is_none_or(|t| finite(t)))
        };
        let c = &self.coordinates;
        let m = &self.materials;
        require(
            a.matrix_storage == "column_major"
                && a.vectors == "column"
                && a.composition == "parent_world_times_local"
                && transform(&a.normalization_transform)
                && transform(&a.inverse_normalization_transform)
                && bounded(&c.axes, 64)
                && HANDEDNESS.contains(&c.handedness.as_str())
                && bounded(&c.units, 64)
                && bounded(&c.scale_assumption, 128)
                && c.space.as_deref().is_none_or(|s| SPACES.contains(&s))
                && MATERIAL_STATUS.contains(&m.status.as_str())
                && m.artifact_ids.len() <= 32
                && m.artifact_ids.iter().all(|a| resolves(a))
                && m.slots.as_ref().is_none_or(|slots| {
                    slots.len() <= 32
                        && slots.iter().all(|s| {
                            MATERIAL_SLOTS.contains(&s.slot.as_str())
                                && s.artifact_id.as_deref().is_none_or(resolves)
                        })
                }),
        )?;
        let p = &self.provenance;
        require(
            (1..=16).contains(&p.input_identities.len())
                && p.input_identities.iter().all(|i| {
                    media_type(&i.media_type)
                        && (1..=PART_SET_ARTIFACT_BYTES_MAX).contains(&i.byte_length)
                })
                && p.effective_seed
                    .as_ref()
                    .is_none_or(|s| matches!(s, SubmissionValue::Integer(_)))
                && p.preprocessing_path
                    .as_deref()
                    .is_none_or(|s| bounded(s, 128))
                && p.pipeline_stages
                    .as_deref()
                    .is_none_or(|s| strings(s, 16, 128))
                && strings(&p.declared_cpu_fallbacks, 64, 128)
                && strings(&p.intentional_modifications, 64, 256)
                && p.conformance_kit_version.as_deref().is_none_or(kit_version)
                && strings(&p.transformations, 16, 1024)
                && strings(&p.reproducibility_limits, 16, 1024),
        )?;
        let v = &self.validation;
        require(
            v.validator_id == PART_SET_VALIDATOR_ID
                && v.validator_revision == PART_SET_VALIDATOR_REVISION
                && v.policy == PART_SET_POLICY
                && strings(&v.missing_components, 64, 64)
                && validation_findings_valid(&v.findings)
                && self.task_extensions.as_ref().is_none_or(|ext| {
                    ext.len() <= 16
                        && ext
                            .iter()
                            .all(|(key, value)| extension_key(key) && value.is_object())
                }),
        )
    }
}

/// Decode once with duplicate-key/depth/byte bounds, closed schema checks and
/// the same legacy `resolved` extension-field refusal as `rp-0.1`.
pub fn decode_part_set_manifest(bytes: &[u8]) -> Result<PartSetManifest, SubmissionDecodeError> {
    let manifest: PartSetManifest = crate::decode_submission_json(bytes, MANIFEST_BYTES_MAX)?;
    manifest.validate()?;
    let raw: SubmissionValue = crate::decode_submission_json(bytes, MANIFEST_BYTES_MAX)?;
    let canonical: SubmissionValue = crate::decode_submission_json(
        &serde_json::to_vec(&manifest).map_err(|_| invalid())?,
        MANIFEST_BYTES_MAX,
    )?;
    require(same_shape(&raw, &canonical))?;
    Ok(manifest)
}

/// Why a manifest of either supported interpretation could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestDecodeError {
    /// A `manifest_version` or required feature this client does not implement:
    /// the client fails closed instead of guessing.
    UnsupportedFeature,
    /// Malformed, oversized or semantically invalid bytes.
    Invalid,
}

/// Closed manifest interpretations, dispatched by `required_features`.
#[derive(Clone, Debug, PartialEq)]
pub enum ParsedResultManifest {
    Rp01(Box<ResultManifest>),
    WholeMesh10(Box<ResultManifest>),
    PartSet10(Box<PartSetManifest>),
}

/// A borrowed view of one published file, common to both interpretations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestFileRef<'a> {
    pub artifact_id: &'a str,
    pub filename: &'a str,
    pub byte_length: u64,
    pub sha256: &'a ContentDigest,
    pub mandatory: bool,
    pub availability: &'a str,
}

/// Dispatch on the manifest header, then decode the matching closed record.
pub fn decode_any_result_manifest(
    bytes: &[u8],
) -> Result<ParsedResultManifest, ManifestDecodeError> {
    #[derive(Deserialize)]
    struct Header {
        #[serde(default)]
        manifest_version: Option<String>,
        #[serde(default)]
        required_features: Option<Vec<String>>,
    }
    let header: Header = crate::decode_submission_json(bytes, MANIFEST_BYTES_MAX)
        .map_err(|_| ManifestDecodeError::Invalid)?;
    if header
        .manifest_version
        .as_deref()
        .is_some_and(|version| version != crate::MANIFEST_VERSION)
    {
        return Err(ManifestDecodeError::UnsupportedFeature);
    }
    let features = header.required_features.unwrap_or_default();
    if features
        .iter()
        .any(|f| f != RESULT_FEATURE && f != PART_SET_MANIFEST_FEATURE && f != WHOLE_MESH_FEATURE)
    {
        return Err(ManifestDecodeError::UnsupportedFeature);
    }
    if features.iter().any(|f| f == PART_SET_MANIFEST_FEATURE) {
        return decode_part_set_manifest(bytes)
            .map(|m| ParsedResultManifest::PartSet10(Box::new(m)))
            .map_err(|_| ManifestDecodeError::Invalid);
    }
    if features.iter().any(|f| f == WHOLE_MESH_FEATURE) {
        return super::decode_whole_mesh_manifest(bytes)
            .map(|m| ParsedResultManifest::WholeMesh10(Box::new(m)))
            .map_err(|_| ManifestDecodeError::Invalid);
    }
    super::decode_result_manifest(bytes)
        .map(|m| ParsedResultManifest::Rp01(Box::new(m)))
        .map_err(|_| ManifestDecodeError::Invalid)
}

impl ParsedResultManifest {
    pub fn result_id(&self) -> &str {
        match self {
            Self::Rp01(m) | Self::WholeMesh10(m) => &m.result_id,
            Self::PartSet10(m) => &m.result_id,
        }
    }

    pub fn required_features(&self) -> &[String] {
        match self {
            Self::Rp01(m) | Self::WholeMesh10(m) => &m.required_features,
            Self::PartSet10(m) => &m.required_features,
        }
    }

    /// Per-artifact download ceiling for this interpretation.
    pub fn max_artifact_bytes(&self) -> u64 {
        match self {
            Self::Rp01(_) | Self::WholeMesh10(_) => RP01_ARTIFACT_BYTES_MAX,
            Self::PartSet10(_) => PART_SET_ARTIFACT_BYTES_MAX,
        }
    }

    pub fn files(&self) -> Vec<ManifestFileRef<'_>> {
        match self {
            Self::Rp01(m) | Self::WholeMesh10(m) => m
                .files
                .iter()
                .map(|f| ManifestFileRef {
                    artifact_id: &f.artifact_id,
                    filename: &f.filename,
                    byte_length: f.byte_length,
                    sha256: &f.sha256,
                    mandatory: f.mandatory,
                    availability: &f.availability,
                })
                .collect(),
            Self::PartSet10(m) => m
                .files
                .iter()
                .map(|f| ManifestFileRef {
                    artifact_id: &f.artifact_id,
                    filename: &f.filename,
                    byte_length: f.byte_length,
                    sha256: &f.sha256,
                    mandatory: f.mandatory,
                    availability: &f.availability,
                })
                .collect(),
        }
    }
}
