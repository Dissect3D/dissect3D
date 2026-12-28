//! Part-set staging validation and independently constructed result manifests.

use super::{
    ManifestBytes, PublicationError, budget,
    capture::{CapturedArtifact, ClosedPartSetCandidate, VerifiedPartSetInputs},
    hex,
};
use crate::domain::adapter_platform::{
    PartCountRule, PartSetOutputPolicy, PartSetPublishContext, SegmentationFaceRefs, TaskShape,
    ValidationFindings,
};
use crate::domain::media::{
    MediaError, parse_generated_obj_reader_until, parse_glb_reader_until,
    parse_part_set_obj_reader_until,
};
use crate::store::execution::DispatchRecord;
use dissect3d_api::*;
mod description;
mod media;
use description::{AuxiliaryFile, Description, DescriptionPart};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Seek, SeekFrom},
    time::Instant,
};

#[derive(Debug)]
pub(crate) struct PartSetValidationError {
    pub(super) cause: PublicationError,
    pub(super) findings: ValidationFindings,
    #[cfg(feature = "test-support")]
    pub(super) lowest_omitted_face: Option<u32>,
}

impl From<PublicationError> for PartSetValidationError {
    fn from(cause: PublicationError) -> Self {
        Self {
            cause,
            findings: ValidationFindings::default(),
            #[cfg(feature = "test-support")]
            lowest_omitted_face: None,
        }
    }
}

fn finding(
    code: &str,
    part: Option<&DescriptionPart>,
    index: Option<u32>,
) -> PartSetValidationError {
    PartSetValidationError {
        cause: PublicationError::InvalidCandidate,
        findings: ValidationFindings::new(vec![ValidationFinding {
            severity: "error".into(),
            code: code.to_owned(),
            component_id: part
                .filter(|part| safe_identifier(&part.component_id))
                .map(|part| part.component_id.clone()),
            part_index: part
                .map(|part| part.part_index)
                .or(index)
                .filter(|index| *index < 64),
        }])
        .unwrap_or_default(),
        #[cfg(feature = "test-support")]
        lowest_omitted_face: None,
    }
}

type ValidationResult<T> = Result<T, PartSetValidationError>;

pub(crate) struct ValidatedPartSet {
    pub(super) manifest: PartSetManifest,
    pub(super) artifacts: Vec<CapturedArtifact>,
}

impl ValidatedPartSet {
    pub(super) fn build_manifest(
        &self,
        result_id: &str,
        publication_id: &str,
        ids: &[String],
        published_at_ms: u64,
    ) -> Result<ManifestBytes, PublicationError> {
        let mut manifest = self.manifest.clone();
        if manifest.files.len() != ids.len() {
            return Err(PublicationError::InvalidManifest);
        }
        let by_placeholder = self
            .manifest
            .files
            .iter()
            .zip(ids)
            .map(|(file, id)| (file.artifact_id.as_str(), id))
            .collect::<BTreeMap<_, _>>();
        let remap = |reference: &mut String| -> Result<(), PublicationError> {
            *reference = (*by_placeholder
                .get(reference.as_str())
                .ok_or(PublicationError::InvalidManifest)?)
            .clone();
            Ok(())
        };
        for file in &mut manifest.files {
            remap(&mut file.artifact_id)?;
        }
        for component in &mut manifest.components {
            for id in &mut component.artifact_ids {
                remap(id)?;
            }
        }
        for id in &mut manifest.materials.artifact_ids {
            remap(id)?;
        }
        for slot in manifest.materials.slots.iter_mut().flatten() {
            if let Some(id) = &mut slot.artifact_id {
                remap(id)?;
            }
        }
        if let Some(Some(id)) = manifest
            .segmentation
            .as_mut()
            .and_then(|s| s.target_artifact_id.as_mut())
        {
            remap(id)?;
        }
        manifest.result_id = result_id.into();
        manifest.publication_id = publication_id.into();
        manifest.published_at_ms = published_at_ms;
        encode_manifest(&manifest)
    }
}

fn encode_manifest(manifest: &PartSetManifest) -> Result<ManifestBytes, PublicationError> {
    manifest
        .validate()
        .map_err(|_| PublicationError::InvalidManifest)?;
    let bytes = serde_json::to_vec(manifest).map_err(|_| PublicationError::InvalidManifest)?;
    if bytes.len() > MANIFEST_BYTES_MAX {
        return Err(PublicationError::Limit);
    }
    let sha256 = Sha256::digest(&bytes).into();
    Ok(ManifestBytes {
        version: dissect3d_api::MANIFEST_VERSION,
        bytes,
        sha256,
    })
}

pub(super) fn validate_part_set(
    dispatch: &DispatchRecord,
    closed: ClosedPartSetCandidate,
    inputs: VerifiedPartSetInputs,
    context: &PartSetPublishContext,
    deadline: Instant,
) -> ValidationResult<ValidatedPartSet> {
    let _slot = super::ValidationSlot::acquire()?;
    budget(deadline)?;
    let description: Description = decode_submission_json(&closed.description, 65_536)
        .map_err(|_| finding("invalid_part_set_description", None, None))?;
    if description.description_version != "1.0"
        || description.task_shape != context.task_shape.as_str()
    {
        return Err(finding("invalid_part_set_description", None, None));
    }
    let resolved = checked_resolution(dispatch, &inputs)?;
    if !resolved.validation.iter().any(|evidence| {
        evidence.validator_id == PART_SET_VALIDATOR_ID
            && evidence.revision == PART_SET_VALIDATOR_REVISION
            && evidence.status == "passed"
    }) {
        return Err(finding("part_set_validator_not_resolved", None, None));
    }
    let mut files = PartFiles::new(closed.files);
    let (components, findings) =
        validate_parts(&description.parts, &resolved, context, &mut files, deadline)?;
    files.add_auxiliary(&description.auxiliary_files, deadline)?;
    let (segmentation, materials) = (
        segmentation(&description, &inputs, &files, context, deadline)?,
        description.materials.resolve(&files)?,
    );
    if !files.unused.is_empty() {
        return Err(finding("unreferenced_candidate_file", None, None));
    }
    let provenance = description.provenance_notes.resolve(resolved, context)?;
    let required_features = vec![PART_SET_MANIFEST_FEATURE.to_owned()];
    #[cfg(feature = "test-support")]
    let required_features = required_features
        .into_iter()
        .chain(context.extra_required_features.iter().cloned())
        .collect();
    let manifest = PartSetManifest {
        manifest_version: dissect3d_api::MANIFEST_VERSION.into(),
        required_features,
        result_id: "res_00000000000000000000000000000000".into(),
        job_id: dispatch.job_id.clone(),
        attempt_id: dispatch.attempt_id.clone(),
        publication_id: "pub_00000000000000000000000000000000".into(),
        published_at_ms: 0,
        files: files.descriptors,
        components,
        segmentation,
        assembly: PartSetAssembly {
            matrix_storage: "column_major".into(),
            vectors: "column".into(),
            composition: "parent_world_times_local".into(),
            normalization_transform: description.normalization_transform,
            inverse_normalization_transform: description.inverse_normalization_transform,
        },
        coordinates: description.coordinates.into_manifest(),
        materials,
        provenance,
        validation: PartSetValidation {
            validator_id: PART_SET_VALIDATOR_ID.into(),
            validator_revision: PART_SET_VALIDATOR_REVISION.into(),
            policy: PART_SET_POLICY.into(),
            geometry_valid: true,
            part_count_valid: true,
            segmentation_valid: (context.task_shape == TaskShape::MeshPartSegmentation)
                .then_some(true),
            partial: false,
            missing_components: vec![],
            findings,
        },
        task_extensions: description.task_extensions,
    };
    manifest
        .validate()
        .map_err(|_| finding("invalid_part_set_manifest", None, None))?;
    budget(deadline)?;
    Ok(ValidatedPartSet {
        manifest,
        artifacts: files.artifacts,
    })
}

fn checked_resolution(
    dispatch: &DispatchRecord,
    inputs: &VerifiedPartSetInputs,
) -> ValidationResult<ResolvedJob> {
    let resolved: ResolvedJob =
        decode_submission_json(dispatch.resolved_json.as_bytes(), MANIFEST_BYTES_MAX)
            .map_err(|_| PublicationError::InputIntegrity)?;
    let mut actual: BTreeMap<String, Vec<InputIdentity>> = BTreeMap::new();
    for input in inputs.entries() {
        actual
            .entry(input.role.clone())
            .or_default()
            .push(input.identity.clone());
    }
    if actual != resolved.inputs {
        return Err(PublicationError::InputIntegrity.into());
    }
    Ok(resolved)
}

fn allowed_count(policy: &PartSetOutputPolicy, resolved: &ResolvedJob) -> Option<(u32, u32)> {
    let (min, max) = match &policy.part_count {
        PartCountRule::Exact(count) => (*count, *count),
        PartCountRule::Range { min, max } => (*min, *max),
        PartCountRule::ParameterRef(name) => {
            let SubmissionValue::Integer(count) = resolved.effective_parameters.get(name)? else {
                return None;
            };
            let count = u32::try_from(*count).ok()?;
            (count, count)
        }
    };
    let max = max.min(policy.max_parts).min(64);
    (min >= 1 && min <= max).then_some((min, max))
}

fn validate_parts(
    parts: &[DescriptionPart],
    resolved: &ResolvedJob,
    context: &PartSetPublishContext,
    files: &mut PartFiles,
    deadline: Instant,
) -> ValidationResult<(Vec<PartSetComponent>, Vec<ValidationFinding>)> {
    let policy = &context.output_policy;
    let (min, max) = allowed_count(policy, resolved)
        .ok_or_else(|| finding("invalid_part_count_policy", None, None))?;
    if parts.len() < min as usize {
        return Err(finding(
            "missing_required_part",
            None,
            Some(parts.len() as u32),
        ));
    }
    if parts.len() > max as usize {
        return Err(finding(
            "part_count_exceeded",
            parts.get(max as usize),
            None,
        ));
    }
    let mut parents = BTreeMap::new();
    let mut components = Vec::with_capacity(parts.len());
    let mut findings = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let invalid = |code| finding(code, Some(part), None);
        if part.part_index != i as u32
            || !safe_identifier(&part.component_id)
            || parents
                .insert(part.component_id.as_str(), part.parent_id.as_deref())
                .is_some()
        {
            return Err(invalid("invalid_part_identity"));
        }
        if part.status != "valid" || part.failure_reason.is_some() {
            return Err(invalid("worker_reported_unusable_part"));
        }
        if !PART_ROLES.contains(&part.role.as_str()) {
            return Err(invalid("invalid_part_role"));
        }
        if let Some(bounds) = &part.bounds_aabb {
            for index in 0..3 {
                if !bounds[index]
                    .as_number()
                    .zip(bounds[index + 3].as_number())
                    .and_then(|(a, b)| a.compare(b))
                    .is_some_and(|order| !order.is_gt())
                {
                    return Err(invalid("invalid_part_bounds"));
                }
            }
        }
        let name = part
            .filename
            .as_deref()
            .ok_or_else(|| invalid("missing_part_artifact"))?;
        let format = part
            .format
            .as_deref()
            .filter(|format| {
                matches!(*format, "obj" | "glb")
                    && policy.formats.iter().any(|allowed| allowed == *format)
            })
            .ok_or_else(|| invalid("unsupported_part_format"))?;
        let index = files
            .add(
                name,
                &part.role,
                format,
                policy.mandatory,
                match context.task_shape {
                    TaskShape::ImagePartCount | TaskShape::ImagePartMask => "generated_part",
                    TaskShape::MeshPartSegmentation => "segmented_part",
                    TaskShape::MeshPartCompletion => "completed_part",
                },
            )
            .map_err(|_| invalid("missing_or_invalid_part_artifact"))?;
        let artifact = &files.artifacts[index];
        let generated_image_count =
            context.task_shape == TaskShape::ImagePartCount && policy.mandatory;
        let (_, has_zero_area_faces) = inspect_mesh(
            &artifact.file,
            artifact.length,
            format,
            generated_image_count,
            deadline,
        )
        .map_err(|error| geometry_error(error, "invalid_part_geometry", Some(part)))?;
        if has_zero_area_faces {
            findings.push(ValidationFinding {
                severity: "warning".into(),
                code: "zero_area_faces_preserved".into(),
                component_id: Some(part.component_id.clone()),
                part_index: Some(part.part_index),
            });
        }
        components.push(PartSetComponent {
            component_id: part.component_id.clone(),
            part_index: part.part_index,
            artifact_ids: vec![files.descriptors[index].artifact_id.clone()],
            parent_id: part.parent_id.clone(),
            status: part.status.clone(),
            failure_reason: None,
            local_transform: part.local_transform.clone(),
            bounds_aabb: part.bounds_aabb.clone(),
            appearance: part.appearance,
            source_face_indices: part.source_face_indices.clone(),
        });
    }
    for part in parts {
        let mut current = Some(part.component_id.as_str());
        let mut visited = BTreeSet::new();
        while let Some(id) = current {
            if !visited.insert(id) {
                return Err(finding("component_parent_cycle", Some(part), None));
            }
            current = *parents
                .get(id)
                .ok_or_else(|| finding("component_parent_missing", Some(part), None))?;
        }
    }
    Ok((components, findings))
}

struct PartFiles {
    unused: BTreeMap<String, CapturedArtifact>,
    descriptors: Vec<PartSetFile>,
    artifacts: Vec<CapturedArtifact>,
    auxiliary: BTreeMap<String, usize>,
}

impl PartFiles {
    fn new(unused: BTreeMap<String, CapturedArtifact>) -> Self {
        Self {
            unused,
            descriptors: vec![],
            artifacts: vec![],
            auxiliary: BTreeMap::new(),
        }
    }

    fn add(
        &mut self,
        name: &str,
        role: &str,
        format: &str,
        mandatory: bool,
        fidelity: &str,
    ) -> ValidationResult<usize> {
        validate_result_filename(name)
            .map_err(|_| finding("invalid_artifact_filename", None, None))?;
        let media_type = artifact_media_type(format)
            .ok_or_else(|| finding("invalid_artifact_format", None, None))?;
        let captured = self
            .unused
            .remove(name)
            .ok_or_else(|| finding("artifact_not_reported", None, None))?;
        let i = self.artifacts.len();
        let sha256 = ContentDigest::parse(hex(captured.sha256))
            .map_err(|_| PublicationError::InvalidManifest)?;
        self.descriptors.push(PartSetFile {
            artifact_id: format!("art_{i:032x}"),
            filename: name.into(),
            role: role.into(),
            format: format.into(),
            media_type: media_type.into(),
            byte_length: captured.length,
            sha256,
            mandatory,
            availability: "available".into(),
            fidelity: fidelity.into(),
        });
        self.artifacts.push(captured);
        Ok(i)
    }

    fn add_auxiliary(
        &mut self,
        auxiliary: &[AuxiliaryFile],
        deadline: Instant,
    ) -> ValidationResult<()> {
        if auxiliary.len() > 32 {
            return Err(finding("auxiliary_file_limit", None, None));
        }
        for file in auxiliary {
            if file.mandatory || !AUXILIARY_ROLES.contains(&file.role.as_str()) {
                return Err(finding("invalid_auxiliary_file", None, None));
            }
            let fidelity = match file.role.as_str() {
                "assembled_mesh" => "assembled_scene",
                "textured_mesh" => "textured_mesh",
                _ => "auxiliary_artifact",
            };
            let index = self.add(&file.filename, &file.role, &file.format, false, fidelity)?;
            if !media::recognize(&self.artifacts[index], &file.format, deadline)? {
                return Err(finding("invalid_auxiliary_media", None, None));
            }
            self.auxiliary.insert(file.filename.clone(), index);
        }
        Ok(())
    }

    fn artifact_id(&self, filename: &str) -> ValidationResult<String> {
        self.descriptors
            .iter()
            .find(|file| file.filename == filename)
            .map(|file| file.artifact_id.clone())
            .ok_or_else(|| finding("artifact_reference_missing", None, None))
    }
}

const PART_ROLES: &[&str] = &[
    "part_mesh",
    "assembled_mesh",
    "primary_mesh",
    "textured_mesh",
    "segmented_mesh",
    "segmentation_map",
    "preview",
];
const AUXILIARY_ROLES: &[&str] = &[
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
];

fn artifact_media_type(format: &str) -> Option<&'static str> {
    Some(match format {
        "obj" => "model/obj",
        "glb" => "model/gltf-binary",
        "ply" | "mtl" | "npy" => "application/octet-stream",
        "stl" => "model/stl",
        "png" => "image/png",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "json" => "application/json",
        _ => return None,
    })
}

fn safe_identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn inspect_mesh(
    mut file: &File,
    length: u64,
    format: &str,
    generated_image_count: bool,
    deadline: Instant,
) -> Result<(usize, bool), PublicationError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| PublicationError::Storage)?;
    let (stats, has_zero_area_faces) = match format {
        "obj" if generated_image_count => parse_generated_obj_reader_until(file, deadline),
        "obj" => parse_part_set_obj_reader_until(file, deadline).map(|stats| (stats, false)),
        "glb" => parse_glb_reader_until(file, length, deadline).map(|stats| (stats, false)),
        _ => return Err(PublicationError::InvalidGeometry),
    }
    .map_err(|e| match e {
        MediaError::Invalid => PublicationError::InvalidGeometry,
        MediaError::Deadline => PublicationError::Deadline,
    })?;
    if stats.vertex_count < 3 || stats.face_count == 0 || !stats.has_non_degenerate_triangle {
        return Err(PublicationError::InvalidGeometry);
    }
    Ok((stats.face_count, has_zero_area_faces))
}

fn geometry_error(
    error: PublicationError,
    code: &str,
    part: Option<&DescriptionPart>,
) -> PartSetValidationError {
    match error {
        PublicationError::InvalidGeometry => finding(code, part, None),
        PublicationError::Deadline => finding("part_set_validation_deadline", part, None),
        other => other.into(),
    }
}

fn segmentation(
    description: &Description,
    inputs: &VerifiedPartSetInputs,
    files: &PartFiles,
    context: &PartSetPublishContext,
    deadline: Instant,
) -> ValidationResult<Option<PartSetSegmentation>> {
    let target = description.segmentation_target_filename.as_ref();
    let unassigned = description.unassigned_input_faces.as_deref();
    if context.task_shape != TaskShape::MeshPartSegmentation {
        if target.is_some()
            || unassigned.is_some()
            || description
                .parts
                .iter()
                .any(|p| p.source_face_indices.is_some())
        {
            return Err(finding("unexpected_segmentation_fields", None, None));
        }
        return Ok(None);
    }
    let mut mesh_inputs = inputs.entries().iter().filter_map(|input| {
        let format = match input.identity.media_type.as_str() {
            "model/obj" => "obj",
            "model/gltf-binary" => "glb",
            _ => return None,
        };
        Some((input, format))
    });
    let (source, source_format) = mesh_inputs
        .next()
        .ok_or_else(|| finding("segmentation_mesh_input_missing", None, None))?;
    if mesh_inputs.next().is_some() {
        return Err(finding("segmentation_mesh_input_ambiguous", None, None));
    }
    let (file, length, format, target_artifact_id) = if let Some(Some(name)) = target {
        let index = *files
            .auxiliary
            .get(name)
            .ok_or_else(|| finding("segmentation_target_not_auxiliary", None, None))?;
        let file = &files.artifacts[index];
        let descriptor = &files.descriptors[index];
        (
            &file.file,
            file.length,
            descriptor.format.as_str(),
            Some(Some(descriptor.artifact_id.clone())),
        )
    } else {
        (
            source.reader.snapshot_file(),
            source.identity.byte_length,
            source_format,
            target.map(|_| None),
        )
    };
    let (count, _) = inspect_mesh(file, length, format, false, deadline)
        .map_err(|error| geometry_error(error, "invalid_segmentation_target_geometry", None))?;
    let mut seen = vec![false; count];
    let mut assigned = 0;
    for part in &description.parts {
        let indices = match (
            &part.source_face_indices,
            context.output_policy.segmentation_face_refs,
        ) {
            (None, SegmentationFaceRefs::Required) => {
                return Err(finding("missing_source_faces", Some(part), None));
            }
            (Some(_), SegmentationFaceRefs::Forbidden) => {
                return Err(finding("unexpected_source_faces", Some(part), None));
            }
            (Some(indices), _) => indices.as_slice(),
            (None, _) => &[],
        };
        mark_face_indices(indices, &mut seen, Some(part), deadline)?;
        assigned += indices.len();
    }
    let unassigned = unassigned.ok_or_else(|| finding("missing_unassigned_faces", None, None))?;
    mark_face_indices(unassigned, &mut seen, None, deadline)?;
    if assigned + unassigned.len() != count {
        let error = finding("segmentation_incomplete_face_coverage", None, None);
        #[cfg(feature = "test-support")]
        let error = PartSetValidationError {
            lowest_omitted_face: Some(lowest_omitted_face(&seen, deadline)?),
            ..error
        };
        return Err(error);
    }
    Ok(Some(PartSetSegmentation {
        input_role: source.role.clone(),
        target_artifact_id,
        input_face_count: count as u64,
        assigned_face_count: assigned as u64,
        unassigned_input_faces: unassigned.to_vec(),
    }))
}

#[cfg(feature = "test-support")]
fn lowest_omitted_face(seen: &[bool], deadline: Instant) -> Result<u32, PublicationError> {
    for (block, covered) in seen.chunks(1024).enumerate() {
        budget(deadline)?;
        if let Some(offset) = covered.iter().position(|assigned| !assigned) {
            budget(deadline)?;
            return u32::try_from(block * 1024 + offset).map_err(|_| PublicationError::Limit);
        }
    }
    Err(PublicationError::InvalidCandidate)
}

fn mark_face_indices(
    indices: &[u64],
    seen: &mut [bool],
    part: Option<&DescriptionPart>,
    deadline: Instant,
) -> ValidationResult<()> {
    let mut previous = None;
    for (index, &face) in indices.iter().enumerate() {
        if index.is_multiple_of(1024) {
            budget(deadline)?;
        }
        if previous.is_some_and(|p| p >= face) {
            return Err(finding("unordered_face_indices", part, None));
        }
        let assigned = usize::try_from(face)
            .ok()
            .and_then(|i| seen.get_mut(i))
            .ok_or_else(|| finding("face_index_out_of_bounds", part, None))?;
        if *assigned {
            return Err(finding("overlapping_face_assignment", part, None));
        }
        *assigned = true;
        previous = Some(face);
    }
    Ok(())
}

#[cfg(test)]
#[path = "part_set_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "part_set_raw_obj_regressions.rs"]
mod raw_obj_regressions;
