//! Bounded fresh-request admission facts retained through atomic acceptance.

#[cfg(all(test, feature = "test-support"))]
use dissect3d_api::{PART_SET_VALIDATOR_ID, PART_SET_VALIDATOR_REVISION};
mod constraints;
mod schema;

use super::verified::{AdmissionFacts, VerifiedCandidate};
#[cfg(all(test, feature = "test-support"))]
use crate::domain::equivalence::CanonicalizationVersion;
use crate::domain::equivalence::{SubmittedJobRequest, VerifiedInputMap};
use crate::domain::input_policy::opencv_png_alpha_validator;
use crate::domain::media::MediaError;
pub(crate) use crate::store::submission::AdmissionCandidate;
use crate::store::{inputs::PinnedInputSet, retry::PreparedRetrySelection};
use crate::submission::media::{InspectedMedia, inspect_input_for_admission};
use crate::submission::obj::{
    ObjError, ObjSummary, VALIDATION_WALL_BUDGET, ValidationPermit, check_deadline, validate_obj_in,
};
#[cfg(feature = "test-support")]
use crate::submission_fixture::PreparedReadiness as FixtureReadiness;
use crate::support::{Catalog, DiscoveryError, ResolvedSelection};
use constraints::{
    evaluate_constraints, validate_and_resolve_parameters, validate_input_representations,
    validate_inputs_against_schema,
};
use dissect3d_api::{
    AcceptanceReceipt, ErrorCode, InputIdentity, JobId, JobRequest, JobSnapshot, JobState,
    JobSummary, PreparedReadiness, ResolvedJob, StorageStatus, TimestampMs, ValidationEvidence,
};
use schema::{
    fixture_schema_for_binding, resolve_parameters, schema_for_binding, validate_buffered_schemas,
    validate_fixture_inputs,
};
use serde::Serialize;
#[cfg(all(test, feature = "test-support"))]
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::time::Instant;

const REQUEST_BYTES_MAX: usize = 65_536;
const CANONICAL_BYTES_MAX: usize = 262_144;
const METADATA_BYTES_MAX: usize = 262_144;
const BINDING_BYTES_MAX: usize = 16_384;
use crate::domain::input_policy::{MAX_INPUT_BYTES, PART_SET_ATTEMPT_INPUTS_MAX};
const JOB_INPUT_BYTES_MAX: u64 = 1_073_741_824;
const ROLES_MAX: usize = 16;
const INPUT_OCCURRENCES_MAX: usize = 64;
const REQUIRED_FEATURES_MAX: usize = 32;
const RESPONSE_BYTES_MAX: usize = 262_144;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionError {
    InvalidRequest,
    UnsupportedSelection,
    UnsupportedParameter,
    RequiredFeatureUnsupported,
    InvalidInput,
    InputUnavailable,
    NotPrepared,
    StorageIntegrityFault,
    CapacityExceeded,
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedAdmission {
    installed_catalog_revision: Option<String>,
    resolved: ResolvedSelection,
    readiness: PreparedReadiness,
}

impl PreparedAdmission {
    /// An exact resolution and verified readiness bind the prepared artifact.
    #[cfg(feature = "test-support")]
    pub(crate) fn from_verified_fixture(value: &FixtureReadiness) -> Self {
        Self {
            resolved: value.resolved.clone(),
            readiness: value.snapshot.clone(),
            installed_catalog_revision: None,
        }
    }

    pub(crate) fn from_verified_profile(
        resolved: ResolvedSelection,
        readiness: PreparedReadiness,
        catalog_revision: &str,
    ) -> Self {
        Self {
            resolved,
            readiness,
            installed_catalog_revision: Some(catalog_revision.to_owned()),
        }
    }

    /// Whether a retained resolution is exactly the one currently prepared:
    /// the same selection snapshot and readiness. Nothing is re-resolved.
    #[cfg(feature = "test-support")]
    pub(crate) fn covers(&self, resolved: &ResolvedJob) -> bool {
        resolved.selection == self.resolved.snapshot() && resolved.readiness == self.readiness
    }

    pub(crate) fn retry_selection(&self) -> PreparedRetrySelection {
        PreparedRetrySelection {
            selection: self.resolved.snapshot(),
            readiness: self.readiness.clone(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct PreparedAdmissionSet(Vec<PreparedAdmission>);

impl FromIterator<PreparedAdmission> for PreparedAdmissionSet {
    fn from_iter<T: IntoIterator<Item = PreparedAdmission>>(profiles: T) -> Self {
        Self(profiles.into_iter().collect())
    }
}

impl PreparedAdmissionSet {
    pub(crate) fn for_request(
        &self,
        catalog: &Catalog,
        request: &JobRequest,
    ) -> Result<&PreparedAdmission, AdmissionError> {
        let resolved = match resolve_request(catalog, request) {
            Err(AdmissionError::UnsupportedSelection) if self.0.is_empty() => {
                return Err(AdmissionError::NotPrepared);
            }
            result => result?,
        };
        self.0
            .iter()
            .find(|profile| profile.resolved == resolved)
            .ok_or(AdmissionError::NotPrepared)
    }

    pub(crate) fn retry_selections(&self) -> Vec<PreparedRetrySelection> {
        self.0
            .iter()
            .map(PreparedAdmission::retry_selection)
            .collect()
    }
}

fn resolve_request(
    catalog: &Catalog,
    request: &JobRequest,
) -> Result<ResolvedSelection, AdmissionError> {
    catalog
        .resolve_job_request(request)
        .map_err(|error| match error {
            DiscoveryError::RequiredFeatureUnsupported => {
                AdmissionError::RequiredFeatureUnsupported
            }
            _ => AdmissionError::UnsupportedSelection,
        })
}

pub(crate) fn build_candidate(
    catalog: &Catalog,
    prepared: &PreparedAdmission,
    request: &JobRequest,
    request_bytes: usize,
    pinned_inputs: PinnedInputSet,
    input_readers: BTreeMap<String, Box<dyn Read + Send>>,
) -> Result<AdmissionCandidate, AdmissionError> {
    build_candidate_inner(
        catalog,
        prepared,
        request,
        request_bytes,
        pinned_inputs,
        input_readers,
        None,
    )
}
pub(crate) fn build_execution_candidate(
    catalog: &Catalog,
    prepared: &PreparedAdmission,
    request: &dissect3d_api::ExecutionJobRequest,
    request_bytes: usize,
    pinned_inputs: PinnedInputSet,
    input_readers: BTreeMap<String, Box<dyn Read + Send>>,
) -> Result<AdmissionCandidate, AdmissionError> {
    dissect3d_api::encode_execution_request(request).map_err(|_| AdmissionError::InvalidRequest)?;
    build_candidate_inner(
        catalog,
        prepared,
        &request.request,
        request_bytes,
        pinned_inputs,
        input_readers,
        Some(&request.execution),
    )
}
fn build_candidate_inner(
    catalog: &Catalog,
    prepared: &PreparedAdmission,
    request: &JobRequest,
    request_bytes: usize,
    pinned_inputs: PinnedInputSet,
    input_readers: BTreeMap<String, Box<dyn Read + Send>>,
    execution: Option<&dissect3d_api::ExecutionPolicy>,
) -> Result<AdmissionCandidate, AdmissionError> {
    if request_bytes > REQUEST_BYTES_MAX
        || request.inputs.is_empty()
        || request.inputs.len() > ROLES_MAX
        || request.required_features.len() > REQUIRED_FEATURES_MAX
    {
        return Err(AdmissionError::InvalidRequest);
    }
    let occurrence_count = request
        .inputs
        .values()
        .try_fold(0usize, |count, values| count.checked_add(values.len()));
    let Some(occurrence_count) = occurrence_count else {
        return Err(AdmissionError::InvalidRequest);
    };
    if occurrence_count == 0 || occurrence_count > INPUT_OCCURRENCES_MAX {
        return Err(AdmissionError::InvalidRequest);
    }
    if (execution.is_none() && !request.required_features.is_empty())
        || (execution.is_some() && request.required_features != [dissect3d_api::EXECUTION_FEATURE])
    {
        return Err(AdmissionError::RequiredFeatureUnsupported);
    }

    let resolved_selection = resolve_request(catalog, request)?;
    if resolved_selection != prepared.resolved {
        return Err(AdmissionError::NotPrepared);
    }
    let model = catalog
        .model(&resolved_selection.support_ref)
        .ok_or(AdmissionError::UnsupportedSelection)?;
    let task_binding = model
        .tasks
        .iter()
        .find(|binding| binding.task == resolved_selection.task)
        .ok_or(AdmissionError::UnsupportedSelection)?;
    let binding = task_binding
        .registered()
        .filter(|b| b.identity() == resolved_selection.task_type)
        .ok_or(AdmissionError::UnsupportedSelection)?;
    let (validator_id, revision) = binding.validator().identity();
    let part_set =
        binding.policy() == crate::domain::publication_policy::PublicationLimitsMode::PartSet10;
    let whole_mesh = binding.alias() == crate::support::task_registry::WHOLE_MESH_ALIAS;
    let typed = part_set || whole_mesh;
    let effective_parameters = if typed {
        if occurrence_count > PART_SET_ATTEMPT_INPUTS_MAX {
            return Err(AdmissionError::InvalidInput);
        }
        let schema = schema_for_binding(task_binding, "parameter_schema")?;
        validate_and_resolve_parameters(schema, &request.parameters)
            .map_err(map_constraint_error)?
    } else {
        if !model.test_only
            || !model.declaration["required_features"]
                .as_array()
                .is_some_and(Vec::is_empty)
            || !task_binding.binding["constraints"]
                .as_array()
                .is_some_and(Vec::is_empty)
            || !task_binding.binding["preprocessing"]
                .as_array()
                .is_some_and(Vec::is_empty)
        {
            return Err(AdmissionError::UnsupportedSelection);
        }
        let input = fixture_schema_for_binding(task_binding, "input_schema")?;
        let parameters = fixture_schema_for_binding(task_binding, "parameter_schema")?;
        let output = fixture_schema_for_binding(task_binding, "output_schema")?;
        let format = binding
            .validator()
            .buffered_format()
            .ok_or(AdmissionError::UnsupportedSelection)?;
        validate_buffered_schemas(input, parameters, output, format)?;
        validate_fixture_inputs(request)?;
        resolve_parameters(request, parameters)?
    };

    let identities = pinned_inputs
        .identities
        .iter()
        .map(|identity| (identity.input_id.as_str().to_owned(), identity.clone()))
        .collect::<VerifiedInputMap>();
    if identities.len() != pinned_inputs.identities.len() {
        return Err(AdmissionError::InputUnavailable);
    }
    let requested_ids = request
        .inputs
        .values()
        .flatten()
        .map(|reference| reference.input_id.as_str().to_owned())
        .collect::<BTreeSet<_>>();
    if requested_ids.len() != identities.len()
        || requested_ids.iter().any(|id| !identities.contains_key(id))
        || input_readers.len() != identities.len()
        || input_readers.keys().any(|id| !identities.contains_key(id))
    {
        return Err(AdmissionError::InputUnavailable);
    }
    let resolved_inputs = request
        .inputs
        .iter()
        .map(|(role, values)| {
            let identities = values
                .iter()
                .map(|reference| {
                    identities
                        .get(reference.input_id.as_str())
                        .cloned()
                        .ok_or(AdmissionError::InputUnavailable)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((role.clone(), identities))
        })
        .collect::<Result<BTreeMap<_, _>, AdmissionError>>()?;
    check_input_sizes(&resolved_inputs, typed)?;
    if whole_mesh
        && identities.values().any(|input| {
            input.media_type != dissect3d_api::GLB_MEDIA_TYPE
                || input.byte_length > dissect3d_api::RP01_ARTIFACT_BYTES_MAX
        })
    {
        return Err(AdmissionError::InvalidInput);
    }

    let validated_input_ids = if typed {
        let schema = schema_for_binding(task_binding, "input_schema")?;
        validate_inputs_against_schema(schema, &resolved_inputs).map_err(map_constraint_error)?;
        let variant = model.declaration["variants"]
            .as_array()
            .and_then(|variants| {
                variants
                    .iter()
                    .find(|variant| variant["id"] == resolved_selection.variant)
            })
            .ok_or(AdmissionError::UnsupportedSelection)?;
        let task_constraints = task_binding.binding["constraints"]
            .as_array()
            .ok_or(AdmissionError::RequiredFeatureUnsupported)?;
        let variant_constraints = variant["constraints"]
            .as_array()
            .ok_or(AdmissionError::RequiredFeatureUnsupported)?;
        let opencv_inputs = task_constraints
            .iter()
            .chain(variant_constraints)
            .filter_map(|rule| {
                if rule["kind"] != "alpha_valid" || !opencv_png_alpha_validator(&rule["validator"])
                {
                    return None;
                }
                let [image, prep] = rule["fields"].as_array()?.as_slice() else {
                    return None;
                };
                let parameter = prep.as_str()?.strip_prefix("parameters.")?;
                if !matches!(effective_parameters.get(parameter),
                    Some(dissect3d_api::SubmissionValue::String(value)) if value == "alpha_crop")
                {
                    return None;
                }
                resolved_inputs.get(image.as_str()?.strip_prefix("inputs.")?)
            })
            .flatten()
            .map(|input| input.input_id.as_str())
            .collect();
        let inspected =
            validate_typed_inputs(&identities, input_readers, &opencv_inputs, whole_mesh)?;
        validate_input_representations(schema, &resolved_inputs, &inspected)
            .map_err(map_constraint_error)?;
        let inspected_roles = resolved_inputs
            .iter()
            .map(|(role, inputs)| {
                let values = inputs
                    .iter()
                    .map(|identity| {
                        inspected
                            .get(identity.input_id.as_str())
                            .copied()
                            .ok_or(AdmissionError::InputUnavailable)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((role.clone(), values))
            })
            .collect::<Result<BTreeMap<_, _>, AdmissionError>>()?;
        for constraints in [task_constraints, variant_constraints] {
            evaluate_constraints(constraints, &inspected_roles, &effective_parameters)
                .map_err(map_constraint_error)?;
        }
        inspected.into_keys().collect()
    } else {
        validate_fixture_media(&identities, input_readers)?
            .into_keys()
            .collect()
    };

    let submitted = match execution {
        Some(policy) => SubmittedJobRequest::Execution(dissect3d_api::ExecutionJobRequest {
            request: request.clone(),
            execution: policy.clone(),
        }),
        None => SubmittedJobRequest::Legacy(request.clone()),
    };
    let canonical = submitted
        .canonicalize(&identities)
        .map_err(|_| AdmissionError::InvalidRequest)?;
    if canonical.bytes.len() > CANONICAL_BYTES_MAX {
        return Err(AdmissionError::CapacityExceeded);
    }
    let original_inputs = identities
        .iter()
        .map(|(id, identity)| (id.clone(), identity.clone()))
        .collect::<BTreeMap<_, _>>();
    let resolved = ResolvedJob {
        selection: resolved_selection.snapshot(),
        effective_parameters,
        inputs: resolved_inputs,
        readiness: prepared.readiness.clone(),
        validation: vec![ValidationEvidence {
            validator_id: validator_id.to_owned(),
            revision: revision.to_owned(),
            status: "passed".to_owned(),
        }],
        evidence_scope: if model.test_only {
            "controlled-test-only"
        } else {
            "input-admission"
        }
        .to_owned(),
    };
    let binding = BindingMetadata {
        canonicalization_version: canonical.version.as_i64(),
        fingerprint: digest_hex(&canonical.fingerprint),
        original_inputs: &original_inputs,
    };
    let (binding_bytes, mut metadata_bytes) = metadata_size(&resolved, &binding)?;
    if let Some(policy) = execution {
        let n = serde_json::to_vec(policy)
            .map_err(|_| AdmissionError::CapacityExceeded)?
            .len();
        metadata_bytes = metadata_bytes
            .checked_add(n + 2048)
            .ok_or(AdmissionError::CapacityExceeded)?;
    }
    if binding_bytes > BINDING_BYTES_MAX {
        return Err(AdmissionError::CapacityExceeded);
    }
    if metadata_bytes > METADATA_BYTES_MAX {
        return Err(AdmissionError::CapacityExceeded);
    }
    let response_bytes = response_fit_bytes(&resolved)?;
    if response_bytes > RESPONSE_BYTES_MAX {
        return Err(AdmissionError::CapacityExceeded);
    }

    Ok(VerifiedCandidate::new(
        AdmissionFacts {
            installed_catalog_revision: prepared.installed_catalog_revision.clone(),
            canonical,
            resolved,
            original_inputs,
            request_bytes,
            binding_bytes,
            metadata_bytes,
            response_bytes,
        },
        validated_input_ids,
        pinned_inputs,
    ))
}

type InputReaders = BTreeMap<String, Box<dyn Read + Send>>;

fn check_input_sizes(
    inputs: &BTreeMap<String, Vec<InputIdentity>>,
    typed: bool,
) -> Result<(), AdmissionError> {
    let mut total = 0;
    for identity in inputs.values().flatten() {
        if identity.byte_length > MAX_INPUT_BYTES
            || (typed && identity.byte_length == 0)
            || (!typed
                && (identity.media_type != "application/octet-stream"
                    || identity.byte_length > crate::submission::obj::MAX_BYTES as u64))
        {
            return Err(AdmissionError::InvalidInput);
        }
        total += identity.byte_length;
        if total > JOB_INPUT_BYTES_MAX {
            return Err(AdmissionError::CapacityExceeded);
        }
    }
    Ok(())
}

fn validate_fixture_media(
    inputs: &VerifiedInputMap,
    readers: InputReaders,
) -> Result<BTreeMap<String, ObjSummary>, AdmissionError> {
    let mut summaries = BTreeMap::new();
    for (id, reader) in readers {
        let identity = &inputs[&id];
        let mut reader = HashingReader::new(reader, identity.byte_length.saturating_add(1));
        let permit = ValidationPermit::acquire().map_err(map_obj_error)?;
        let deadline = Instant::now() + VALIDATION_WALL_BUDGET;
        let validation = validate_obj_in(&mut reader, deadline, &permit);
        if validation == Err(ObjError::Deadline) {
            return Err(AdmissionError::CapacityExceeded);
        }
        read_until_done(&mut reader, deadline, |_| {})?;
        verify_integrity(reader, identity)?;
        summaries.insert(id, validation.map_err(map_obj_error)?);
    }
    Ok(summaries)
}

fn validate_typed_inputs(
    inputs: &VerifiedInputMap,
    readers: InputReaders,
    opencv_inputs: &BTreeSet<&str>,
    whole_mesh: bool,
) -> Result<BTreeMap<String, InspectedMedia>, AdmissionError> {
    let mut inspected = BTreeMap::new();
    let deadline = Instant::now() + VALIDATION_WALL_BUDGET;
    for (id, reader) in readers {
        let identity = &inputs[&id];
        let mut reader = HashingReader::new(reader, identity.byte_length.saturating_add(1));
        if identity.media_type == "application/octet-stream" {
            read_until_done(&mut reader, deadline, |_| {})?;
            verify_integrity(reader, identity)?;
            inspected.insert(id, InspectedMedia::OctetStream);
            continue;
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(identity.byte_length as usize + 1)
            .map_err(|_| AdmissionError::CapacityExceeded)?;
        read_until_done(&mut reader, deadline, |batch| {
            bytes.extend_from_slice(batch)
        })?;
        verify_integrity(reader, identity)?;
        let media = if whole_mesh {
            crate::domain::media::parse_whole_mesh_until(&bytes, deadline)
                .map(crate::submission::media::mesh)
        } else {
            inspect_input_for_admission(
                &identity.media_type,
                &bytes,
                deadline,
                opencv_inputs.contains(id.as_str()),
            )
        }
        .map_err(|error| match error {
            MediaError::Invalid => AdmissionError::InvalidInput,
            MediaError::Deadline => AdmissionError::CapacityExceeded,
        })?;
        inspected.insert(id, media);
    }
    Ok(inspected)
}

fn read_until_done(
    reader: &mut HashingReader<impl Read>,
    deadline: Instant,
    mut inspect: impl FnMut(&[u8]),
) -> Result<(), AdmissionError> {
    let mut batch = [0u8; 8192];
    while reader.remaining > 0 {
        check_deadline(deadline).map_err(map_obj_error)?;
        let bytes = reader
            .read(&mut batch)
            .map_err(|_| AdmissionError::StorageIntegrityFault)?;
        if bytes == 0 {
            break;
        }
        inspect(&batch[..bytes]);
    }
    check_deadline(deadline).map_err(map_obj_error)
}

fn verify_integrity(
    reader: HashingReader<impl Read>,
    identity: &InputIdentity,
) -> Result<(), AdmissionError> {
    if reader.bytes != identity.byte_length
        || digest_hex(&reader.hasher.finalize()) != identity.sha256.as_str()
    {
        return Err(AdmissionError::StorageIntegrityFault);
    }
    Ok(())
}

fn map_constraint_error(error: crate::domain::SubmissionError) -> AdmissionError {
    match error.code {
        ErrorCode::UnsupportedParameter => AdmissionError::UnsupportedParameter,
        ErrorCode::RequiredFeatureUnsupported => AdmissionError::RequiredFeatureUnsupported,
        ErrorCode::CapacityExceeded => AdmissionError::CapacityExceeded,
        ErrorCode::InputUnavailable => AdmissionError::InputUnavailable,
        _ => AdmissionError::InvalidInput,
    }
}

fn metadata_size(
    resolved: &ResolvedJob,
    binding: &BindingMetadata<'_>,
) -> Result<(usize, usize), AdmissionError> {
    let binding_bytes = serde_json::to_vec(binding)
        .map_err(|_| AdmissionError::CapacityExceeded)?
        .len();
    let snapshot_bytes = response_fit_bytes(resolved)?;
    let event_bytes = serde_json::to_vec(&AcceptanceEventFit {
        job_id: "job_ffffffffffffffffffffffffffffffff",
        acceptance_sequence: i64::MAX,
        snapshot_revision: u64::MAX,
    })
    .map_err(|_| AdmissionError::CapacityExceeded)?
    .len();
    let metadata_bytes = snapshot_bytes
        .checked_add(binding_bytes)
        .and_then(|size| size.checked_add(event_bytes))
        .ok_or(AdmissionError::CapacityExceeded)?;
    Ok((binding_bytes, metadata_bytes))
}

fn response_fit_bytes(resolved: &ResolvedJob) -> Result<usize, AdmissionError> {
    let job_id = JobId::parse("job_ffffffffffffffffffffffffffffffff")
        .map_err(|_| AdmissionError::CapacityExceeded)?;
    let timestamp =
        TimestampMs::new(i64::MAX as u64).map_err(|_| AdmissionError::CapacityExceeded)?;
    let receipt = AcceptanceReceipt {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        accepted: true,
        job_id: job_id.clone(),
        replayed: false,
        acceptance_sequence: i64::MAX,
        snapshot_revision: u64::MAX,
        resolved: resolved.clone(),
    };
    let receipt_bytes = serde_json::to_vec(&receipt)
        .map_err(|_| AdmissionError::CapacityExceeded)?
        .len();
    let snapshot = JobSnapshot {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        summary: JobSummary {
            job_id,
            acceptance_sequence: i64::MAX,
            snapshot_revision: u64::MAX,
            state: JobState::Queued,
            blockers: vec!["execution_not_implemented".to_owned()],
            created_at_ms: timestamp,
        },
        resolved: resolved.clone(),
        storage_status: StorageStatus::Verified,
        attempt_id: None,
        result_id: None,
    };
    let show_bytes = serde_json::to_vec(&snapshot)
        .map_err(|_| AdmissionError::CapacityExceeded)?
        .len();
    Ok(receipt_bytes.max(show_bytes))
}

fn map_obj_error(error: ObjError) -> AdmissionError {
    match error {
        ObjError::Capacity | ObjError::LimitExceeded | ObjError::TooLarge => {
            AdmissionError::CapacityExceeded
        }
        ObjError::Deadline => AdmissionError::CapacityExceeded,
        ObjError::InvalidUtf8 | ObjError::InvalidGrammar => AdmissionError::InvalidInput,
    }
}

fn digest_hex(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut value = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(value, "{byte:02x}");
    }
    value
}

struct HashingReader<R> {
    reader: R,
    hasher: Sha256,
    bytes: u64,
    remaining: u64,
}

impl<R> HashingReader<R> {
    fn new(reader: R, maximum: u64) -> Self {
        Self {
            reader,
            hasher: Sha256::new(),
            bytes: 0,
            remaining: maximum,
        }
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.remaining == 0 {
            return Ok(0);
        }
        let allowed = usize::try_from(self.remaining.min(buffer.len() as u64))
            .map_err(|_| io::Error::other("input read length overflow"))?;
        let length = self.reader.read(&mut buffer[..allowed])?;
        self.hasher.update(&buffer[..length]);
        self.bytes = self
            .bytes
            .checked_add(length as u64)
            .ok_or_else(|| io::Error::other("input length overflow"))?;
        self.remaining -= length as u64;
        Ok(length)
    }
}

#[derive(Serialize)]
struct BindingMetadata<'a> {
    canonicalization_version: i64,
    fingerprint: String,
    original_inputs: &'a BTreeMap<String, InputIdentity>,
}

#[derive(Serialize)]
struct AcceptanceEventFit {
    job_id: &'static str,
    acceptance_sequence: i64,
    snapshot_revision: u64,
}

#[cfg(all(test, feature = "test-support"))]
#[path = "admission_tests.rs"]
mod tests;
