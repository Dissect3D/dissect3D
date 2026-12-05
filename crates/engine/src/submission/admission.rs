//! Bounded fresh-request admission facts retained through atomic acceptance.

use super::constraints::{
    evaluate_constraints, validate_and_resolve_parameters, validate_input_representations,
    validate_inputs_against_schema,
};
#[cfg(all(test, feature = "test-support"))]
use super::equivalence::CanonicalizationVersion;
use super::equivalence::{CanonicalSubmission, VerifiedInputMap};
use super::media::{InspectedMedia, inspect_input_bytes};
use super::obj::{
    ObjError, ObjSummary, VALIDATION_WALL_BUDGET, ValidationPermit, check_deadline, validate_obj_in,
};
use super::schema::{
    fixture_schema_for_binding, resolve_parameters, schema_for_binding, validate_fixture_inputs,
    validate_known_schemas,
};
use crate::domain::media::MediaError;
use crate::store::{inputs::PinnedInputSet, retry::PreparedRetrySelection};
#[cfg(feature = "test-support")]
use crate::submission_fixture::PreparedReadiness as FixtureReadiness;
use crate::support::{Catalog, DiscoveryError, ResolvedSelection, Selection};
use dissect3d_api::{
    AcceptanceReceipt, AdapterSnapshot, AssetSnapshot, CodeSnapshot, ErrorCode, InputIdentity,
    JobId, JobRequest, JobSnapshot, JobState, JobSummary, PART_SET_VALIDATOR_ID,
    PART_SET_VALIDATOR_REVISION, PatchSnapshot, PreparedReadiness, ResolvedJob, SchemaSnapshot,
    SelectionSnapshot, StorageStatus, SubmittedTask, TimestampMs, ValidationEvidence,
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
pub(super) const METADATA_BYTES_MAX: usize = 262_144;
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

pub(crate) struct AdmissionCandidate {
    pub(crate) canonical: CanonicalSubmission,
    pub(crate) resolved: ResolvedJob,
    pub(crate) original_inputs: BTreeMap<String, InputIdentity>,
    pub(crate) request_bytes: usize,
    pub(crate) binding_bytes: usize,
    pub(crate) metadata_bytes: usize,
    pub(crate) response_bytes: usize,
    validated: ValidatedInputs,
    _pinned_inputs: PinnedInputSet,
}

enum ValidatedInputs {
    Fixture(BTreeMap<String, ObjSummary>),
    Typed(BTreeMap<String, InspectedMedia>),
}

impl AdmissionCandidate {
    pub(crate) fn has_complete_input_validation(&self) -> bool {
        match &self.validated {
            ValidatedInputs::Fixture(values) => values.keys().eq(self.original_inputs.keys()),
            ValidatedInputs::Typed(values) => values.keys().eq(self.original_inputs.keys()),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedAdmission {
    resolved: ResolvedSelection,
    readiness: PreparedReadiness,
}

impl PreparedAdmission {
    /// An exact resolution and verified readiness bind the prepared artifact.
    #[cfg(feature = "test-support")]
    pub(crate) fn from_verified_fixture(value: &FixtureReadiness) -> Self {
        Self::from_verified_profile(value.resolved.clone(), value.snapshot.clone())
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn from_verified_profile(
        resolved: ResolvedSelection,
        readiness: PreparedReadiness,
    ) -> Self {
        Self {
            resolved,
            readiness,
        }
    }

    /// Whether a retained resolution is exactly the one currently prepared:
    /// the same selection snapshot and readiness. Nothing is re-resolved.
    #[cfg(feature = "test-support")]
    pub(crate) fn covers(&self, resolved: &ResolvedJob) -> bool {
        resolved.selection == selection_snapshot(&self.resolved)
            && resolved.readiness == self.readiness
    }

    pub(crate) fn retry_selection(&self) -> PreparedRetrySelection {
        PreparedRetrySelection {
            selection: selection_snapshot(&self.resolved),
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
    pub(super) fn for_request(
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

    pub(super) fn retry_selections(&self) -> Vec<PreparedRetrySelection> {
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
    let task = dissect3d_api::TaskKey::new(&request.task.id, &request.task.version)
        .map_err(|_| AdmissionError::UnsupportedSelection)?;
    catalog
        .resolve(&Selection {
            support_ref: request.support_ref.clone(),
            task,
            runtime_ref: request.runtime_ref.clone(),
            variant: request.variant.clone(),
        })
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
    let validator = &task_binding.binding["validator"];
    let part_set = validator["id"] == PART_SET_VALIDATOR_ID
        && validator["revision"] == PART_SET_VALIDATOR_REVISION;
    let effective_parameters = if part_set {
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
            || validator["id"] != dissect3d_api::TEST_OUTPUT_VALIDATOR_ID
            || validator["revision"] != dissect3d_api::TEST_OUTPUT_VALIDATOR_REVISION
        {
            return Err(AdmissionError::UnsupportedSelection);
        }
        let input = fixture_schema_for_binding(task_binding, "input_schema")?;
        let parameters = fixture_schema_for_binding(task_binding, "parameter_schema")?;
        let output = fixture_schema_for_binding(task_binding, "output_schema")?;
        validate_known_schemas(input, parameters, output)?;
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
    check_input_sizes(&resolved_inputs, part_set)?;

    let validated = if part_set {
        let schema = schema_for_binding(task_binding, "input_schema")?;
        validate_inputs_against_schema(schema, &resolved_inputs).map_err(map_constraint_error)?;
        let inspected = validate_typed_inputs(&identities, input_readers)?;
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
        let variant = model.declaration["variants"]
            .as_array()
            .and_then(|variants| {
                variants
                    .iter()
                    .find(|variant| variant["id"] == resolved_selection.variant)
            })
            .ok_or(AdmissionError::UnsupportedSelection)?;
        for declaration in [&task_binding.binding, variant] {
            let constraints = declaration["constraints"]
                .as_array()
                .ok_or(AdmissionError::RequiredFeatureUnsupported)?;
            evaluate_constraints(constraints, &inspected_roles, &effective_parameters)
                .map_err(map_constraint_error)?;
        }
        ValidatedInputs::Typed(inspected)
    } else {
        ValidatedInputs::Fixture(validate_fixture_media(&identities, input_readers)?)
    };

    let submitted = match execution {
        Some(policy) => {
            super::equivalence::SubmittedJobRequest::Execution(dissect3d_api::ExecutionJobRequest {
                request: request.clone(),
                execution: policy.clone(),
            })
        }
        None => super::equivalence::SubmittedJobRequest::Legacy(request.clone()),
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
        selection: selection_snapshot(&resolved_selection),
        effective_parameters,
        inputs: resolved_inputs,
        readiness: prepared.readiness.clone(),
        validation: vec![ValidationEvidence {
            validator_id: if part_set {
                PART_SET_VALIDATOR_ID
            } else {
                dissect3d_api::TEST_OUTPUT_VALIDATOR_ID
            }
            .to_owned(),
            revision: if part_set {
                PART_SET_VALIDATOR_REVISION
            } else {
                dissect3d_api::TEST_OUTPUT_VALIDATOR_REVISION
            }
            .to_owned(),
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

    Ok(AdmissionCandidate {
        canonical,
        resolved,
        original_inputs,
        request_bytes,
        binding_bytes,
        metadata_bytes,
        response_bytes,
        validated,
        _pinned_inputs: pinned_inputs,
    })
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
                    || identity.byte_length > super::obj::MAX_BYTES as u64))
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
        let media = inspect_input_bytes(&identity.media_type, &bytes, deadline).map_err(
            |error| match error {
                MediaError::Invalid => AdmissionError::InvalidInput,
                MediaError::Deadline => AdmissionError::CapacityExceeded,
            },
        )?;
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

fn map_constraint_error(error: super::SubmissionError) -> AdmissionError {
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

fn selection_snapshot(selection: &ResolvedSelection) -> SelectionSnapshot {
    SelectionSnapshot {
        support_id: selection.support_id.clone(),
        support_ref: selection.support_ref.clone(),
        support_sha256: selection.support_sha256.clone(),
        code: CodeSnapshot {
            upstream_repository: selection.code.upstream_repository.clone(),
            upstream_revision: selection.code.upstream_revision.clone(),
            executed_repository: selection.code.executed_repository.clone(),
            executed_revision: selection.code.executed_revision.clone(),
            patches: selection
                .code
                .patches
                .iter()
                .map(|patch| PatchSnapshot {
                    id: patch.id.clone(),
                    sha256: patch.sha256.clone(),
                })
                .collect(),
            build_provenance: selection.code.build_provenance.clone(),
        },
        adapter: AdapterSnapshot {
            id: selection.adapter.id.clone(),
            revision: selection.adapter.revision.clone(),
            sha256: selection.adapter.sha256.clone(),
            interface_version: selection.adapter.interface_version.clone(),
            required_worker_features: selection.adapter.required_worker_features.clone(),
        },
        assets: selection
            .assets
            .iter()
            .map(|asset| AssetSnapshot {
                id: asset.id.clone(),
                kind: asset.kind.clone(),
                source: asset.source.clone(),
                revision: asset.revision.clone(),
                sha256: asset.sha256.clone(),
                byte_length: asset.byte_length,
                prerequisites: asset.prerequisites.clone(),
                rights_id: asset.rights_id.clone(),
            })
            .collect(),
        task_binding_id: selection.task_binding_id.clone(),
        task: SubmittedTask {
            id: selection.task.id().to_owned(),
            version: selection.task.version().to_owned(),
        },
        schemas: selection
            .schemas
            .iter()
            .map(|schema| SchemaSnapshot {
                id: schema.id.clone(),
                version: schema.version.clone(),
                sha256: schema.sha256.clone(),
            })
            .collect(),
        runtime_id: selection.runtime_id.clone(),
        runtime_ref: selection.runtime_ref.clone(),
        runtime_sha256: selection.runtime_sha256.clone(),
        variant: selection.variant.clone(),
    }
}

fn response_fit_bytes(resolved: &ResolvedJob) -> Result<usize, AdmissionError> {
    let job_id = JobId::parse("job_ffffffffffffffffffffffffffffffff")
        .map_err(|_| AdmissionError::CapacityExceeded)?;
    let timestamp =
        TimestampMs::new(i64::MAX as u64).map_err(|_| AdmissionError::CapacityExceeded)?;
    let receipt = AcceptanceReceipt {
        api_version: "1.0".to_owned(),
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
        api_version: "1.0".to_owned(),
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
