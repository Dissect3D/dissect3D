//! Bounded caller preparation and actor-only atomic queued acceptance.

use super::admission::{
    AcceptancePolicy, AdmissionEpoch, Freshness, Result, check_growth_capacity, commit_fresh,
    input_identity, invalid_store, next_sequence_with_space, read_now, record_acceptance,
};
use super::inputs::observe_wall_time_at;
use super::*;
use crate::domain::{
    SubmissionError,
    equivalence::{SubmittedJobRequest, VerifiedInputMap},
};
use crate::queued_admission::verified::VerifiedCandidate;
use dissect3d_api::{AcceptanceReceipt, ErrorCode, JobId, ResolvedJob};

pub(crate) type AdmissionCandidate = VerifiedCandidate<super::inputs::PinnedInputSet>;

// Preparation is synchronous on an already-blocking caller, never the SQL actor.
// Two permits bound retained snapshots and work, including abandoned async callers.
#[derive(Clone, PartialEq, Eq)]
struct Binding {
    version: i64,
    fingerprint: Vec<u8>,
    originals: String,
    job_id: String,
    sequence: i64,
    resolved: String,
}
pub(super) struct ReadState {
    auth: AuthContext,
    key: IdempotencyKey,
    submitted: SubmittedJobRequest,
    epoch: AdmissionEpoch,
    binding: Option<Binding>,
    identities: VerifiedInputMap,
}
fn binding(db: &Connection, client: &ClientId, key: &IdempotencyKey) -> Result<Option<Binding>> {
    let binding = sql(db
        .query_row(
            "SELECT b.canonicalization_version,b.fingerprint,b.original_inputs_json,b.job_id,
                    j.acceptance_sequence,j.resolved_json
             FROM submission_bindings b
             JOIN jobs j ON j.job_id=b.job_id AND j.client_id=b.client_id
             WHERE b.client_id=?1 AND b.operation='jobs.submit' AND b.idempotency_key=?2",
            rusqlite::params![client.as_str(), key.as_str()],
            |r| {
                Ok(Binding {
                    version: r.get(0)?,
                    fingerprint: r.get(1)?,
                    originals: r.get(2)?,
                    job_id: r.get(3)?,
                    sequence: r.get(4)?,
                    resolved: r.get(5)?,
                })
            },
        )
        .optional())?;
    if binding
        .as_ref()
        .is_some_and(|b| !matches!(b.version, 1 | 2))
    {
        return Err(invalid_store());
    }
    Ok(binding)
}
pub(super) fn read_state(
    db: &mut Connection,
    auth: AuthContext,
    key: IdempotencyKey,
    submitted: SubmittedJobRequest,
    epoch: AdmissionEpoch,
) -> Result<ReadState> {
    // A read-only snapshot: the authoritative clock write and expiry recheck
    // happen in `finish`. Reading max(now, last observed) keeps expiry monotonic.
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Deferred))?;
    require_active_grant(&tx, &auth, "jobs.submit")?;
    let binding = binding(&tx, &auth.client_id, &key)?;
    let now = read_now(&tx)?;
    let mut identities = VerifiedInputMap::new();
    for input in submitted.base().inputs.values().flatten() {
        if !identities.contains_key(input.input_id.as_str()) {
            match input_identity(&tx, &auth, &input.input_id, now) {
                Ok(identity) => {
                    identities.insert(input.input_id.as_str().to_owned(), identity);
                }
                Err(e)
                    if e.code == ErrorCode::InputUnavailable
                        || e.code == ErrorCode::DataDeleted => {}
                Err(e) => return Err(e),
            }
        }
    }
    sql(tx.commit())?;
    Ok(ReadState {
        auth,
        key,
        submitted,
        epoch,
        binding,
        identities,
    })
}
/// The snapshot, canonical comparison and verifier-issued candidate travel together.
pub(super) struct CommitSubmission {
    state: ReadState,
    candidate: Option<Arc<AdmissionCandidate>>,
    observed_at: Instant,
    outcome: Result<Outcome>,
}

#[cfg(all(test, feature = "test-support"))]
impl CommitSubmission {
    pub(super) fn age_observation_for_test(&mut self) {
        self.observed_at = Instant::now() - Duration::from_secs(1);
    }
}

pub(super) enum CommitOutcome {
    Stale,
    Unbound,
    Replayed(Box<AcceptanceReceipt>),
    Accepted(Box<AcceptanceReceipt>),
}

impl CommitOutcome {
    pub(super) fn into_settled_receipt(self) -> Option<Option<AcceptanceReceipt>> {
        match self {
            Self::Stale => None,
            Self::Unbound => Some(None),
            Self::Replayed(receipt) | Self::Accepted(receipt) => Some(Some(*receipt)),
        }
    }
}
enum Outcome {
    /// A replay receipt (or none), plus replacement-input identities to recheck.
    Probe(Option<Box<AcceptanceReceipt>>, VerifiedInputMap),
    Fresh(Box<Fresh>),
}
struct Fresh {
    receipt: AcceptanceReceipt,
    resolved: String,
    originals: String,
    binding_bytes: usize,
    event_bytes: usize,
    snapshot_bytes: usize,
    response_bytes: usize,
    lifecycle_bytes: usize,
    free: u64,
}

pub(super) fn prepare(
    root: &OwnedRoot,
    candidate: Option<Arc<AdmissionCandidate>>,
    state: ReadState,
) -> CommitSubmission {
    let mut observed_at = Instant::now();
    let outcome = match (&state.binding, candidate.as_deref()) {
        (Some(binding), _) => replay_outcome(binding, &state.submitted, &state.identities),
        (None, None) => Ok(Outcome::Probe(None, VerifiedInputMap::new())),
        (None, Some(candidate)) => fresh_outcome(
            root,
            &state.auth,
            &state.key,
            &state.submitted,
            candidate,
            &mut observed_at,
        ),
    };
    CommitSubmission {
        state,
        candidate,
        observed_at,
        outcome,
    }
}

/// Compare a retained binding with this request; never allocates fresh facts.
fn replay_outcome(
    binding: &Binding,
    submitted: &SubmittedJobRequest,
    identities: &VerifiedInputMap,
) -> Result<Outcome> {
    if binding.version != submitted.version() {
        return Err(if submitted.version() == 1 {
            ErrorCode::IncompatibleContract
        } else {
            ErrorCode::IdempotencyConflict
        }
        .into());
    }
    let originals: VerifiedInputMap =
        dissect3d_api::decode_submission_json(binding.originals.as_bytes(), 16_384)
            .map_err(|_| invalid_store())?;
    let mut verified = VerifiedInputMap::new();
    let mut current = VerifiedInputMap::new();
    for input in submitted.base().inputs.values().flatten() {
        let id = input.input_id.as_str();
        let identity = if let Some(identity) = originals.get(id) {
            identity.clone()
        } else {
            let identity = identities
                .get(id)
                .ok_or_else(|| SubmissionError::from(ErrorCode::InputUnavailable))?
                .clone();
            current.insert(id.to_owned(), identity.clone());
            identity
        };
        verified.insert(id.to_owned(), identity);
    }
    let canonical = submitted
        .canonicalize(&verified)
        .map_err(|_| SubmissionError::from(ErrorCode::InvalidRequest))?;
    if canonical.fingerprint.as_slice() != binding.fingerprint {
        return Err(ErrorCode::IdempotencyConflict.into());
    }
    Ok(Outcome::Probe(Some(Box::new(receipt(binding)?)), current))
}

type Lookup = Result<Option<dissect3d_api::ExecutionAcceptance>>;
impl Store {
    pub(crate) fn lookup_receipt(
        &self,
        auth: AuthContext,
        request: dissect3d_api::JobRecoveryRequest,
    ) -> Lookup {
        self.request(|reply| Command::LookupReceipt(auth, request, reply))
    }
}

/// A lookup has no admission path and never changes the authenticated identity.
pub(super) fn lookup_receipt(
    db: &Connection,
    auth: &AuthContext,
    request: dissect3d_api::JobRecoveryRequest,
) -> Lookup {
    require_active_grant(db, auth, dissect3d_api::OWNER_READ_GRANT)?;
    if let Some(source) = request.source {
        return retry::recover(db, &request.client_id, &request.key, &source);
    }
    binding(db, &request.client_id, &request.key)?
        .as_ref()
        .map(|b| receipt(b).map(Into::into))
        .transpose()
}

fn receipt(binding: &Binding) -> Result<AcceptanceReceipt> {
    let resolved: ResolvedJob =
        dissect3d_api::decode_submission_json(binding.resolved.as_bytes(), 262_144)
            .map_err(|_| invalid_store())?;
    let receipt = AcceptanceReceipt {
        api_version: dissect3d_api::API_VERSION.into(),
        accepted: true,
        job_id: JobId::parse(&binding.job_id).map_err(|_| invalid_store())?,
        replayed: true,
        acceptance_sequence: binding.sequence,
        snapshot_revision: 1,
        resolved,
    };
    receipt.validate().map_err(|_| invalid_store())?;
    Ok(receipt)
}

/// Caller-side budgets and the free-space observation for a fresh acceptance.
fn fresh_outcome(
    root: &OwnedRoot,
    auth: &AuthContext,
    key: &IdempotencyKey,
    submitted: &SubmittedJobRequest,
    candidate: &AdmissionCandidate,
    observed_at: &mut Instant,
) -> Result<Outcome> {
    let candidate = candidate.facts();
    if submitted
        .canonicalize(&candidate.original_inputs)
        .map_err(|_| SubmissionError::from(ErrorCode::InvalidRequest))?
        != candidate.canonical
    {
        return Err(ErrorCode::InvalidRequest.into());
    }
    // The actor assigns the sequence at finish. Size every budget with the
    // maximum-width value, as for the timestamp below.
    let sequence = i64::MAX;
    let job_id = JobId::parse(random_id("job_")?).map_err(|_| invalid_store())?;
    let receipt = AcceptanceReceipt {
        api_version: dissect3d_api::API_VERSION.into(),
        accepted: true,
        job_id: job_id.clone(),
        replayed: false,
        acceptance_sequence: sequence,
        snapshot_revision: 1,
        resolved: candidate.resolved.clone(),
    };
    receipt.validate().map_err(|_| invalid_store())?;
    let resolved = serde_json::to_string(&candidate.resolved).map_err(|_| invalid_store())?;
    let originals =
        serde_json::to_string(&candidate.original_inputs).map_err(|_| invalid_store())?;
    let binding_bytes = serde_json::to_vec(&serde_json::json!({
        "client_id": auth.client_id,
        "operation": "jobs.submit",
        "key": key,
        "job_id": job_id,
        "canonicalization_version": submitted.version(),
        "fingerprint": digest_hex(&candidate.canonical.fingerprint),
        "original_inputs": candidate.original_inputs,
    }))
    .map_err(|_| invalid_store())?
    .len();
    let event_bytes = event_bytes(&job_id, sequence)?;
    // The final timestamp is not known yet. Use the maximum valid wire width
    // for the response budget, while the transaction records its fresh time.
    let snapshot_bytes = snapshot_bytes(&job_id, sequence, &candidate.resolved)?;
    let response_bytes = serde_json::to_vec(&receipt)
        .map_err(|_| invalid_store())?
        .len();
    let lifecycle_bytes = if submitted.version() == 2 {
        lifecycle_bytes(&submitted.execution())?
    } else {
        0
    };
    *observed_at = Instant::now();
    let free = root
        .available_space_bytes()
        .map_err(|_| SubmissionError::from(ErrorCode::StorageUnavailable))?;
    Ok(Outcome::Fresh(Box::new(Fresh {
        receipt,
        resolved,
        originals,
        binding_bytes,
        event_bytes,
        snapshot_bytes,
        response_bytes,
        lifecycle_bytes,
        free,
    })))
}

/// Encoded acceptance event size for metadata budgets.
pub(super) fn event_bytes(job_id: &JobId, sequence: i64) -> Result<usize> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "job_id": job_id,
        "acceptance_sequence": sequence,
        "snapshot_revision": 1,
    }))
    .map_err(|_| invalid_store())?
    .len())
}

/// Encoded queued snapshot size at the maximum timestamp width.
pub(super) fn snapshot_bytes(
    job_id: &JobId,
    sequence: i64,
    resolved: &ResolvedJob,
) -> Result<usize> {
    let snapshot = dissect3d_api::JobSnapshot {
        api_version: dissect3d_api::API_VERSION.into(),
        summary: super::jobs::summary(job_id.as_str().to_owned(), sequence, i64::MAX)?,
        resolved: resolved.clone(),
        storage_status: dissect3d_api::StorageStatus::Verified,
        attempt_id: None,
        result_id: None,
    };
    Ok(serde_json::to_vec(&snapshot)
        .map_err(|_| invalid_store())?
        .len())
}

/// Lifecycle allowance for an execution-aware job and its policy.
pub(super) fn lifecycle_bytes(policy: &impl serde::Serialize) -> Result<usize> {
    Ok(2048
        + serde_json::to_vec(policy)
            .map_err(|_| invalid_store())?
            .len())
}

/// Actor state the final transaction is judged against.
pub(super) struct ActorTurn<'a> {
    pub(super) root: &'a OwnedRoot,
    pub(super) epoch: AdmissionEpoch,
    pub(super) policy: AcceptancePolicy,
}

pub(super) fn finish(
    connection: &mut Connection,
    turn: ActorTurn<'_>,
    commit: CommitSubmission,
) -> Result<CommitOutcome> {
    let CommitSubmission {
        state:
            ReadState {
                auth: context,
                key,
                submitted,
                binding: original_binding,
                epoch,
                ..
            },
        candidate,
        observed_at,
        outcome,
    } = commit;
    let transaction = sql(connection.transaction_with_behavior(TransactionBehavior::Immediate))?;
    require_active_grant(&transaction, &context, "jobs.submit")?;
    if binding(&transaction, &context.client_id, &key)? != original_binding {
        return Ok(CommitOutcome::Stale);
    }
    let freshness = Freshness {
        root: turn.root,
        read: epoch,
        current: turn.epoch,
        observed_at,
    };
    if original_binding.is_none() && candidate.is_some() && freshness.stale_at_entry() {
        return Ok(CommitOutcome::Stale);
    }
    let prepared = match outcome? {
        Outcome::Probe(receipt, current) => {
            // Nothing to recheck means no clock write and no write commit.
            if !current.is_empty() {
                let now = observe_wall_time_at(&transaction, now_ms()?)?;
                for identity in current.values() {
                    if input_identity(&transaction, &context, &identity.input_id, now)? != *identity
                    {
                        return Err(ErrorCode::InputUnavailable.into());
                    }
                }
            }
            sql(transaction.commit())?;
            return Ok(receipt.map_or(CommitOutcome::Unbound, CommitOutcome::Replayed));
        }
        Outcome::Fresh(prepared) => *prepared,
    };
    let candidate = candidate.ok_or_else(invalid_store)?;
    let AcceptancePolicy {
        stopping,
        fail_commit,
        response_limit,
        limits,
    } = turn.policy;
    if stopping {
        return Err(ErrorCode::EngineStopping.into());
    }
    let facts = candidate.facts();
    if facts.request_bytes > 65_536
        || facts.binding_bytes > 16_384
        || facts.metadata_bytes > limits.metadata_bytes
        || facts.response_bytes > response_limit.min(262_144)
    {
        return Err(ErrorCode::CapacityExceeded.into());
    }
    if let Some(revision) = &facts.installed_catalog_revision
        && !super::preparation::matches_installed_job(&transaction, &facts.resolved, revision)
            .map_err(|_| invalid_store())?
    {
        return Err(ErrorCode::NotPrepared.into());
    }
    if !candidate.has_complete_input_validation() {
        return Err(ErrorCode::InvalidInput.into());
    }
    let now = observe_wall_time_at(&transaction, now_ms()?)?;
    for identity in facts.original_inputs.values() {
        if input_identity(&transaction, &context, &identity.input_id, now)? != *identity {
            return Err(ErrorCode::InputUnavailable.into());
        }
    }
    let reserved = check_growth_capacity(&transaction, &limits, facts.original_inputs.values())?;
    let Some(sequence) =
        next_sequence_with_space(&transaction, &freshness, prepared.free, reserved, &limits)?
    else {
        return Ok(CommitOutcome::Stale);
    };
    if prepared.binding_bytes > 16_384 {
        return Err(CoreError::CapacityExceeded("job_metadata_bytes_max").into());
    }
    if prepared.response_bytes > response_limit.min(262_144)
        || prepared.snapshot_bytes > response_limit.min(262_144)
    {
        return Err(ErrorCode::CapacityExceeded.into());
    }
    if prepared.snapshot_bytes
        + prepared.binding_bytes
        + prepared.event_bytes
        + prepared.lifecycle_bytes
        > limits.metadata_bytes
    {
        return Err(CoreError::CapacityExceeded("job_metadata_bytes_max").into());
    }
    let mut receipt = prepared.receipt;
    receipt.acceptance_sequence = sequence;
    let job_id = receipt.job_id.as_str();
    sql(transaction.execute(
        "INSERT INTO jobs VALUES(?1,?2,?3,?4,?5,'verified')",
        rusqlite::params![
            job_id,
            context.client_id.as_str(),
            sequence,
            now,
            prepared.resolved
        ],
    ))?;
    sql(transaction.execute(
        "INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms,timeout_ms)
         VALUES(?1,1,'queued','queued','confirmed',?2,?3)",
        rusqlite::params![
            job_id,
            now,
            submitted
                .execution()
                .and_then(|p| p.timeout_ms)
                .map(|ms| ms as i64)
        ],
    ))?;
    sql(transaction.execute(
        "INSERT INTO submission_bindings VALUES(?1,'jobs.submit',?2,?3,?6,?4,?5)",
        rusqlite::params![
            context.client_id.as_str(),
            key.as_str(),
            job_id,
            facts.canonical.fingerprint.as_slice(),
            prepared.originals,
            submitted.version()
        ],
    ))?;
    for identity in facts.original_inputs.values() {
        sql(transaction.execute(
            "INSERT INTO job_inputs VALUES(?1,?2)",
            rusqlite::params![job_id, identity.input_id.as_str()],
        ))?;
    }
    record_acceptance(&transaction, job_id, sequence)?;
    Ok(
        commit_fresh(transaction, &freshness, fail_commit)?.map_or(CommitOutcome::Stale, |()| {
            CommitOutcome::Accepted(Box::new(receipt))
        }),
    )
}
