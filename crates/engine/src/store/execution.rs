//! Store-owned execution transactions. No scheduler or public activation lives here.
use super::qualification_observations as qualification;
use super::*;
use crate::domain::attempt_outcome::StopIntent;
use dissect3d_api::JobId;
use std::collections::{BTreeSet, HashMap, HashSet};

/// This clock is never serialized or reconstructed after restart.
#[derive(Debug)]
pub(crate) struct AttemptTiming {
    started: Instant,
    deadline: Option<Instant>,
}
impl AttemptTiming {
    #[cfg(test)]
    pub(crate) fn for_validation_test() -> Self {
        Self {
            started: Instant::now(),
            deadline: None,
        }
    }
    /// Test-only record, as the Store would register it at dispatch.
    #[cfg(test)]
    pub(crate) fn for_supervision_test(timeout: Option<Duration>) -> Self {
        let started = Instant::now();
        Self {
            started,
            deadline: timeout.map(|t| started + t),
        }
    }
    pub(crate) fn expired(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }
    pub(crate) fn started(&self) -> Instant {
        self.started
    }
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

#[derive(Clone)]
pub(crate) struct DispatchRequest {
    pub(crate) job_id: JobId,
    pub(crate) expected_revision: i64,
    /// Exact captured bytes obtained from Store, never a newly resolved profile.
    pub(crate) resolved_json: String,
    pub(crate) resources: Vec<String>,
}
impl DispatchRequest {
    fn validate(&self) -> Result<(), CoreError> {
        if self.expected_revision < 1
            || self.expected_revision == i64::MAX
            || self.resolved_json.len() > 262_144
            || self.resources.is_empty()
            || self.resources.len() > 16
            || self.resources.iter().any(|r| {
                r.is_empty()
                    || r.len() > 128
                    || !r
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            })
        {
            return Err(CoreError::Conflict);
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub(crate) struct DispatchRecord {
    pub(crate) job_id: JobId,
    pub(crate) attempt_id: String,
    pub(crate) session_id: String,
    pub(crate) grant_id: String,
    pub(crate) resolved_json: String,
    pub(crate) resources: Vec<String>,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) timing: Arc<AttemptTiming>,
    /// The evidence-backed grant, when dispatch carried fresh evidence.
    pub(crate) allocation: Option<super::allocations::AllocationGrant>,
    pub(crate) readiness_witness: Option<Arc<crate::domain::preparation::DispatchReadinessWitness>>,
}
/// One queued job as the dispatcher sees it, in acceptance order. Reading it
/// reserves nothing; the dispatch transaction rechecks everything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueuedCandidate {
    pub(crate) job_id: JobId,
    pub(crate) acceptance_sequence: i64,
    pub(crate) snapshot_revision: i64,
    /// Exact captured resolution bytes.
    pub(crate) resolved_json: String,
    /// The captured inputs were last verified intact.
    pub(crate) storage_verified: bool,
}
/// Most queued candidates one read returns.
pub(crate) const CANDIDATE_PAGE: usize = 32;

#[derive(Default)]
pub(crate) struct DeviceReservationFacts {
    pub(crate) held_keys: HashSet<String>,
    pub(crate) ready_checks: HashSet<String>,
}

#[derive(Default)]
pub(super) struct LiveAttempts {
    records: HashMap<String, DispatchRecord>,
    vram_headroom_bytes: u64,
    /// Test-only stand-in for a slow success COMMIT: entered, then release.
    #[cfg(test)]
    hold_commit: Option<(SyncSender<()>, std::sync::mpsc::Receiver<()>)>,
    pub(super) qualification: qualification::QualificationObservations,
}

pub(super) enum ExecutionCommand {
    Dispatch(
        DispatchRequest,
        SyncSender<Result<DispatchRecord, CoreError>>,
    ),
    /// Dispatch with fresh device evidence.
    DispatchWithEvidence(
        DispatchRequest,
        Box<super::allocations::DispatchEvidence>,
        SyncSender<Result<DispatchRecord, CoreError>>,
    ),
    DispatchManaged(
        DispatchRequest,
        Option<Box<super::allocations::DispatchEvidence>>,
        Arc<crate::domain::preparation::DispatchReadinessWitness>,
        SyncSender<Result<DispatchRecord, CoreError>>,
    ),
    Timing(String, SyncSender<Result<Arc<AttemptTiming>, CoreError>>),
    StopIntent(
        super::cleanup::AttemptRef,
        SyncSender<Result<StopIntent, CoreError>>,
    ),
    Cancel(
        AuthContext,
        JobId,
        SyncSender<Result<&'static str, CoreError>>,
    ),
    Cleanup(
        super::cleanup::CleanupReport,
        SyncSender<Result<super::cleanup::CleanupReceipt, CoreError>>,
    ),
    Finalize(
        super::finalize::AttemptFinalization,
        SyncSender<Result<super::finalize::FinalizationReceipt, CoreError>>,
    ),
    Observe(
        super::finalize::AttemptObservation,
        SyncSender<Result<super::cleanup::CleanupReceipt, CoreError>>,
    ),
    Launch(
        super::launch_identity::LaunchRecord,
        SyncSender<Result<(), CoreError>>,
    ),
    StageQualification(
        super::launch_identity::LaunchRecord,
        Box<crate::domain::qualification_observation::CollectedObservation>,
        SyncSender<Result<(), CoreError>>,
    ),
    ReadQualification(AuthContext, JobId, SyncSender<Result<Vec<u8>, CoreError>>),
    CommitPublication(
        Box<super::results_commit::PublicationCommit>,
        SyncSender<Result<super::results_commit::CommitOutcome, CoreError>>,
    ),
    Candidates(
        i64,
        usize,
        SyncSender<Result<Vec<QueuedCandidate>, CoreError>>,
    ),
    DeviceReservationFacts(
        HashSet<String>,
        HashSet<String>,
        SyncSender<Result<DeviceReservationFacts, CoreError>>,
    ),
    /// Earlier instances' attempts with unconfirmed cleanup.
    Recovery(
        Option<super::recovery::RecoveryCursor>,
        SyncSender<Result<Vec<super::recovery::RecoveryCandidate>, CoreError>>,
    ),
    /// Hold the next success COMMIT after its final eligibility check.
    #[cfg(test)]
    HoldNextCommit(SyncSender<()>, std::sync::mpsc::Receiver<()>),
}
impl Store {
    // The scheduler checks readiness, input integrity and eligibility before
    // dispatch. Use dispatch_attempt_with_evidence for a discrete device.
    pub(crate) fn dispatch_attempt(
        &self,
        request: DispatchRequest,
    ) -> Result<DispatchRecord, CoreError> {
        request.validate()?;
        self.request(|reply| Command::Execution(ExecutionCommand::Dispatch(request, reply)))
    }
    /// Dispatch with a fresh sample of one requested device. The
    /// attempt, its reservations and the allocation commit together; the
    /// record's `resources` keep their public-safe IDs.
    pub(crate) fn dispatch_attempt_with_evidence(
        &self,
        request: DispatchRequest,
        evidence: super::allocations::DispatchEvidence,
    ) -> Result<DispatchRecord, CoreError> {
        request.validate()?;
        self.request(|reply| {
            Command::Execution(ExecutionCommand::DispatchWithEvidence(
                request,
                Box::new(evidence),
                reply,
            ))
        })
    }

    pub(crate) fn dispatch_managed_attempt(
        &self,
        request: DispatchRequest,
        evidence: Option<Box<super::allocations::DispatchEvidence>>,
        witness: Arc<crate::domain::preparation::DispatchReadinessWitness>,
    ) -> Result<DispatchRecord, CoreError> {
        request.validate()?;
        self.request(|reply| {
            Command::Execution(ExecutionCommand::DispatchManaged(
                request, evidence, witness, reply,
            ))
        })
    }
    pub(crate) fn cancel_execution_job(
        &self,
        auth: AuthContext,
        job: JobId,
    ) -> Result<&'static str, CoreError> {
        self.request(|reply| Command::Execution(ExecutionCommand::Cancel(auth, job, reply)))
    }
    /// Queued jobs after `after_sequence`, oldest acceptance first.
    pub(crate) fn queued_candidates(
        &self,
        after_sequence: i64,
        limit: usize,
    ) -> Result<Vec<QueuedCandidate>, CoreError> {
        if limit == 0 || limit > CANDIDATE_PAGE {
            return Err(CoreError::Conflict);
        }
        self.request(|reply| {
            Command::Execution(ExecutionCommand::Candidates(after_sequence, limit, reply))
        })
    }
    /// Verify selected holds and immutable readiness in one read-only actor turn.
    pub(crate) fn device_reservation_facts(
        &self,
        keys: HashSet<String>,
        checks: HashSet<String>,
    ) -> Result<DeviceReservationFacts, CoreError> {
        let max = usize::from(super::jobs::MAX_JOB_PAGE);
        if keys.len() > max
            || checks.len() > max
            || keys.iter().chain(&checks).any(|value| value.len() > 128)
        {
            return Err(CoreError::Conflict);
        }
        self.request(|reply| {
            Command::Execution(ExecutionCommand::DeviceReservationFacts(
                keys, checks, reply,
            ))
        })
    }
    /// The committed stop intent of this instance's running attempt: a
    /// durable user cancellation reads as `UserCancel`. Terminal or foreign
    /// attempts are `Conflict`.
    pub(crate) fn attempt_stop_intent(
        &self,
        attempt: super::cleanup::AttemptRef,
    ) -> Result<StopIntent, CoreError> {
        attempt.validate()?;
        self.request(|reply| Command::Execution(ExecutionCommand::StopIntent(attempt, reply)))
    }
    pub(crate) fn attempt_timing(
        &self,
        attempt_id: String,
    ) -> Result<Arc<AttemptTiming>, CoreError> {
        if attempt_id.len() != 36 {
            return Err(CoreError::NotFound);
        }
        self.request(|reply| Command::Execution(ExecutionCommand::Timing(attempt_id, reply)))
    }
}
impl LiveAttempts {
    pub(super) fn with_vram_headroom(vram_headroom_bytes: u64) -> Self {
        Self {
            vram_headroom_bytes,
            ..Self::default()
        }
    }

    /// Drop a finished attempt's live record; only confirmed cleanup calls this.
    pub(super) fn forget(&mut self, attempt_id: &str) {
        self.records.remove(attempt_id);
    }
    /// Whether this running instance dispatched the attempt and still owns it.
    pub(super) fn contains(&self, attempt_id: &str) -> bool {
        self.records.contains_key(attempt_id)
    }
    pub(super) fn readiness_witness(
        &self,
        attempt_id: &str,
    ) -> Option<&crate::domain::preparation::DispatchReadinessWitness> {
        self.records.get(attempt_id)?.readiness_witness.as_deref()
    }
    /// The Store-owned clock registered at this attempt's dispatch.
    pub(super) fn timing(&self, attempt_id: &str) -> Option<Arc<AttemptTiming>> {
        self.records
            .get(attempt_id)
            .map(|record| record.timing.clone())
    }
    /// Test-only: stall here, as a COMMIT that started in time but is slow.
    #[cfg(test)]
    pub(super) fn hold_commit(&mut self) {
        if let Some((entered, release)) = self.hold_commit.take() {
            let _ = entered.send(());
            let _ = release.recv_timeout(Duration::from_secs(5));
        }
    }
    pub(super) fn handle(
        &mut self,
        connection: &mut Connection,
        command: ExecutionCommand,
        stopping: bool,
        deadline: Option<&WriteDeadline>,
    ) {
        match command {
            #[cfg(test)]
            ExecutionCommand::HoldNextCommit(entered, release) => {
                self.hold_commit = Some((entered, release));
            }
            ExecutionCommand::Dispatch(request, reply) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    dispatch(connection, self, request)
                };
                // Receiver loss cannot remove the committed attempt or its clock.
                let _ = reply.send(result);
            }
            ExecutionCommand::DispatchWithEvidence(request, evidence, reply) => {
                let result =
                    dispatch_with(connection, self, request, Some(&evidence), None, stopping);
                // Receiver loss cannot remove the committed attempt or its clock.
                let _ = reply.send(result);
            }
            ExecutionCommand::DispatchManaged(request, evidence, witness, reply) => {
                let result = dispatch_with(
                    connection,
                    self,
                    request,
                    evidence.as_deref(),
                    Some(witness),
                    stopping,
                );
                let _ = reply.send(result);
            }
            ExecutionCommand::Cancel(auth, job, reply) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    cancel(connection, &auth, &job)
                };
                let _ = reply.send(result);
            }
            // Cleanup facts are recorded even while stopping: shutdown and
            // recovery must be able to establish them.
            ExecutionCommand::Cleanup(report, reply) => {
                let attempt = report.attempt.clone();
                let result = if stopping && deadline.is_some() {
                    Err(CoreError::Busy)
                } else {
                    super::cleanup::record_cleanup(connection, self, report, deadline)
                };
                if matches!(result, Err(CoreError::StoreUnavailable)) {
                    self.qualification.discard(&attempt);
                }
                let _ = reply.send(result);
            }
            // Shutdown records `interrupted` outcomes, so finalization also
            // runs while stopping.
            ExecutionCommand::Finalize(finalization, reply) => {
                let attempt = finalization.attempt.clone();
                let result = super::finalize::finalize(connection, self, finalization);
                if matches!(result, Err(CoreError::StoreUnavailable)) {
                    self.qualification.discard(&attempt);
                }
                let _ = reply.send(result);
            }
            ExecutionCommand::Observe(observation, reply) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    super::finalize::observe(connection, observation)
                };
                let _ = reply.send(result);
            }
            // A launch that completes during shutdown is still recorded, so
            // restart recovery can identify the worker.
            ExecutionCommand::Launch(record, reply) => {
                let result = super::launch_identity::record_launch(connection, self, record);
                let _ = reply.send(result);
            }
            ExecutionCommand::StageQualification(launch, observation, reply) => {
                let _ = reply.send(qualification::stage(
                    connection,
                    self,
                    launch,
                    *observation,
                    deadline,
                ));
            }
            ExecutionCommand::ReadQualification(auth, job, reply) => {
                let result = super::execution_reads::observation_scope(connection, &auth, &job)
                    .map(|(state, attempt)| self.qualification.read(&state, attempt.as_deref()));
                let _ = reply.send(result);
            }
            // The shutdown barrier refuses inside the transaction, so its
            // ordering against publication is decided by the actor.
            ExecutionCommand::CommitPublication(commit, reply) => {
                let attempt = commit.attempt.clone();
                let result =
                    super::results_commit::commit_publication(connection, self, *commit, stopping);
                if matches!(result, Err(CoreError::StoreUnavailable)) {
                    self.qualification.discard(&attempt);
                }
                let _ = reply.send(result);
            }
            ExecutionCommand::Candidates(after, limit, reply) => {
                let _ = reply.send(queued_candidates(connection, after, limit));
            }
            ExecutionCommand::DeviceReservationFacts(keys, checks, reply) => {
                let _ = reply.send(device_reservation_facts(connection, &keys, &checks));
            }
            ExecutionCommand::Recovery(after, reply) => {
                let _ = reply.send(super::recovery::candidates(connection, after.as_ref()));
            }
            ExecutionCommand::StopIntent(attempt, reply) => {
                let result = if !self.contains(&attempt.attempt_id) {
                    Err(CoreError::Conflict)
                } else {
                    stop_intent(connection, &attempt)
                };
                let _ = reply.send(result);
            }
            ExecutionCommand::Timing(id, reply) => {
                let _ = reply.send(
                    self.records
                        .get(&id)
                        .map(|r| r.timing.clone())
                        .ok_or(CoreError::NotFound),
                );
            }
        }
    }
}
fn stop_intent(
    connection: &Connection,
    attempt: &super::cleanup::AttemptRef,
) -> Result<StopIntent, CoreError> {
    let facts: Option<(String, String)> = sql(connection
        .query_row(
            "SELECT e.state,e.phase FROM job_execution e JOIN job_attempts a USING(job_id)
             WHERE e.job_id=?1 AND a.attempt_id=?2 AND a.session_id=?3",
            rusqlite::params![
                attempt.job_id.as_str(),
                attempt.attempt_id,
                attempt.session_id
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional())?;
    match facts.as_ref().map(|(s, p)| (s.as_str(), p.as_str())) {
        Some(("running", SHUTDOWN_PHASE)) => Ok(StopIntent::EngineShutdown),
        Some(("running", _)) => Ok(StopIntent::Continue),
        Some(("cancel_requested", _)) => Ok(StopIntent::UserCancel),
        _ => Err(CoreError::Conflict),
    }
}
fn queued_candidates(
    connection: &Connection,
    after: i64,
    limit: usize,
) -> Result<Vec<QueuedCandidate>, CoreError> {
    let mut statement = sql(connection.prepare(
        "SELECT e.job_id,j.acceptance_sequence,e.snapshot_revision,j.resolved_json,j.storage_status
         FROM job_execution e JOIN jobs j USING(job_id)
         WHERE e.state='queued' AND j.acceptance_sequence>?1
         ORDER BY j.acceptance_sequence LIMIT ?2",
    ))?;
    let rows = sql(
        statement.query_map(rusqlite::params![after, limit as i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get::<_, String>(4)?,
            ))
        }),
    )?;
    let mut candidates = Vec::with_capacity(limit);
    for row in rows {
        let (job, acceptance_sequence, snapshot_revision, resolved_json, status) = sql(row)?;
        candidates.push(QueuedCandidate {
            job_id: JobId::parse(job).map_err(|_| CoreError::InvalidStore)?,
            acceptance_sequence,
            snapshot_revision,
            resolved_json,
            storage_verified: status == "verified",
        });
    }
    Ok(candidates)
}

fn device_reservation_facts(
    db: &Connection,
    keys: &HashSet<String>,
    checks: &HashSet<String>,
) -> Result<DeviceReservationFacts, CoreError> {
    let keys = serde_json::to_string(keys).map_err(|_| CoreError::Conflict)?;
    let checks = serde_json::to_string(checks).map_err(|_| CoreError::Conflict)?;
    // Readiness rows are immutable. The scan validated the exact admitted check;
    // it is current only while it remains the newest for its active installation.
    let mut statement = sql(db.prepare(
        "SELECT 0, requested.value FROM json_each(?1) AS requested
         WHERE EXISTS(SELECT 1 FROM accelerator_allocations
                      WHERE device_key=requested.value AND state<>'released')
            OR EXISTS(SELECT 1 FROM resource_reservations
                      WHERE resource_id=requested.value AND released=0)
         UNION ALL
         SELECT 1, admitted.check_id FROM json_each(?2) AS requested
         JOIN readiness_records admitted ON admitted.check_id=requested.value
         JOIN prepared_realizations realization USING (realization_id)
         JOIN active_installations active USING (target_kind,target_id,realization_id)
         WHERE admitted.sequence=(
             SELECT current.sequence FROM readiness_records AS current
             WHERE current.configuration_id=admitted.configuration_id
             ORDER BY current.sequence DESC LIMIT 1
         )",
    ))?;
    let rows = sql(statement.query_map([keys, checks], |row| {
        Ok((row.get::<_, bool>(0)?, row.get::<_, String>(1)?))
    }))?;
    let mut facts = DeviceReservationFacts::default();
    for row in rows {
        let (readiness, value) = sql(row)?;
        if readiness {
            facts.ready_checks.insert(value);
        } else {
            facts.held_keys.insert(value);
        }
    }
    Ok(facts)
}
pub(super) fn dispatch(
    db: &mut Connection,
    live: &mut LiveAttempts,
    request: DispatchRequest,
) -> Result<DispatchRecord, CoreError> {
    dispatch_with(db, live, request, None, None, false)
}

/// Check ownership and reserve the key in the same transaction as the attempt.
pub(super) fn reserve_key(tx: &Transaction<'_>, attempt: &str, key: &str) -> Result<(), CoreError> {
    let held: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM resource_reservations WHERE resource_id=?1 AND released=0)
                 OR EXISTS(SELECT 1 FROM accelerator_allocations WHERE state<>'released'
                     AND attempt_id IS NOT ?2 AND (device_key=?1
                         OR (?1 LIKE 'cuda:%' AND memory_model='discrete_vram')))",
        rusqlite::params![key, attempt],
        |r| r.get(0),
    ))?;
    if held {
        return Err(CoreError::Busy);
    }
    sql(tx.execute(
        "INSERT INTO resource_reservations(attempt_id,resource_id) VALUES(?1,?2)",
        rusqlite::params![attempt, key],
    ))?;
    Ok(())
}

/// One transaction for the attempt, its reservations and any allocation.
pub(super) fn dispatch_with(
    db: &mut Connection,
    live: &mut LiveAttempts,
    mut request: DispatchRequest,
    evidence: Option<&super::allocations::DispatchEvidence>,
    witness: Option<Arc<crate::domain::preparation::DispatchReadinessWitness>>,
    stopping: bool,
) -> Result<DispatchRecord, CoreError> {
    request.validate()?;
    let set: BTreeSet<_> = request.resources.iter().collect();
    if set.len() != request.resources.len() {
        return Err(CoreError::Conflict);
    }
    request.resources.sort();
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let identity = read_identity(&tx)?;
    type Row = (String, i64, String, Option<i64>, String, bool);
    let row: Option<Row> = sql(tx
        .query_row(
            "SELECT e.state,e.snapshot_revision,j.resolved_json,e.timeout_ms,j.storage_status,
                    CASE WHEN json_valid(j.resolved_json)
                         THEN coalesce(json_extract(j.resolved_json,'$.evidence_scope')='input-admission',0)
                         ELSE 0 END
             FROM job_execution e JOIN jobs j USING(job_id)
             WHERE e.job_id=?1",
            [request.job_id.as_str()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional())?;
    let (state, revision, resolved, timeout, status, managed) = row.ok_or(CoreError::NotFound)?;
    if resolved != request.resolved_json || status != "verified" {
        return Err(CoreError::Conflict);
    }
    let timeout = timeout
        .map(u64::try_from)
        .transpose()
        .map_err(|_| CoreError::InvalidStore)?;
    // A duplicate command can retrieve only the existing live, uncanceled attempt.
    if state == "running" {
        let record = live
            .records
            .values()
            .find(|r| r.job_id == request.job_id)
            .ok_or(CoreError::Conflict)?;
        if record.resources != request.resources || revision != request.expected_revision + 1 {
            return Err(CoreError::Conflict);
        }
        return Ok(record.clone());
    }
    if state != "queued" || revision != request.expected_revision {
        return Err(CoreError::Conflict);
    }
    if stopping {
        return Err(CoreError::Busy);
    }
    if let Some(witness) = &witness {
        let job = dissect3d_api::decode_submission_json(resolved.as_bytes(), 262_144)
            .map_err(|_| CoreError::InvalidStore)?;
        if !super::preparation::matches_dispatch_witness(&tx, &job, witness)? {
            return Err(CoreError::Conflict);
        }
    } else if managed {
        return Err(CoreError::Conflict);
    }
    if live.records.len() >= 128 {
        return Err(CoreError::LimitReached);
    }
    live.records
        .try_reserve(1)
        .map_err(|_| CoreError::LimitReached)?;
    let attempt = random_id("att_")?;
    let session = random_id("ses_")?;
    let grant = random_id("grt_")?;
    let now = now_ms()?;
    sql(tx.execute(
        "INSERT INTO job_attempts(attempt_id,job_id,instance_id,session_id,grant_id,dispatched_at_ms,
                                  cleanup_status)
         VALUES(?1,?2,?3,?4,?5,?6,'pending')",
        rusqlite::params![
            attempt,
            request.job_id.as_str(),
            identity.instance_id.as_str(),
            session,
            grant,
            now
        ],
    ))?;
    // Allocation checks see every held grant, independent of any projection.
    let allocation = super::allocations::grant_job(
        &tx,
        &attempt,
        &request.resources,
        evidence,
        live.vram_headroom_bytes,
    )?;
    if let Some(crate::domain::preparation::StoredReadinessScope::V2(scope)) =
        witness.as_deref().map(|witness| &witness.scope)
    {
        super::preparation::validate_attempt_device(&tx, &attempt, scope)?;
    }
    for (_, key) in &allocation.keys {
        reserve_key(&tx, &attempt, key)?;
    }
    sql(tx.execute(
        "UPDATE job_execution
         SET state='running',phase='launching',snapshot_revision=snapshot_revision+1,
             cleanup_status='pending',updated_at_ms=?2
         WHERE job_id=?1",
        rusqlite::params![request.job_id.as_str(), now],
    ))?;
    record_event(&tx, request.job_id.as_str())?;
    let arbitrated_at = Instant::now();
    if evidence.is_some_and(|e| {
        e.sample.started > e.sample.observed
            || e.sample.observed > arbitrated_at
            || arbitrated_at >= e.deadline
    }) {
        return Err(CoreError::Conflict);
    }
    sql(tx.commit())?;
    // The successful durable COMMIT is the linearization boundary. Do nothing
    // between it and sampling the clock; replies/launch never create a new timer.
    let started = Instant::now();
    let timing = Arc::new(AttemptTiming {
        started,
        deadline: timeout.map(|ms| started + Duration::from_millis(ms)),
    });
    let record = DispatchRecord {
        job_id: request.job_id,
        attempt_id: attempt.clone(),
        session_id: session,
        grant_id: grant,
        resolved_json: resolved,
        resources: request.resources,
        timeout_ms: timeout,
        timing,
        allocation: allocation.grant,
        readiness_witness: witness,
    };
    live.records.insert(attempt, record.clone());
    Ok(record)
}

/// Per-job persisted event history bound. Pruning drops the
/// oldest events first and never the newest; job records hold the authoritative
/// facts, so retention never erases terminal, cancellation or cleanup state.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EventRetention {
    /// Retained revisions per job.
    pub(crate) revisions: i64,
    /// Retained `snapshot_json` bytes per job (`job_event_history_bytes_max`),
    /// separate from the admission bound `job_metadata_bytes_max`.
    pub(crate) bytes: i64,
}
pub(crate) const EVENT_RETENTION: EventRetention = EventRetention {
    revisions: 256,
    bytes: 262_144,
};
/// Write-side bounds, equal to what the execution reader enforces.
pub(super) const PROGRESS_JSON_BYTES_MAX: usize = 16_384;
const SAFE_CODE_BYTES_MAX: usize = 128;

/// A safe engine-owned code (cleanup reason, outcome): 1..=128 bytes of
/// `[a-z0-9_.]`, never a raw path, upstream string or input text.
pub(super) fn is_safe_code(value: &str) -> bool {
    (1..=SAFE_CODE_BYTES_MAX).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
}

pub(super) fn record_event(tx: &Transaction<'_>, job: &str) -> Result<(), CoreError> {
    record_event_within(tx, job, EVENT_RETENTION)
}

/// Insert the current snapshot's event and prune in the same transaction.
pub(super) fn record_event_within(
    tx: &Transaction<'_>,
    job: &str,
    retention: EventRetention,
) -> Result<(), CoreError> {
    // Every transition records its event here, so this rejects an oversized
    // field from any writer before COMMIT; the caller's transaction rolls back.
    let bounded: bool = sql(tx.query_row(
        "SELECT (progress_json IS NULL OR length(CAST(progress_json AS BLOB))<=?2)
            AND (cleanup_reason IS NULL OR length(CAST(cleanup_reason AS BLOB))<=?3)
            AND (outcome_code IS NULL OR length(CAST(outcome_code AS BLOB))<=?3)
         FROM job_execution WHERE job_id=?1",
        rusqlite::params![
            job,
            PROGRESS_JSON_BYTES_MAX as i64,
            SAFE_CODE_BYTES_MAX as i64
        ],
        |r| r.get(0),
    ))?;
    if !bounded {
        return Err(CoreError::Conflict);
    }
    sql(tx.execute(
        "INSERT INTO job_events
         SELECT job_id,snapshot_revision,
                json_object('snapshot_revision',snapshot_revision,'state',state,'phase',phase,
                            'cleanup_status',cleanup_status,'cleanup_reason',cleanup_reason,
                            'cancel_requested_at_ms',cancel_requested_at_ms,
                            'outcome_code',outcome_code)
         FROM job_execution WHERE job_id=?1",
        [job],
    ))?;
    sql(tx.execute(
        "DELETE FROM job_events
         WHERE job_id=?1
           AND snapshot_revision <= (SELECT snapshot_revision-?2 FROM job_execution WHERE job_id=?1)",
        rusqlite::params![job, retention.revisions],
    ))?;
    // Keep the longest newest-first suffix that fits the byte bound, and always
    // the newest event, so the retained range stays contiguous.
    sql(tx.execute(
        "DELETE FROM job_events
         WHERE job_id=?1
           AND snapshot_revision < coalesce(
               (SELECT min(snapshot_revision) FROM (
                    SELECT snapshot_revision,
                           sum(length(CAST(snapshot_json AS BLOB)))
                               OVER (ORDER BY snapshot_revision DESC) AS kept
                    FROM job_events WHERE job_id=?1)
                WHERE kept<=?2),
               (SELECT max(snapshot_revision) FROM job_events WHERE job_id=?1))",
        rusqlite::params![job, retention.bytes],
    ))?;
    Ok(())
}

/// The phase of running work with durable engine-shutdown stop intent.
/// The shutdown barrier sets it, and supervisor observations are
/// refused once the barrier committed, so it stays until the outcome.
pub(super) const SHUTDOWN_PHASE: &str = "engine_stopping";

/// Running jobs, bounded by the nonterminal queue capacity.
fn running_jobs(tx: &Transaction<'_>) -> Result<Vec<(String, String)>, CoreError> {
    let mut statement = sql(tx.prepare(
        "SELECT job_id,phase FROM job_execution
         WHERE state='running' ORDER BY job_id LIMIT 129",
    ))?;
    let jobs = sql(statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| CoreError::StoreUnavailable)?;
    if jobs.len() > 128 {
        return Err(CoreError::InvalidStore);
    }
    Ok(jobs)
}

/// Inside the shutdown barrier transaction, mark every running
/// attempt with durable engine-shutdown stop intent, one revision and event
/// each. `cancel_requested` is not running, so an earlier user cancellation
/// keeps winning; queued jobs stay queued. The caller commits or rolls back
/// the marks together with the barrier.
pub(super) fn mark_shutdown_intent(tx: &Transaction<'_>) -> Result<(), CoreError> {
    for (job, phase) in running_jobs(tx)? {
        if phase == SHUTDOWN_PHASE {
            continue;
        }
        sql(tx.execute(
            "UPDATE job_execution
             SET phase=?2,snapshot_revision=snapshot_revision+1,updated_at_ms=?3
             WHERE job_id=?1",
            rusqlite::params![job, SHUTDOWN_PHASE, now_ms()?],
        ))?;
        record_event(tx, &job)?;
    }
    Ok(())
}

/// Restart reconciliation: only `running` work becomes `interrupted`, as an
/// engine shutdown when the barrier had already marked it. Durable
/// user cancellation stays `cancel_requested` with its holds and awaits
/// termination evidence, which `cleanup::record_cleanup` turns into `canceled`.
pub(super) fn interrupt_active(tx: &Transaction<'_>) -> Result<(), CoreError> {
    for (job, phase) in running_jobs(tx)? {
        let outcome = if phase == SHUTDOWN_PHASE {
            "engine_shutdown"
        } else {
            "engine_restarted"
        };
        sql(tx.execute(
            "UPDATE job_execution
             SET state='interrupted',phase='interrupted',snapshot_revision=snapshot_revision+1,
                 outcome_code=?3,updated_at_ms=?2
             WHERE job_id=?1",
            rusqlite::params![job, now_ms()?, outcome],
        ))?;
        record_event(tx, &job)?;
    }
    // Never release holds at restart. Recovery reports established cleanup
    // through `cleanup::record_cleanup`, the only writer of those facts.
    Ok(())
}

pub(super) fn cancel(
    db: &mut Connection,
    auth: &AuthContext,
    job: &JobId,
) -> Result<&'static str, CoreError> {
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    require_active_grant(&tx, auth, "jobs.cancel")?;
    let state: Option<String> = sql(tx
        .query_row(
            "SELECT e.state FROM job_execution e JOIN jobs j USING(job_id)
             WHERE j.job_id=?1 AND j.client_id=?2",
            rusqlite::params![job.as_str(), auth.client_id.as_str()],
            |r| r.get(0),
        )
        .optional())?;
    let state = state.ok_or(CoreError::NotFound)?;
    let effect = match state.as_str() {
        "queued" => "canceled_before_dispatch",
        "running" | "cancel_requested" => "requested",
        _ => "already_terminal",
    };
    if state == "queued" || state == "running" {
        let next = if state == "queued" {
            "canceled"
        } else {
            "cancel_requested"
        };
        let now = now_ms()?;
        sql(tx.execute(
            "UPDATE job_execution
             SET state=?2,phase=?2,cancel_requested_at_ms=?3,snapshot_revision=snapshot_revision+1,
                 updated_at_ms=?3
             WHERE job_id=?1",
            rusqlite::params![job.as_str(), next, now],
        ))?;
        record_event(&tx, job.as_str())?;
    }
    sql(tx.commit())?;
    Ok(effect)
}
