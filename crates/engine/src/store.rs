//! Single-threaded SQLite authority with a bounded typed command queue.
//!
//! The actor is the sole owner of both the SQLite connection and authority
//! lease. Callers submit typed requests through a finite queue, so database
//! ordering is explicit and overload is returned as `Busy` instead of growing
//! unbounded work in memory.

use crate::domain::equivalence::SubmittedJobRequest;
use crate::{AuthContext, CorePolicy, VerifiedEnrollment, credentials::GrantPolicy};
use dissect3d_api::{
    ClientId, EnrollmentReceipt, IdempotencyKey, InstallationId, InstanceId, OperationId,
    OperationSnapshot, OperationState, OperationTarget, RevocationReceipt, TimestampMs,
    TokenDigest,
};
use dissect3d_api::{ContentDigest, InputId, InputIdentity, InputReceipt};
use dissect3d_platform::DurableFile;
use dissect3d_platform::{
    AuthorityLease, OwnedRoot, PlatformError, RelativePath, current_owner_identity,
};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, limits,
};
use sha2::{Digest, Sha256};
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use submission::AdmissionCandidate;

const WAITING: u8 = 0;
const STARTED: u8 = 1;
const EXPIRED: u8 = 2;
pub(crate) const CONTROL_WRITE_WINDOW: Duration = Duration::from_secs(2);

/// A queued or preparing write expires until the actor enters COMMIT.
pub(super) struct WriteDeadline {
    at: Instant,
    status: Arc<AtomicU8>,
}

impl WriteDeadline {
    fn expired(&self) -> bool {
        if Instant::now() >= self.at {
            let _ =
                self.status
                    .compare_exchange(WAITING, EXPIRED, Ordering::AcqRel, Ordering::Acquire);
        }
        self.status.load(Ordering::Acquire) == EXPIRED
    }

    fn enter_commit(&self) -> Result<(), CoreError> {
        if self.expired()
            || self
                .status
                .compare_exchange(WAITING, STARTED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            || Instant::now() >= self.at
        {
            return Err(CoreError::Busy);
        }
        Ok(())
    }
}

pub(crate) mod inputs;
use crate::domain::input_policy::{
    MAX_INPUT_BYTES, MAX_INPUT_ROWS, MAX_STAGING_BYTES, MAX_UPLOADS, STORAGE_FREE_RESERVE_BYTES,
    UPLOAD_METADATA_RESERVE_BYTES, UPLOAD_TTL_MS,
};
use inputs::{abandon_upload, complete_upload, reserve_upload};
#[cfg(test)]
mod adapter_platform;
pub(crate) mod admission;
#[cfg_attr(
    not(all(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "Allocation records serve worker dispatch, recovery and unload"
    )
)]
pub(crate) mod allocations;
pub(crate) mod jobs;
mod qualification_observations;
pub(crate) mod retry;
pub(crate) mod submission;

#[cfg_attr(
    not(all(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "Supervision and restart recovery record attempt cleanup"
    )
)]
pub(crate) mod cleanup;
#[cfg_attr(
    not(all(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "The execution controller drives the attempt lifecycle"
    )
)]
pub(crate) mod execution;
#[cfg_attr(
    not(all(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "Execution job reads require an execution-enabled host"
    )
)]
mod execution_reads;
mod execution_schema;
#[cfg_attr(
    not(all(test, feature = "test-support")),
    expect(dead_code, reason = "Worker supervision drives attempt finalization")
)]
pub(crate) mod finalize;
#[cfg_attr(
    not(all(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "The supervisor records the launch identity before releasing the worker"
    )
)]
pub(crate) mod launch_identity;
pub(crate) mod operations;
pub(crate) mod reauthorization;
pub(crate) mod unload_release;
// The execution controller reads these records during restart recovery.
pub(crate) mod recovery;
#[expect(
    dead_code,
    reason = "Publication manages allocations and storage charges through the Store"
)]
pub(crate) mod results;
#[cfg_attr(
    not(all(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "A validated attempt publication drives this commit"
    )
)]
pub(crate) mod results_commit;
pub(crate) mod results_reads;
mod results_schema;
use execution_schema::add_execution_tables;
use results_schema::add_result_tables;

mod actor;
mod credentials;
mod ids;
mod image;
#[cfg(test)]
mod image_regressions;
mod migrations;
mod preflight;
mod retention;
pub use retention::{InputRetention, InputRetentionPreview};
mod managed_inventory;
pub(crate) mod preparation;
#[cfg(test)]
mod preparation_v3_tests;
#[cfg(feature = "test-support")]
pub(crate) mod probe;
mod schema;
mod shutdown;
pub(crate) mod storage_delete;
mod stored_policy;
pub(crate) mod uninstall;

use actor::*;
use credentials::*;
pub(crate) use ids::random_id;
use ids::*;
#[cfg(feature = "test-support")]
pub use migrations::probes::observe_migration;
use schema::*;
use shutdown::*;

const APPLICATION_ID: i64 = 0x4433_4442;
const SCHEMA_VERSION: i64 = 5;
const DATABASE_NAME: &str = "metadata.sqlite3";
// Retain the existing limits response field for prior API clients.
pub(crate) const RECOVERY_BACKUP_LIMIT_BYTES: i64 = 268_435_456;
pub(crate) const MAX_CORE_OPERATION_ROWS: i64 = 16_384;
pub(crate) const MAX_CREDENTIAL_ROWS: i64 = 1_024;
const MAX_CLEANUP_BATCH: usize = 64;
/// Internal committed shutdown facts before HTTP adapts them to OperationReceipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShutdownAcceptance {
    pub(crate) api_version: String,
    pub(crate) operation_id: OperationId,
    pub(crate) instance_id: InstanceId,
    pub(crate) state: OperationState,
    pub(crate) accepted_at_ms: TimestampMs,
    pub(crate) replayed: bool,
}

/// Actor-issued authority to create one generated input identity.
pub(crate) struct UploadReservation {
    pub(crate) reservation_id: String,
    pub(crate) input_id: InputId,
    pub(crate) declared_length: u64,
    pub(crate) media_type: String,
    pub(crate) lease: Arc<()>,
}

/// Native publication witness and engine-computed digest offered for commit.
pub(crate) struct DurableInput {
    pub(crate) file: DurableFile,
    pub(crate) sha256: [u8; 32],
}

/// Safe persistence and authority error categories.
///
/// Variants intentionally omit SQLite and operating-system diagnostics; those
/// details stay local to the engine and cannot leak through the service API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidStore,
    StoreIncompatible,
    StoreUnavailable,
    Busy,
    Conflict,
    Unauthorized,
    NotFound,
    DataDeleted,
    LimitReached,
    /// A finite input-policy limit, identified by its public safe key.
    CapacityExceeded(&'static str),
    Platform(PlatformError),
}

/// Stable installation identity and this process's service session identity.
/// The installation survives restarts; the instance identifies this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreIdentity {
    pub installation_id: InstallationId,
    pub instance_id: InstanceId,
}

/// Bounded handle to the only thread allowed to own SQLite and the lease.
/// Dropping the handle waits for the actor to close SQLite before releasing
/// authority, preventing another process from opening the store too early.
pub struct Store {
    sender: SyncSender<Command>,
    thread: Option<JoinHandle<()>>,
    // Native writers retain Store even if its actor exits unexpectedly.
    _lease: Arc<AuthorityLease>,
    stopping: Arc<AtomicBool>,
    preparation_root: Arc<OwnedRoot>,
    /// Submission/retry admission only (`bounded_admission`). Execution reads
    /// use the bounded actor queue and never take a slot.
    submission_preparation: admission::PreparationGate,
}

impl Store {
    /// Start the store actor, transferring the root and sole authority lease.
    pub fn open(
        root: OwnedRoot,
        lease: AuthorityLease,
        policy: &CorePolicy,
    ) -> Result<Self, CoreError> {
        Self::open_with_shutdown(root, lease, policy, None)
    }

    /// Start the store actor with an engine-owned shutdown coordinator wakeup.
    ///
    /// The actor emits this only after a queued shutdown is committed, so
    /// client-task cancellation cannot strand a durable intent.
    pub(crate) fn open_with_shutdown(
        root: OwnedRoot,
        lease: AuthorityLease,
        policy: &CorePolicy,
        shutdown: Option<tokio::sync::mpsc::UnboundedSender<Instant>>,
    ) -> Result<Self, CoreError> {
        Self::start(root, lease, policy, shutdown, migrations::Plan::default())
    }

    fn start(
        root: OwnedRoot,
        lease: AuthorityLease,
        policy: &CorePolicy,
        shutdown: Option<tokio::sync::mpsc::UnboundedSender<Instant>>,
        plan: migrations::Plan,
    ) -> Result<Self, CoreError> {
        Self::start_with_mode(root, lease, policy, shutdown, plan, false)
    }

    fn start_with_mode(
        root: OwnedRoot,
        lease: AuthorityLease,
        policy: &CorePolicy,
        shutdown: Option<tokio::sync::mpsc::UnboundedSender<Instant>>,
        plan: migrations::Plan,
        maintenance_only: bool,
    ) -> Result<Self, CoreError> {
        // Startup is acknowledged only after the database has been opened,
        // validated, and initialized; callers never receive a half-ready store.
        let (sender, receiver) = mpsc::sync_channel(policy.queue_capacity);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let stopping = Arc::new(AtomicBool::new(false));
        let actor_stopping = stopping.clone();
        let root = Arc::new(root);
        let lease = Arc::new(lease);
        let actor_lease = lease.clone();
        let preparation_root = root.clone();
        let preparation_capacity = policy.queue_capacity;
        let policy = policy.clone();
        let thread = thread::Builder::new()
            .name("dissect3d-store".to_owned())
            .spawn(move || {
                actor(
                    root,
                    actor_lease,
                    ActorConfig {
                        policy,
                        migrations: plan,
                        maintenance_only,
                    },
                    receiver,
                    ready_tx,
                    shutdown,
                    actor_stopping,
                )
            })
            .map_err(|_| CoreError::StoreUnavailable)?;
        match ready_rx.recv().map_err(|_| CoreError::StoreUnavailable)? {
            Ok(()) => Ok(Self {
                sender,
                thread: Some(thread),
                _lease: lease,
                stopping,
                preparation_root,
                submission_preparation: admission::PreparationGate::new(preparation_capacity),
            }),
            Err(error) => {
                let _ = thread.join();
                Err(error)
            }
        }
    }

    /// Read the durable installation and current instance identities.
    pub fn identity(&self) -> Result<StoreIdentity, CoreError> {
        self.request(Command::Identity)
    }

    /// Durably enroll a natively verified client and return the exact replay receipt.
    pub fn enroll(&self, enrollment: VerifiedEnrollment) -> Result<EnrollmentReceipt, CoreError> {
        self.request(|response| Command::Enroll(enrollment, response))
    }

    /// Authenticate a client by comparing its fixed-size token digest in constant time.
    pub fn authenticate(
        &self,
        client_id: ClientId,
        token_digest: TokenDigest,
    ) -> Result<AuthContext, CoreError> {
        self.request(|response| Command::Authenticate(client_id, token_digest, response))
    }

    /// Authenticate and snapshot service identity in one serialized actor turn.
    pub(crate) fn authorize_snapshot(
        &self,
        client_id: ClientId,
        token_digest: TokenDigest,
    ) -> Result<(StoreIdentity, AuthContext), CoreError> {
        self.request(|response| Command::Snapshot(client_id, token_digest, response))
    }

    /// Revoke only the authenticated client's own credential.
    pub fn revoke_self(&self, context: AuthContext) -> Result<RevocationReceipt, CoreError> {
        self.request(|response| Command::Revoke(context, response))
    }

    pub(crate) fn request_shutdown(
        &self,
        context: AuthContext,
        instance_id: InstanceId,
        key: IdempotencyKey,
    ) -> Result<ShutdownAcceptance, CoreError> {
        self.request(|response| Command::Shutdown(context, instance_id, key, response))
    }

    /// Read an operation only after rechecking this creator's active grant.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "HTTP reads operations through show_maintenance_operation"
        )
    )]
    pub(crate) fn show_operation(
        &self,
        context: AuthContext,
        operation_id: OperationId,
    ) -> Result<OperationSnapshot, CoreError> {
        self.request(|response| Command::ShowOperation(context, operation_id, response))
    }

    pub(crate) fn preparation_root(&self) -> Arc<OwnedRoot> {
        self.preparation_root.clone()
    }

    /// Hold through the writer's final disk mutation. The actor charges live
    /// preparation leases alongside durable upload reservations.
    pub(crate) fn reserve_preparation_bytes(&self, length: u64) -> Result<Arc<()>, CoreError> {
        self.request(|response| Command::ReservePreparationBytes(length, None, response))
    }

    pub(crate) fn reserve_upload(
        &self,
        context: AuthContext,
        declared_length: u64,
        media_type: String,
        available_space_bytes: u64,
    ) -> Result<UploadReservation, CoreError> {
        self.request(|response| {
            Command::ReserveUpload(
                context,
                declared_length,
                media_type,
                available_space_bytes,
                response,
            )
        })
    }

    pub(crate) fn complete_upload(
        &self,
        context: AuthContext,
        reservation: UploadReservation,
        input: DurableInput,
    ) -> Result<InputReceipt, CoreError> {
        self.request(|response| Command::CompleteUpload(context, reservation, input, response))
    }

    /// Release an incomplete reservation after its staging file has been
    /// durably removed. If cleanup cannot prove deletion, keep its charge.
    pub(crate) fn abandon_upload(&self, reservation_id: String) -> Result<(), CoreError> {
        self.request(|response| Command::AbandonUpload(reservation_id, response))
    }

    pub(crate) fn pin_verified_inputs(
        &self,
        context: AuthContext,
        input_ids: Vec<InputId>,
    ) -> Result<inputs::PinnedInputSet, CoreError> {
        self.request(|response| Command::PinVerifiedInputs(context, input_ids, response))
    }

    pub(crate) fn claim_input_cleanup(&self) -> Result<Vec<inputs::InputCleanupClaim>, CoreError> {
        self.request(|response| Command::ClaimInputCleanup(None, response))
    }

    #[cfg(test)]
    pub(crate) fn claim_input_cleanup_at(
        &self,
        requested_time_ms: i64,
    ) -> Result<Vec<inputs::InputCleanupClaim>, CoreError> {
        self.request(|response| Command::ClaimInputCleanup(Some(requested_time_ms), response))
    }

    pub(crate) fn confirm_input_cleanup(
        &self,
        claim: inputs::InputCleanupClaim,
    ) -> Result<(), CoreError> {
        self.request(|response| Command::ConfirmInputCleanup(claim, response))
    }

    pub(crate) fn input_file_known(&self, input_id: InputId) -> Result<bool, CoreError> {
        self.request(|response| Command::InputFileKnown(input_id, response))
    }

    /// True if any client currently has a queued, running, or cancel_requested job.
    pub(crate) fn has_active_jobs(&self) -> Result<bool, CoreError> {
        self.request(Command::HasActiveJobs)
    }

    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn fail_next_job_commit(&self) -> Result<(), CoreError> {
        self.request(Command::FailNextJobCommit)
    }

    /// Test-only: fail the next storage-delete settlement transaction once.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn fail_next_storage_delete_settle(&self) -> Result<(), CoreError> {
        self.request(Command::FailNextStorageDeleteSettle)
    }

    /// Test-only: park the actor thread and fill its bounded admission queue
    /// to capacity so concurrent callers observe the real `Busy` outcome.
    /// Releasing the returned guard lets the actor drain the queued filler
    /// commands and store pressure clears.
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn saturate_queue_for_test(&self, capacity: usize) -> QueueSaturation {
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        if self
            .sender
            .send(Command::PauseExecutionQueue(entered_tx, release_rx))
            .is_err()
        {
            return QueueSaturation { release: None };
        }
        let _ = entered_rx.recv_timeout(Duration::from_secs(5));
        for _ in 0..capacity {
            let (tx, rx) = mpsc::sync_channel(1);
            if self.sender.try_send(Command::Identity(tx)).is_err() {
                break;
            }
            drop(rx);
        }
        QueueSaturation {
            release: Some(release_tx),
        }
    }
    pub(crate) fn probe_job_binding(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: dissect3d_api::JobRequest,
    ) -> Result<Option<dissect3d_api::AcceptanceReceipt>, crate::domain::SubmissionError> {
        self.prepare_submission(auth, key, SubmittedJobRequest::Legacy(request), None)
    }

    pub(crate) fn accept_job(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: dissect3d_api::JobRequest,
        candidate: AdmissionCandidate,
    ) -> Result<dissect3d_api::AcceptanceReceipt, crate::domain::SubmissionError> {
        self.prepare_submission(
            auth,
            key,
            SubmittedJobRequest::Legacy(request),
            Some(candidate),
        )?
        .ok_or_else(|| dissect3d_api::ErrorCode::StoreUnavailable.into())
    }

    pub(crate) fn probe_execution_binding(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: dissect3d_api::ExecutionJobRequest,
    ) -> Result<Option<dissect3d_api::AcceptanceReceipt>, crate::domain::SubmissionError> {
        dissect3d_api::encode_execution_request(&request).map_err(|_| {
            crate::domain::SubmissionError::from(dissect3d_api::ErrorCode::InvalidRequest)
        })?;
        self.prepare_submission(auth, key, SubmittedJobRequest::Execution(request), None)
    }
    pub(crate) fn accept_execution_job(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: dissect3d_api::ExecutionJobRequest,
        candidate: AdmissionCandidate,
    ) -> Result<dissect3d_api::AcceptanceReceipt, crate::domain::SubmissionError> {
        dissect3d_api::encode_execution_request(&request).map_err(|_| {
            crate::domain::SubmissionError::from(dissect3d_api::ErrorCode::InvalidRequest)
        })?;
        self.prepare_submission(
            auth,
            key,
            SubmittedJobRequest::Execution(request),
            Some(candidate),
        )?
        .ok_or_else(|| dissect3d_api::ErrorCode::StoreUnavailable.into())
    }
    #[cfg(all(test, feature = "test-support"))]
    #[expect(
        clippy::unwrap_used,
        reason = "cfg(test)-only helper; tests may unwrap setup"
    )]
    pub(crate) fn set_test_job_limits(&self, limits: admission::AcceptanceLimits) {
        self.request(|reply| Command::JobLimits(limits, reply))
            .unwrap();
    }

    #[cfg(all(test, feature = "test-support"))]
    #[expect(
        clippy::unwrap_used,
        reason = "cfg(test)-only helper; tests may unwrap setup"
    )]
    pub(crate) fn accept_job_without_reply(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: dissect3d_api::JobRequest,
        candidate: AdmissionCandidate,
    ) {
        let request = SubmittedJobRequest::Legacy(request);
        let state = self
            .request(|reply| {
                Command::ReadSubmission(auth.clone(), key.clone(), request.clone(), reply)
            })
            .unwrap();
        let commit = submission::prepare(&self.preparation_root, Some(Arc::new(candidate)), state);
        let (reply, receiver) = mpsc::sync_channel(1);
        self.sender
            .send(Command::CommitSubmission(Box::new(commit), reply))
            .ok()
            .unwrap();
        drop(receiver);
    }

    fn prepare_submission(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        request: SubmittedJobRequest,
        candidate: Option<AdmissionCandidate>,
    ) -> Result<Option<dissect3d_api::AcceptanceReceipt>, crate::domain::SubmissionError> {
        // Candidate ownership must survive stale preparation. A finish command
        // borrows it through an Arc, including after its reply is abandoned.
        let candidate = candidate.map(Arc::new);
        self.bounded_admission(
            || {
                self.request(|reply| {
                    Command::ReadSubmission(auth.clone(), key.clone(), request.clone(), reply)
                })
            },
            |state| submission::prepare(&self.preparation_root, candidate.clone(), state),
            |commit| {
                self.request(|reply| Command::CommitSubmission(Box::new(commit), reply))
                    .map(submission::CommitOutcome::into_settled_receipt)
            },
        )
    }

    /// Accept an exact, linked retry of a terminal job this client created.
    /// The Store queues the retry. The execution controller owns dispatch.
    pub(crate) fn retry_job(
        &self,
        auth: AuthContext,
        key: IdempotencyKey,
        source: dissect3d_api::JobId,
        prerequisites: retry::RetryPrerequisites,
    ) -> Result<dissect3d_api::ExecutionAcceptance, crate::domain::SubmissionError> {
        self.bounded_admission(
            || {
                self.request(|reply| {
                    Command::ReadRetry(auth.clone(), key.clone(), source.clone(), reply)
                })
            },
            |state| {
                retry::prepare_retry(
                    &self.preparation_root,
                    &auth,
                    &key,
                    &source,
                    &prerequisites,
                    state,
                )
            },
            |prepared| {
                self.request(|reply| {
                    Command::FinishRetry(
                        auth.clone(),
                        key.clone(),
                        source.clone(),
                        Box::new(prepared),
                        reply,
                    )
                })
            },
        )
    }

    /// Bounded caller preparation: read a SQL snapshot on the actor, prepare on
    /// this blocking caller, and let the actor make the final decision. Stale
    /// work (`None`) is retried from SQL at most four times, then `Busy`; it
    /// cannot authorize, reserve bytes, or overwrite a competing binding.
    fn bounded_admission<S, P, T>(
        &self,
        read: impl Fn() -> Result<S, crate::domain::SubmissionError>,
        prepare: impl Fn(S) -> P,
        finish: impl Fn(P) -> Result<Option<T>, crate::domain::SubmissionError>,
    ) -> Result<T, crate::domain::SubmissionError> {
        let _permit = self.submission_preparation.acquire()?;
        for _ in 0..4 {
            if let Some(outcome) = finish(prepare(read()?))? {
                return Ok(outcome);
            }
        }
        Err(CoreError::Busy.into())
    }

    pub(crate) fn show_job(
        &self,
        auth: AuthContext,
        id: dissect3d_api::JobId,
    ) -> Result<dissect3d_api::JobSnapshot, crate::domain::SubmissionError> {
        self.request(|reply| Command::ShowJob(auth, id, reply))
    }
    pub(crate) fn list_jobs(
        &self,
        auth: AuthContext,
        query: dissect3d_api::JobsQuery,
    ) -> Result<dissect3d_api::JobPage, crate::domain::SubmissionError> {
        self.request(|reply| Command::ListJobs(auth, query, reply))
    }
    pub(crate) fn job_audit_batch(
        &self,
        after: String,
    ) -> Result<Vec<jobs::AuditEntry>, crate::domain::SubmissionError> {
        self.request(|reply| Command::JobAuditBatch(after, reply))
    }
    pub(crate) fn mark_job_input_fault(
        &self,
        id: InputId,
    ) -> Result<(), crate::domain::SubmissionError> {
        self.request(|reply| Command::MarkJobInputFault(id, reply))
    }
    pub(crate) fn complete_shutdown(&self, instance_id: InstanceId) -> Result<(), CoreError> {
        self.request(|response| Command::CompleteShutdown(instance_id, response))
    }

    pub(crate) fn signal_shutdown(
        &self,
        instance_id: InstanceId,
        timeout_ms: u32,
    ) -> Result<Instant, CoreError> {
        self.request(|response| Command::SignalShutdown(instance_id, timeout_ms, response))
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn limit_database_pages_to_current_plus_one(&self) -> Result<(), CoreError> {
        let (response_tx, response_rx) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::LimitDatabasePages(response_tx))
            .map_err(|_| CoreError::Busy)?;
        response_rx
            .recv()
            .map_err(|_| CoreError::StoreUnavailable)?
    }

    #[cfg(test)]
    fn fail_next_shutdown_commit(&self) -> Result<(), CoreError> {
        self.sender
            .try_send(Command::FailNextShutdownCommit)
            .map_err(|_| CoreError::Busy)
    }

    #[cfg(test)]
    fn seed_operation_history(&self, count: usize) -> Result<(), CoreError> {
        let (response_tx, response_rx) = mpsc::sync_channel(1);
        self.sender
            .try_send(Command::SeedOperationHistory(count, response_tx))
            .map_err(|_| CoreError::Busy)?;
        response_rx
            .recv()
            .map_err(|_| CoreError::StoreUnavailable)?
    }

    /// Whether the actor can no longer execute commands.
    pub(crate) fn actor_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }

    /// Send one typed command and wait for its reply, for any Store error type.
    fn request<T, E: From<CoreError>>(
        &self,
        command: impl FnOnce(mpsc::SyncSender<Result<T, E>>) -> Command,
    ) -> Result<T, E> {
        // Capacity-one replies make each request self-contained while try_send
        // keeps queue saturation observable instead of blocking producers.
        let (response_tx, response_rx) = mpsc::sync_channel(1);
        self.enqueue(command(response_tx))?;
        response_rx
            .recv()
            .map_err(|_| E::from(CoreError::StoreUnavailable))?
    }

    fn enqueue(&self, command: Command) -> Result<(), CoreError> {
        match self.sender.try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Full(_)) => Err(CoreError::Busy),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(CoreError::StoreUnavailable),
        }
    }

    /// Expire commands that have not entered COMMIT. Once the actor enters it,
    /// use its definitive reply so the caller cannot mistake a commit for a timeout.
    fn request_before<T>(
        &self,
        deadline: Instant,
        command: impl FnOnce(mpsc::SyncSender<Result<T, CoreError>>) -> Command,
    ) -> Result<T, CoreError> {
        if Instant::now() >= deadline {
            return Err(CoreError::Busy);
        }
        let status = Arc::new(AtomicU8::new(WAITING));
        let (reply, result) = mpsc::sync_channel(1);
        self.enqueue(Command::Before {
            command: Box::new(command(reply)),
            deadline: WriteDeadline {
                at: deadline,
                status: Arc::clone(&status),
            },
        })?;
        match result.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if status.load(Ordering::Acquire) == EXPIRED {
                    Err(CoreError::Busy)
                } else {
                    Err(CoreError::StoreUnavailable)
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if status.compare_exchange(WAITING, EXPIRED, Ordering::AcqRel, Ordering::Acquire)
                    == Err(STARTED)
                {
                    result.recv().map_err(|_| CoreError::StoreUnavailable)?
                } else {
                    Err(CoreError::Busy)
                }
            }
        }
    }
}

/// Releases a test-only queue saturation when dropped, so a failed assertion
/// cannot leave the actor parked for the rest of the test process.
#[cfg(all(test, feature = "test-support"))]
pub(crate) struct QueueSaturation {
    release: Option<SyncSender<()>>,
}

#[cfg(all(test, feature = "test-support"))]
impl QueueSaturation {
    pub(crate) fn release(mut self) {
        self.release_now();
    }

    fn release_now(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }
}

#[cfg(all(test, feature = "test-support"))]
impl Drop for QueueSaturation {
    fn drop(&mut self) {
        self.release_now();
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // A blocking send is intentional here: it queues Close behind accepted
        // commands, then join ensures the connection and lease are both gone.
        let _ = self.sender.send(Command::Close);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// SQLite failures map to the safe store category; `?` adapts it to callers' error types.
fn sql<T>(value: rusqlite::Result<T>) -> Result<T, CoreError> {
    value.map_err(|_| CoreError::StoreUnavailable)
}

/// Map actual lock contention separately from an unavailable Store.
fn control_sql<T>(value: rusqlite::Result<T>) -> Result<T, CoreError> {
    value.map_err(|error| match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            CoreError::Busy
        }
        _ => CoreError::StoreUnavailable,
    })
}

fn control_commit(deadline: Option<&WriteDeadline>) -> Result<(), CoreError> {
    deadline.map_or(Ok(()), WriteDeadline::enter_commit)
}

#[cfg(test)]
#[path = "store/core_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "store/first_init_kill_tests.rs"]
mod first_init_kill_tests;

#[cfg(test)]
#[path = "store/input_cleanup_tests.rs"]
mod input_cleanup_tests;
#[cfg(test)]
#[path = "store/submission_tests.rs"]
mod submission_tests;

#[cfg(test)]
mod job_tests;

#[cfg(test)]
#[path = "store/execution_tests.rs"]
mod execution_regressions;

#[cfg(test)]
#[path = "store/commit_latency_probe.rs"]
mod commit_latency_probe;
#[cfg(test)]
#[path = "store/native_authorization_tests.rs"]
mod native_authorization_tests;

#[cfg(all(test, feature = "test-support"))]
mod preparation_tests;

#[cfg(test)]
#[path = "store/managed_preparation_tests.rs"]
mod managed_preparation_tests;
