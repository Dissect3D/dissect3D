//! The store actor: the typed command protocol and the loop that owns the
//! SQLite connection and authority lease on its dedicated thread.

use super::*;

pub(super) enum Command {
    LookupReceipt(
        AuthContext,
        dissect3d_api::JobRecoveryRequest,
        SyncSender<
            Result<Option<dissect3d_api::ExecutionAcceptance>, crate::domain::SubmissionError>,
        >,
    ),
    #[cfg(feature = "test-support")]
    StoreProbe(
        probe::Probe,
        SyncSender<Result<serde_json::Value, CoreError>>,
    ),
    Before {
        command: Box<Command>,
        deadline: WriteDeadline,
    },
    ExecutionRead(execution_reads::ReadCommand),
    ResultRead(results_reads::ResultReadCommand),

    Execution(execution::ExecutionCommand),
    Allocation(allocations::AllocationCommand),
    StorageDelete(storage_delete::StorageDeleteCommand),
    #[cfg_attr(
        not(all(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "test-support exercises the full result command set"
        )
    )]
    Results(results::ResultCommand),
    #[cfg(all(test, feature = "test-support"))]
    JobLimits(
        admission::AcceptanceLimits,
        mpsc::SyncSender<Result<(), CoreError>>,
    ),
    #[cfg(all(test, feature = "test-support"))]
    FailNextStorageDeleteSettle(mpsc::SyncSender<Result<(), CoreError>>),
    Identity(mpsc::SyncSender<Result<StoreIdentity, CoreError>>),
    HasActiveJobs(mpsc::SyncSender<Result<bool, CoreError>>),
    Enroll(
        VerifiedEnrollment,
        mpsc::SyncSender<Result<EnrollmentReceipt, CoreError>>,
    ),
    Authenticate(
        ClientId,
        TokenDigest,
        mpsc::SyncSender<Result<AuthContext, CoreError>>,
    ),
    Snapshot(
        ClientId,
        TokenDigest,
        mpsc::SyncSender<Result<(StoreIdentity, AuthContext), CoreError>>,
    ),
    Revoke(
        AuthContext,
        mpsc::SyncSender<Result<RevocationReceipt, CoreError>>,
    ),
    Shutdown(
        AuthContext,
        InstanceId,
        IdempotencyKey,
        mpsc::SyncSender<Result<ShutdownAcceptance, CoreError>>,
    ),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "HTTP reads operations through show_maintenance_operation"
        )
    )]
    ShowOperation(
        AuthContext,
        OperationId,
        mpsc::SyncSender<Result<OperationSnapshot, CoreError>>,
    ),
    ReserveUpload(
        AuthContext,
        u64,
        String,
        u64,
        mpsc::SyncSender<Result<UploadReservation, CoreError>>,
    ),
    ReservePreparationBytes(
        u64,
        Option<u64>,
        mpsc::SyncSender<Result<Arc<()>, CoreError>>,
    ),
    CompleteUpload(
        AuthContext,
        UploadReservation,
        DurableInput,
        mpsc::SyncSender<Result<InputReceipt, CoreError>>,
    ),
    AbandonUpload(String, mpsc::SyncSender<Result<(), CoreError>>),
    PinVerifiedInputs(
        AuthContext,
        Vec<InputId>,
        mpsc::SyncSender<Result<inputs::PinnedInputSet, CoreError>>,
    ),
    ClaimInputCleanup(
        Option<i64>,
        mpsc::SyncSender<Result<Vec<inputs::InputCleanupClaim>, CoreError>>,
    ),
    PreviewInputRetention(
        InputRetention,
        mpsc::SyncSender<Result<InputRetentionPreview, CoreError>>,
    ),
    ConfirmInputCleanup(
        inputs::InputCleanupClaim,
        mpsc::SyncSender<Result<(), CoreError>>,
    ),
    InputFileKnown(InputId, mpsc::SyncSender<Result<bool, CoreError>>),
    ReadSubmission(
        AuthContext,
        IdempotencyKey,
        SubmittedJobRequest,
        SyncSender<Result<submission::ReadState, crate::domain::SubmissionError>>,
    ),
    CommitSubmission(
        Box<submission::CommitSubmission>,
        SyncSender<Result<submission::CommitOutcome, crate::domain::SubmissionError>>,
    ),
    ReadRetry(
        AuthContext,
        IdempotencyKey,
        dissect3d_api::JobId,
        SyncSender<Result<retry::RetryRead, crate::domain::SubmissionError>>,
    ),
    FinishRetry(
        AuthContext,
        IdempotencyKey,
        dissect3d_api::JobId,
        Box<retry::RetryPrepared>,
        SyncSender<
            Result<Option<dissect3d_api::ExecutionAcceptance>, crate::domain::SubmissionError>,
        >,
    ),
    ShowJob(
        AuthContext,
        dissect3d_api::JobId,
        mpsc::SyncSender<Result<dissect3d_api::JobSnapshot, crate::domain::SubmissionError>>,
    ),
    ListJobs(
        AuthContext,
        dissect3d_api::JobsQuery,
        mpsc::SyncSender<Result<dissect3d_api::JobPage, crate::domain::SubmissionError>>,
    ),
    JobAuditBatch(
        String,
        mpsc::SyncSender<Result<Vec<jobs::AuditEntry>, crate::domain::SubmissionError>>,
    ),
    MarkJobInputFault(
        InputId,
        mpsc::SyncSender<Result<(), crate::domain::SubmissionError>>,
    ),
    CompleteShutdown(InstanceId, mpsc::SyncSender<Result<(), CoreError>>),
    SignalShutdown(
        InstanceId,
        u32,
        mpsc::SyncSender<Result<Instant, CoreError>>,
    ),
    #[cfg(all(test, feature = "test-support"))]
    FailNextJobCommit(mpsc::SyncSender<Result<(), CoreError>>),
    AuthorizeScopes(
        reauthorization::VerifiedAuthorization,
        &'static [crate::credentials::ScopeBundle],
        SyncSender<Result<dissect3d_api::AuthorizeScopesReceipt, CoreError>>,
    ),
    AuthorizeExecution(
        reauthorization::VerifiedAuthorization,
        SyncSender<Result<reauthorization::AuthorizationReceipt, CoreError>>,
    ),
    AuthorizeResourceManagement(
        reauthorization::VerifiedAuthorization,
        SyncSender<Result<reauthorization::ResourceManagementAuthorizationReceipt, CoreError>>,
    ),
    Operations(operations::OperationCommand),
    Preparation(preparation::PreparationCommand),
    Uninstall(bool, bool, SyncSender<Result<(), CoreError>>),
    Close,
    #[cfg(all(test, feature = "test-support"))]
    PauseExecutionQueue(SyncSender<()>, Receiver<()>),
    #[cfg(test)]
    LimitDatabasePages(mpsc::SyncSender<Result<(), CoreError>>),
    #[cfg(test)]
    FailNextShutdownCommit,
    #[cfg(test)]
    PauseNextShutdown(mpsc::SyncSender<()>, Receiver<()>, mpsc::SyncSender<()>),
    #[cfg(test)]
    SeedOperationHistory(usize, mpsc::SyncSender<Result<(), CoreError>>),
}

/// How a handled command affects in-flight caller-side admission preparations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreparationEffect {
    /// Changes no fact behind a preparation, or only facts `finish` rechecks
    /// in SQL or that can only make the free-space observation conservative.
    Keeps,
    /// May change disk usage the caller-side free-space observation cannot see.
    Invalidates,
}

impl Command {
    /// Explicit classification; unknown and new commands invalidate by default.
    fn preparation_effect(&self) -> PreparationEffect {
        use PreparationEffect::{Invalidates, Keeps};
        match self {
            // Read-only commands.
            Command::Identity(_)
            | Command::HasActiveJobs(_)
            | Command::Authenticate(..)
            | Command::Snapshot(..)
            | Command::ShowOperation(..)
            | Command::ExecutionRead(_)
            | Command::Execution(
                execution::ExecutionCommand::ReadQualification(..)
                | execution::ExecutionCommand::StageQualification(..),
            )
            | Command::ResultRead(_)
            | Command::ReadSubmission(..)
            | Command::ReadRetry(..)
            | Command::ShowJob(..)
            | Command::ListJobs(..)
            | Command::Preparation(
                preparation::PreparationCommand::ReadInstallationKey(..)
                | preparation::PreparationCommand::QueryActiveInstallation(..)
                | preparation::PreparationCommand::QueryActiveReadiness(..)
                | preparation::PreparationCommand::QueryDispatchVerification(..),
            )
            | Command::InputFileKnown(..)
            | Command::PreviewInputRetention(..)
            | Command::JobAuditBatch(..) => Keeps,
            // In-memory pins plus a forward clock write; finish rechecks expiry
            // with its own clock observation.
            Command::PinVerifiedInputs(..) => Keeps,
            // A new reservation is charged in SQL when finish sums reservations.
            Command::ReserveUpload(..) => Keeps,
            // These only free disk (staging/input files are removed first), so an
            // older observation can only understate free space. For abandonment
            // that order is the caller's: `inputs.rs::cleanup_incomplete` removes the
            // staging file and calls `abandon_upload` only after removal or NotFound.
            Command::AbandonUpload(..)
            | Command::ClaimInputCleanup(..)
            | Command::ConfirmInputCleanup(..) => Keeps,
            // A committed sibling is charged one growth allowance through
            // `AdmissionEpoch::admissions`; the handler escalates an uncertain commit.
            Command::CommitSubmission(..) | Command::FinishRetry(..) => Keeps,
            // `CompleteUpload` drops the reservation that covered bytes which may
            // have landed after the observation. Everything else, including test
            // commands and future variants, invalidates by default.
            _ => Invalidates,
        }
    }
}

pub(super) struct ActorConfig {
    pub(super) policy: CorePolicy,
    pub(super) migrations: migrations::Plan,
    pub(super) maintenance_only: bool,
}

// The actor serializes all three writers. Native free space alone cannot tell
// us how much of a live acquisition or expansion has yet to be written.
fn reserved_preparation_bytes(leases: &mut Vec<(u64, std::sync::Weak<()>)>) -> u64 {
    leases.retain(|(_, lease)| lease.strong_count() != 0);
    leases.iter().map(|(bytes, _)| *bytes).sum()
}

pub(super) fn actor(
    root: Arc<OwnedRoot>,
    // Keep the lease in this stack frame until after the SQLite connection has
    // closed; declaration/drop order alone is not used as the lifetime proof.
    _lease: Arc<AuthorityLease>,
    config: ActorConfig,
    receiver: Receiver<Command>,
    ready: SyncSender<Result<(), CoreError>>,
    shutdown: Option<tokio::sync::mpsc::UnboundedSender<Instant>>,
    stopping_flag: Arc<AtomicBool>,
) {
    let policy = config.policy;
    let opened = if config.maintenance_only {
        schema::open_for_maintenance(&root, &policy, &config.migrations)
    } else {
        open_with_plan(&root, &policy, &config.migrations)
    };
    let mut connection = match opened {
        Ok(connection) => connection,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    // An offline purge does not depend on a readable retention policy.
    // Preview still reports errors from the policy it explicitly requests.
    let input_retention = match retention::load(&root) {
        Ok(policy) => policy,
        Err(_) if config.maintenance_only => InputRetention::Keep,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    #[cfg(all(test, feature = "test-support"))]
    let mut job_limits = admission::AcceptanceLimits::default();
    #[cfg(not(all(test, feature = "test-support")))]
    let job_limits = admission::AcceptanceLimits::default();
    let _ = ready.send(Ok(()));
    let mut stopping = false;
    let mut live_attempts = execution::LiveAttempts::with_vram_headroom(policy.vram_headroom_bytes);
    let mut shutdown_deadline: Option<Instant> = None;
    let mut active_uploads = inputs::ActiveUploads::new();
    let mut preparation_space = Vec::<(u64, std::sync::Weak<()>)>::new();
    let mut input_pin_counts = inputs::InputPinCounts::new();
    let mut input_cleanup_cursor = inputs::CleanupCursor::default();
    #[cfg(test)]
    let mut fail_next_shutdown_commit = false;
    #[cfg(all(test, feature = "test-support"))]
    let mut fail_next_job_commit = false;
    #[cfg(all(test, feature = "test-support"))]
    let mut fail_next_storage_delete_settle = false;
    #[cfg(test)]
    let mut pause_next_shutdown: Option<(mpsc::SyncSender<()>, Receiver<()>)> = None;
    let mut preparation_epoch = admission::AdmissionEpoch::default();
    while let Ok(command) = receiver.recv() {
        let (command, deadline) = match command {
            Command::Before { command, deadline } => {
                if deadline.expired() {
                    continue;
                }
                (*command, Some(deadline))
            }
            command => (command, None),
        };
        // Fresh admission compares this epoch with its read snapshot. The
        // generation moves after a handler whose command may have changed disk
        // usage that the caller-side free-space observation cannot recheck in SQL.
        let mut invalidates_preparation =
            command.preparation_effect() == PreparationEffect::Invalidates;
        match command {
            #[cfg(feature = "test-support")]
            Command::StoreProbe(probe, reply) => {
                let _ = reply.send(probe.run(&mut connection, policy.allocations));
            }
            Command::LookupReceipt(auth, request, reply) => {
                let _ = reply.send(submission::lookup_receipt(&connection, &auth, request));
            }
            Command::ExecutionRead(command) => {
                command.handle(&connection, policy.control_response_bytes)
            }
            Command::ResultRead(command) => {
                command.handle(&connection, policy.control_response_bytes)
            }
            #[cfg(all(test, feature = "test-support"))]
            Command::PauseExecutionQueue(entered, resume) => {
                let _ = entered.send(());
                let _ = resume.recv_timeout(Duration::from_secs(5));
            }
            Command::Execution(command) => {
                live_attempts.handle(&mut connection, command, stopping, deadline.as_ref())
            }
            Command::Results(mut command) => {
                if !stopping && let results::ResultCommand::Reserve(request, reply) = &mut command {
                    let reserved = reserved_preparation_bytes(&mut preparation_space);
                    let Ok(free) = root.available_space_bytes() else {
                        let _ = reply.send(Err(CoreError::StoreUnavailable));
                        continue;
                    };
                    request.available_space_bytes = request
                        .available_space_bytes
                        .min(free)
                        .saturating_sub(reserved);
                }
                results::handle(&mut connection, command, stopping)
            }
            Command::Allocation(command) => allocations::handle(
                &mut connection,
                command,
                policy.allocations,
                stopping,
                deadline.as_ref(),
            ),
            Command::AuthorizeResourceManagement(request, reply) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    reauthorization::authorize_resource_management(&mut connection, request)
                };
                let _ = reply.send(result);
            }
            Command::Uninstall(full, apply, reply) => {
                let result = if config.maintenance_only {
                    uninstall::run(&root, &mut connection, full, apply)
                } else {
                    Err(CoreError::Busy)
                };
                let _ = reply.send(result);
            }
            Command::Preparation(command) => preparation::handle(
                &root,
                &mut connection,
                command,
                &live_attempts,
                stopping,
                config.maintenance_only,
            ),
            Command::Operations(command) => operations::handle(
                &mut connection,
                command,
                policy.allocations,
                stopping,
                deadline.as_ref(),
            ),
            Command::StorageDelete(command) => {
                let shutdown_expired =
                    shutdown_deadline.is_some_and(|deadline| Instant::now() >= deadline);
                #[cfg(all(test, feature = "test-support"))]
                if fail_next_storage_delete_settle && command.is_settlement() {
                    fail_next_storage_delete_settle = false;
                    command.reply_settlement_failure();
                } else {
                    storage_delete::handle(
                        &mut connection,
                        command,
                        stopping,
                        shutdown_expired,
                        &input_pin_counts,
                    );
                }
                #[cfg(not(all(test, feature = "test-support")))]
                storage_delete::handle(
                    &mut connection,
                    command,
                    stopping,
                    shutdown_expired,
                    &input_pin_counts,
                );
            }
            Command::Before { .. } => unreachable!("deadline wrapper is removed on dequeue"),
            Command::AuthorizeScopes(request, scopes, reply) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    reauthorization::authorize_scopes(&mut connection, request, scopes)
                };
                let _ = reply.send(result);
            }
            Command::AuthorizeExecution(request, reply) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    reauthorization::authorize(&mut connection, request)
                };
                let _ = reply.send(result);
            }
            Command::Identity(response) => {
                let _ = response.send(read_identity(&connection));
            }
            Command::HasActiveJobs(response) => {
                let active = connection
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM job_execution WHERE state IN ('queued','running','cancel_requested'))",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .map(|exists| exists != 0)
                    .map_err(|_| CoreError::StoreUnavailable);
                let _ = response.send(active);
            }
            Command::Enroll(enrollment, response) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    enroll(&mut connection, enrollment)
                };
                let _ = response.send(result);
            }
            Command::Authenticate(client_id, digest, response) => {
                let _ = response.send(authenticate(&mut connection, client_id, digest));
            }
            Command::Snapshot(client_id, digest, response) => {
                let result = authenticate(&mut connection, client_id, digest).and_then(|context| {
                    let identity = read_identity(&connection)?;
                    Ok((identity, context))
                });
                let _ = response.send(result);
            }
            Command::Revoke(context, response) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    revoke_self(&mut connection, context)
                };
                let _ = response.send(result);
            }
            Command::Shutdown(context, instance_id, key, response) => {
                #[cfg(test)]
                if let Some((started, release)) = pause_next_shutdown.take() {
                    let _ = started.send(());
                    let _ = release.recv();
                }
                #[cfg(test)]
                let fail_commit = std::mem::take(&mut fail_next_shutdown_commit);
                #[cfg(not(test))]
                let fail_commit = false;
                let attempt_started = Instant::now();
                let result = request_shutdown(
                    &mut connection,
                    context,
                    instance_id,
                    key,
                    stopping,
                    fail_commit,
                );
                if let Ok(accepted) = &result
                    && matches!(
                        accepted.state,
                        OperationState::Queued | OperationState::Running
                    )
                {
                    stopping = true;
                    stopping_flag.store(true, Ordering::Release);
                    let _ = mark_shutdown_running(&mut connection, accepted.operation_id.as_str());
                    // This is emitted after request_shutdown commits. Replayed
                    // queued intent re-arms coordination if an earlier wakeup
                    // was delayed or consumed during coordinator startup.
                    if let Some(shutdown) = &shutdown {
                        let _ = mark_shutdown_quiescing(
                            &mut connection,
                            accepted.operation_id.as_str(),
                        );
                        if !accepted.replayed {
                            shutdown_deadline = Some(
                                attempt_started
                                    .checked_add(Duration::from_millis(
                                        policy.shutdown_timeout_ms.into(),
                                    ))
                                    .unwrap_or(attempt_started),
                            );
                        }
                        let deadline = shutdown_deadline.unwrap_or(attempt_started);
                        let _ = shutdown.send(deadline);
                    }
                }
                let _ = response.send(result);
            }
            Command::ShowOperation(context, operation_id, response) => {
                let _ = response.send(show_operation(&connection, context, operation_id));
            }
            Command::ReservePreparationBytes(length, sample, response) => {
                let result = (|| {
                    if stopping {
                        return Err(CoreError::Busy);
                    }
                    let reserved = reserved_preparation_bytes(&mut preparation_space);
                    let available = match sample {
                        Some(available) => available,
                        None => root
                            .available_space_bytes()
                            .map_err(|_| CoreError::StoreUnavailable)?,
                    };
                    inputs::check_preparation_space(&connection, available, reserved, length)?;
                    let lease = Arc::new(());
                    preparation_space.push((length, Arc::downgrade(&lease)));
                    Ok(lease)
                })();
                let _ = response.send(result);
            }
            Command::ReserveUpload(
                context,
                declared_length,
                media_type,
                available_space_bytes,
                response,
            ) => {
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    let reserved = reserved_preparation_bytes(&mut preparation_space);
                    root.available_space_bytes()
                        .map_err(|_| CoreError::StoreUnavailable)
                        .and_then(|current| {
                            reserve_upload(
                                &mut connection,
                                context,
                                declared_length,
                                &media_type,
                                available_space_bytes.min(current).saturating_sub(reserved),
                            )
                        })
                };
                let result = result.inspect(|reservation| {
                    active_uploads.insert(
                        reservation.reservation_id.clone(),
                        reservation.lease.clone(),
                    );
                });
                let _ = response.send(result);
            }
            Command::CompleteUpload(context, reservation, input, response) => {
                let reservation_id = reservation.reservation_id.clone();
                let result = if stopping {
                    Err(CoreError::Busy)
                } else {
                    complete_upload(&mut connection, context, reservation, input)
                };
                if result.is_ok() {
                    active_uploads.remove(&reservation_id);
                }
                let _ = response.send(result);
            }
            Command::AbandonUpload(reservation_id, response) => {
                let result = abandon_upload(&mut connection, &reservation_id);
                if result.is_ok() {
                    active_uploads.remove(&reservation_id);
                }
                let _ = response.send(result);
            }
            Command::PinVerifiedInputs(context, input_ids, response) => {
                let result =
                    inputs::pin_inputs(&mut connection, context, input_ids, &mut input_pin_counts);
                let _ = response.send(result);
            }
            Command::ClaimInputCleanup(requested_time_ms, response) => {
                let result = inputs::claim_input_cleanup(
                    &mut connection,
                    &mut active_uploads,
                    &mut input_pin_counts,
                    &mut input_cleanup_cursor,
                    requested_time_ms,
                    input_retention,
                );
                let _ = response.send(result);
            }
            Command::ConfirmInputCleanup(claim, response) => {
                let _ = response.send(inputs::confirm_input_cleanup(&mut connection, claim));
            }
            Command::PreviewInputRetention(requested, response) => {
                let _ = response.send(
                    retention::load(&root)
                        .and_then(|current| retention::preview(&connection, current, requested)),
                );
            }
            Command::InputFileKnown(input_id, response) => {
                let _ = response.send(inputs::input_file_known(&connection, &input_id));
            }
            #[cfg(all(test, feature = "test-support"))]
            Command::JobLimits(limits, reply) => {
                job_limits = limits;
                let _ = reply.send(Ok(()));
            }
            Command::ReadSubmission(auth, key, request, reply) => {
                let _ = reply.send(submission::read_state(
                    &mut connection,
                    auth,
                    key,
                    request,
                    preparation_epoch,
                ));
            }
            Command::CommitSubmission(commit, reply) => {
                #[cfg(all(test, feature = "test-support"))]
                let fail_commit = fail_next_job_commit;
                #[cfg(not(all(test, feature = "test-support")))]
                let fail_commit = false;
                let result = submission::finish(
                    &mut connection,
                    submission::ActorTurn {
                        root: &root,
                        epoch: preparation_epoch,
                        policy: admission::AcceptancePolicy {
                            stopping,
                            fail_commit,
                            response_limit: policy.control_response_bytes,
                            limits: job_limits,
                        },
                    },
                    *commit,
                );
                #[cfg(all(test, feature = "test-support"))]
                if !matches!(result, Ok(submission::CommitOutcome::Stale)) {
                    fail_next_job_commit = false;
                }
                // Stale, probe-only, replay and rejected results roll back or
                // change no admission fact. A committed fresh acceptance is charged
                // to later finishes; a store failure may follow an unknown COMMIT.
                match &result {
                    Ok(submission::CommitOutcome::Accepted(_)) => {
                        preparation_epoch.admissions = preparation_epoch.admissions.wrapping_add(1);
                    }
                    Err(error) if error.code == dissect3d_api::ErrorCode::StoreUnavailable => {
                        invalidates_preparation = true;
                    }
                    _ => {}
                }
                let _ = reply.send(result);
            }
            Command::ReadRetry(auth, key, source, reply) => {
                let _ = reply.send(retry::read_retry(
                    &mut connection,
                    &auth,
                    &key,
                    &source,
                    preparation_epoch,
                ));
            }
            Command::FinishRetry(auth, key, source, prepared, reply) => {
                #[cfg(all(test, feature = "test-support"))]
                let fail_commit = fail_next_job_commit;
                #[cfg(not(all(test, feature = "test-support")))]
                let fail_commit = false;
                let result = retry::finish_retry(
                    &mut connection,
                    submission::ActorTurn {
                        root: &root,
                        epoch: preparation_epoch,
                        policy: admission::AcceptancePolicy {
                            stopping,
                            fail_commit,
                            response_limit: policy.control_response_bytes,
                            limits: job_limits,
                        },
                    },
                    retry::RetryFinish {
                        auth,
                        key,
                        source,
                        prepared: *prepared,
                    },
                );
                #[cfg(all(test, feature = "test-support"))]
                if !matches!(result, Ok(None)) {
                    fail_next_job_commit = false;
                }
                // As for submission: a committed fresh retry is charged to later
                // finishes; a store failure may follow an unknown COMMIT.
                match &result {
                    Ok(Some(receipt)) if !receipt.replayed => {
                        preparation_epoch.admissions = preparation_epoch.admissions.wrapping_add(1);
                    }
                    Err(error) if error.code == dissect3d_api::ErrorCode::StoreUnavailable => {
                        invalidates_preparation = true;
                    }
                    _ => {}
                }
                let _ = reply.send(result);
            }
            Command::ShowJob(auth, id, reply) => {
                let _ = reply.send(jobs::show(
                    &connection,
                    auth,
                    id,
                    policy.control_response_bytes,
                ));
            }
            Command::ListJobs(auth, query, reply) => {
                let _ = reply.send(jobs::list(
                    &connection,
                    auth,
                    query,
                    policy.control_response_bytes,
                ));
            }
            #[cfg(all(test, feature = "test-support"))]
            Command::FailNextJobCommit(reply) => {
                fail_next_job_commit = true;
                let _ = reply.send(Ok(()));
            }
            #[cfg(all(test, feature = "test-support"))]
            Command::FailNextStorageDeleteSettle(reply) => {
                fail_next_storage_delete_settle = true;
                let _ = reply.send(Ok(()));
            }
            Command::JobAuditBatch(after, reply) => {
                let _ = reply.send(jobs::audit_batch(&connection, after));
            }
            Command::MarkJobInputFault(id, reply) => {
                let _ = reply.send(jobs::mark_fault(&connection, id));
            }
            Command::CompleteShutdown(instance_id, response) => {
                // A clean commit queued before expiry must still be refused if
                // the actor reaches it after the shared shutdown deadline.
                let result = if shutdown_deadline.is_some_and(|deadline| Instant::now() >= deadline)
                {
                    Err(CoreError::Busy)
                } else {
                    complete_shutdown(&mut connection, instance_id)
                };
                let _ = response.send(result);
            }
            Command::SignalShutdown(instance_id, timeout_ms, response) => {
                let attempted = Instant::now();
                let deadline = attempted
                    .checked_add(Duration::from_millis(u64::from(timeout_ms)))
                    .unwrap_or(attempted);
                let result = if stopping {
                    shutdown_deadline.ok_or(CoreError::Busy)
                } else {
                    signal_shutdown(&mut connection, instance_id).map(|_| {
                        stopping = true;
                        stopping_flag.store(true, Ordering::Release);
                        shutdown_deadline = Some(deadline);
                        deadline
                    })
                };
                let _ = response.send(result);
            }
            #[cfg(test)]
            Command::LimitDatabasePages(response) => {
                let result = connection
                    .pragma_query_value(None, "page_count", |row| row.get::<_, u32>(0))
                    .map_err(|_| CoreError::StoreUnavailable)
                    .and_then(|pages| {
                        connection
                            .pragma_update(None, "max_page_count", pages.saturating_add(1))
                            .map_err(|_| CoreError::StoreUnavailable)
                    });
                let _ = response.send(result);
            }
            #[cfg(test)]
            Command::FailNextShutdownCommit => {
                fail_next_shutdown_commit = true;
            }
            #[cfg(test)]
            Command::PauseNextShutdown(started, release, configured) => {
                pause_next_shutdown = Some((started, release));
                let _ = configured.send(());
            }
            #[cfg(test)]
            Command::SeedOperationHistory(count, response) => {
                let result = (|| {
                    let transaction = connection
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .map_err(|_| CoreError::StoreUnavailable)?;
                    let identity = read_identity(&transaction)?;
                    let now = now_ms()?;
                    for index in 0..count {
                        let operation = format!("op_{index:032x}");
                        transaction
                            .execute(
                                "INSERT INTO core_operations(operation_id,client_id,idempotency_key,kind,instance_id,
                                 fingerprint,state,phase,created_at_ms,updated_at_ms)
                                 VALUES(?1,'cli_0123456789abcdef0123456789abcdef',?1,'engine.shutdown',?2,zeroblob(32),
                                 'succeeded','shutdown_committed',?3,?3)",
                                rusqlite::params![operation, identity.instance_id.as_str(), now],
                            )
                            .map_err(|_| CoreError::StoreUnavailable)?;
                    }
                    transaction
                        .commit()
                        .map_err(|_| CoreError::StoreUnavailable)
                })();
                let _ = response.send(result);
            }
            Command::Close => break,
        }
        if invalidates_preparation {
            preparation_epoch.generation = preparation_epoch.generation.wrapping_add(1);
        }
    }
    drop(connection);
    // The authority lease is dropped only after SQLite has closed.
}
