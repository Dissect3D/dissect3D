//! FEAT-07a T-08 `models.unload` orchestration against the real Store: an
//! idle allocation is released only after reclamation converges; a stuck
//! release keeps its memory unconfirmed and marks the device; an executing
//! attempt is protected; exact replays return the original operation.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
use super::*;
use crate::domain::operations::UnloadPhase;
use crate::domain::resources::ResourcePolicy;
use crate::execution::loaded::{LoadedProfile, LoadedWorkers, Reservation};
use crate::resources::unload::{UnloadError, UnloadService};
use crate::resources::{ProbeConfig, ResourceMonitor};
use crate::store::operations::StoredOperation;
use dissect3d_api::{
    DeviceHealth, MaintenanceOperationTarget, MemoryModel, ModelsUnloadOptions,
    ModelsUnloadRequest, OperationState,
};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput, RootPurpose};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const BASELINE: u64 = 15_000_000_000;
const HELD: u64 = 4_000_000_000;

struct Host {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    context: AuthContext,
    free: Arc<AtomicU64>,
    monitor: Arc<ResourceMonitor>,
    loaded: Arc<LoadedWorkers>,
    service: Arc<UnloadService>,
    /// Dispatch turns the service asked for.
    wakes: Arc<AtomicUsize>,
}

fn host(reclamation_timeout_ms: u64) -> Host {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("engine");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let identity = store.identity().unwrap();
    let client = ClientId::parse("cli_11111111111111111111111111111111").unwrap();
    let digest = TokenDigest::new([1; 32]);
    store
        .enroll(VerifiedEnrollment::new_submission_access(
            current_owner_identity().unwrap(),
            identity.installation_id.clone(),
            identity.instance_id.clone(),
            EnrollmentId::parse("enr_11111111111111111111111111111111").unwrap(),
            client.clone(),
            digest.clone(),
        ))
        .unwrap();
    store
        .authorize_resource_management(reauthorization::VerifiedAuthorization {
            owner: current_owner_identity().unwrap(),
            installation_id: identity.installation_id,
            instance_id: identity.instance_id,
            client_id: client.clone(),
            token_digest: digest.clone(),
            authorization_id: "aut_11111111111111111111111111111111".into(),
        })
        .unwrap();
    let context = store.authenticate(client, digest).unwrap();
    let free = Arc::new(AtomicU64::new(BASELINE));
    let reading = Arc::clone(&free);
    let script = move || {
        let free = reading.load(Ordering::SeqCst);
        Ok(ProbeOutput {
            status: ProbeExitStatus::Exited(0),
            stdout: format!(
                r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{{
                "device_id":"cuda:0","accelerator_kind":"cuda","name":"Fixture GPU",
                "driver_or_os_version":"566.14","memory_model":"discrete_vram","memory":{{
                "total_bytes":17179869184,"driver_free_bytes":{free},"total_unified_bytes":null,
                "recommended_working_set_bytes":null,"current_allocated_bytes":null}}}}]}}"#
            )
            .into_bytes(),
            stdout_truncated: false,
            stderr: Vec::new(),
            stderr_truncated: false,
            cleanup_confirmed: true,
        })
    };
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(script)),
        ResourcePolicy {
            reclamation_timeout_ms,
            ..ResourcePolicy::default()
        },
    ));
    monitor.refresh_blocking();
    let loaded = Arc::new(LoadedWorkers::holding_idle());
    let wakes = Arc::new(AtomicUsize::new(0));
    let woken = Arc::clone(&wakes);
    let service = Arc::new(UnloadService::new(
        Arc::clone(&store),
        Arc::new(crate::support::Catalog::empty()),
        Arc::clone(&loaded),
        Arc::clone(&monitor),
        Box::new(move || {
            woken.fetch_add(1, Ordering::SeqCst);
        }),
    ));
    Host {
        _dir: dir,
        store,
        context,
        free,
        monitor,
        loaded,
        service,
        wakes,
    }
}

impl Host {
    /// A GPU attempt that held `HELD` bytes; idle unless `active`.
    fn attempt(&self, attempt_id: &str, active: bool) {
        self.loaded.reserve_active(
            attempt_id,
            LoadedProfile {
                support_ref: "test.mesh-copy@fixture-r2".into(),
                task_id: "dissect3d.test.mesh-copy".into(),
                task_version: "1.0".into(),
                runtime_ref: "rt@r".into(),
                variant: "default".into(),
            },
            vec!["cuda:0".into()],
            Reservation {
                allocation: None,
                device_id: Some("cuda:0".into()),
                memory_bytes: HELD,
                baseline_free_bytes: Some(BASELINE),
                memory_model: Some(MemoryModel::DiscreteVram),
            },
        );
        if !active {
            assert!(self.loaded.hold_idle(attempt_id));
        }
    }

    async fn unload(
        &self,
        key: &str,
    ) -> Result<dissect3d_api::MaintenanceOperationReceipt, UnloadError> {
        self.service
            .request_unload(
                self.context.clone(),
                IdempotencyKey::parse(key).unwrap(),
                ModelsUnloadRequest {
                    api_version: "1.0".into(),
                    kind: "models.unload".into(),
                    target: MaintenanceOperationTarget::AllLoaded {},
                    options: ModelsUnloadOptions {},
                    required_features: Vec::new(),
                },
            )
            .await
    }

    /// Poll the operation until it is terminal.
    async fn settled(
        &self,
        operation_id: &OperationId,
    ) -> dissect3d_api::MaintenanceOperationSnapshot {
        for _ in 0..200 {
            let store = Arc::clone(&self.store);
            let (context, id) = (self.context.clone(), operation_id.clone());
            let shown =
                tokio::task::spawn_blocking(move || store.show_maintenance_operation(&context, id))
                    .await
                    .unwrap()
                    .unwrap();
            let StoredOperation::Unload(snapshot) = shown else {
                panic!("an unload operation");
            };
            if !matches!(
                snapshot.state,
                OperationState::Queued | OperationState::Running
            ) {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the unload never settled");
    }

    fn tracked(&self) -> u64 {
        self.loaded
            .tracked_by_device()
            .get("cuda:0")
            .copied()
            .unwrap_or(0)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_allocation_is_released_after_reclamation_and_replays_exactly() {
    let host = host(2_000);
    // Nothing loaded: committed as already unloaded, replayed exactly.
    let first = host.unload("u-empty").await.unwrap();
    assert_eq!(
        (first.state, first.replayed),
        (OperationState::Succeeded, false)
    );
    let again = host.unload("u-empty").await.unwrap();
    assert_eq!(
        (&again.operation_id, again.replayed),
        (&first.operation_id, true)
    );
    assert_eq!(
        host.settled(&first.operation_id).await.phase,
        "already_unloaded"
    );

    host.attempt("a1", false);
    assert_eq!(host.tracked(), HELD);
    let receipt = host.unload("u-idle").await.unwrap();
    assert_eq!(receipt.state, OperationState::Queued);
    assert_eq!(receipt.target, MaintenanceOperationTarget::AllLoaded {});
    let done = host.settled(&receipt.operation_id).await;
    assert_eq!(
        (done.state, done.phase.as_str()),
        (OperationState::Succeeded, "unload_committed")
    );
    assert_eq!(done.error, None);
    assert_eq!(host.tracked(), 0, "released only once reclaimed");
    // Queued work waiting on that memory gets a dispatch turn; a no-op
    // unload asked for none.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while host.wakes.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(host.wakes.load(Ordering::SeqCst), 1);
    // A replay after completion returns the original, not a new release.
    let replay = host.unload("u-idle").await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation_id, receipt.operation_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stuck_release_keeps_its_memory_unconfirmed_and_marks_the_device() {
    let host = host(300);
    host.attempt("a1", false);
    // The driver never returns the memory.
    host.free.store(BASELINE - HELD, Ordering::SeqCst);
    let receipt = host.unload("u-stuck").await.unwrap();
    let done = host.settled(&receipt.operation_id).await;
    assert_eq!(done.state, OperationState::Failed);
    assert_eq!(done.phase, UnloadPhase::Failed.as_str());
    assert_eq!(done.error.as_deref(), Some("reclamation_timeout"));
    assert_eq!(host.tracked(), HELD, "never claimed freed");
    assert!(host.loaded.unconfirmed_on("cuda:0"));
    let device = &host.monitor.snapshot(&HashMap::new()).devices[0];
    assert_eq!(device.health, DeviceHealth::Unhealthy);
    assert_eq!(
        host.unload("u-after").await,
        Err(UnloadError::CleanupUnconfirmed)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_executing_attempt_is_protected_and_nothing_is_accepted() {
    let host = host(2_000);
    host.attempt("a1", false);
    host.attempt("a2", true);
    assert_eq!(
        host.unload("u-busy").await,
        Err(UnloadError::ActiveExecutionProtected {
            active_attempt_count: 1
        })
    );
    // Neither the idle nor the active allocation changed.
    assert_eq!(host.tracked(), 2 * HELD);
    assert!(!host.loaded.is_unloading_for_device("cuda:0"));
    let store = Arc::clone(&host.store);
    let context = host.context.clone();
    let found = tokio::task::spawn_blocking(move || {
        store.find_unload_operation(
            &context,
            IdempotencyKey::parse("u-busy").unwrap(),
            crate::domain::operations::UnloadTargetRecord::AllLoaded,
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(found, None, "a refused unload records nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_unloads_share_one_release_and_never_claim_it_early() {
    let host = host(3_000);
    host.attempt("a1", false);
    // Reclamation stalls until the driver frees the memory.
    host.free.store(BASELINE - HELD, Ordering::SeqCst);
    let first = host.unload("u-first").await.unwrap();
    // Another key joins the release in progress instead of reporting
    // `already_unloaded`.
    let second = host.unload("u-second").await.unwrap();
    assert_eq!(second.state, OperationState::Queued);
    // The same key, raced, yields one operation.
    let (a, b) = tokio::join!(host.unload("u-same"), host.unload("u-same"));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.operation_id, b.operation_id);
    assert!(a.replayed != b.replayed, "exactly one creates it");
    assert_eq!(host.tracked(), HELD, "nothing released before reclamation");
    host.free.store(BASELINE, Ordering::SeqCst);
    for id in [&first.operation_id, &second.operation_id, &a.operation_id] {
        let done = host.settled(id).await;
        assert_eq!(
            (done.state, done.phase.as_str()),
            (OperationState::Succeeded, "unload_committed")
        );
    }
    assert_eq!(host.tracked(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_unload_fails_when_the_shared_release_ends_unconfirmed() {
    let host = host(300);
    host.attempt("a1", false);
    host.free.store(BASELINE - HELD, Ordering::SeqCst);
    let first = host.unload("u-first").await.unwrap();
    let second = host.unload("u-second").await.unwrap();
    let joined = host.settled(&second.operation_id).await;
    assert_eq!(joined.state, OperationState::Failed);
    assert_eq!(joined.error.as_deref(), Some("cleanup_unconfirmed"));
    assert_eq!(
        host.settled(&first.operation_id).await.error.as_deref(),
        Some("reclamation_timeout")
    );
    assert_eq!(host.tracked(), HELD);
}
