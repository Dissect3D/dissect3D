//! FEAT-07a T-08 `models.unload` orchestration against the real Store, kept
//! as FEAT-07b T-06 accounting regressions: an idle allocation (a durable
//! standalone grant whose recorded tree has already exited) is released only
//! after native evidence and reclamation converge; a stuck release keeps its
//! memory unconfirmed and marks the device; an executing attempt is
//! protected; exact replays return the original operation.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
use super::*;
use crate::domain::operations::UnloadPhase;
use crate::domain::resources::ResourcePolicy;
use crate::execution::loaded::{LiveTree, LoadedProfile, LoadedWorkers, Reservation};
use crate::execution::unload::{UnloadError, UnloadService};
use crate::execution_fixture::idle_tree_tests::{IdleTree, STEP};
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

/// A live idle tree the engine owns, and its independent witnesses.
struct LiveIdle {
    allocation: crate::store::allocations::AllocationId,
    root: Arc<dissect3d_platform::ProcessWatcher>,
    child: Option<Arc<dissect3d_platform::ProcessWatcher>>,
    dir: tempfile::TempDir,
}

impl LiveIdle {
    fn members(&self) -> impl Iterator<Item = &Arc<dissect3d_platform::ProcessWatcher>> {
        std::iter::once(&self.root).chain(self.child.iter())
    }

    fn all_alive(&self) -> bool {
        self.members()
            .all(|member| !member.wait(Duration::ZERO).unwrap())
    }

    fn all_stopped(&self) -> bool {
        self.members()
            .all(|member| member.wait(Duration::ZERO).unwrap())
    }
}

fn profile() -> LoadedProfile {
    LoadedProfile {
        support_ref: "test.mesh-copy@fixture-r2".into(),
        task_id: "dissect3d.test.mesh-copy".into(),
        task_version: "1.0".into(),
        runtime_ref: "rt@r".into(),
        variant: "default".into(),
    }
}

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
    /// Permits for native stops (gated hosts only).
    gate: Arc<tokio::sync::Semaphore>,
    /// Tree members that must have exited before any probe runs.
    watched: Arc<std::sync::Mutex<Vec<Arc<dissect3d_platform::ProcessWatcher>>>>,
    /// Probes that ran while a watched member was still alive.
    probes_beside_live_tree: Arc<AtomicUsize>,
}

fn host(reclamation_timeout_ms: u64) -> Host {
    host_with(reclamation_timeout_ms, false)
}

fn host_with(reclamation_timeout_ms: u64, gated: bool) -> Host {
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
    let watched: Arc<std::sync::Mutex<Vec<Arc<dissect3d_platform::ProcessWatcher>>>> =
        Arc::default();
    let probes_beside_live_tree = Arc::new(AtomicUsize::new(0));
    let (members, beside) = (Arc::clone(&watched), Arc::clone(&probes_beside_live_tree));
    let script = move || {
        // An independent witness: every watched member already exited.
        let live = members
            .lock()
            .unwrap()
            .iter()
            .any(|member| !member.wait(Duration::ZERO).unwrap_or(false));
        if live {
            beside.fetch_add(1, Ordering::SeqCst);
        }
        let free = reading.load(Ordering::SeqCst);
        Ok(ProbeOutput {
            status: ProbeExitStatus::Exited(0),
            stdout: format!(
                r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{{
                "device_id":"cuda:0","accelerator_kind":"cuda","name":"Fixture GPU",
                "driver_or_os_version":"566.14","memory_model":"discrete_vram",
                "physical_device_id":"GPU-0123abcd-0000-4000-8000-00000000000a","memory":{{
                "total_bytes":17179869184,"driver_free_bytes":{free},"total_unified_bytes":null,
                "recommended_working_set_bytes":null,"current_allocated_bytes":null}}}},{{
                "device_id":"mps:0","accelerator_kind":"mps","name":"Fixture unified GPU",
                "driver_or_os_version":"fixture","memory_model":"unified_memory","memory":{{
                "total_bytes":null,"driver_free_bytes":null,"total_unified_bytes":17179869184,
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
    let gate = Arc::new(tokio::sync::Semaphore::new(if gated {
        0
    } else {
        tokio::sync::Semaphore::MAX_PERMITS
    }));
    let service = Arc::new(
        UnloadService::new(
            Arc::clone(&store),
            Arc::new(crate::support::Catalog::empty()),
            Arc::clone(&loaded),
            Arc::clone(&monitor),
            Box::new(move || {
                woken.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .with_stop_gate(Arc::clone(&gate))
        .with_recovery(
            Arc::default(),
            Arc::default(),
            Arc::new(OwnedRoot::open(&path, RootPurpose::EngineData).unwrap()),
        ),
    );
    Host {
        _dir: dir,
        store,
        context,
        free,
        monitor,
        loaded,
        service,
        wakes,
        gate,
        watched,
        probes_beside_live_tree,
    }
}

impl Host {
    /// A prepared standalone grant of `HELD` bytes on cuda:0 (fresh sample).
    async fn prepared(&self) -> crate::store::allocations::IdleGrant {
        let sample = self
            .monitor
            .fresh_sample(
                &crate::resources::DeviceSelector::Ordinal("cuda:0".into()),
                std::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            store.prepare_idle_allocation(crate::store::allocations::NewIdleAllocation {
                model_id: "test.mesh-copy".into(),
                profile_ref: "test.mesh-copy@fixture-r2".into(),
                tracked_bytes: None,
                sample,
            })
        })
        .await
        .unwrap()
        .unwrap()
    }

    /// A live contained idle allocation. Tests of successful unload use a
    /// single worker on macOS, whose guardian cannot confirm forked closure.
    async fn live_tree(&self) -> LiveIdle {
        let grant = self.prepared().await;
        self.live_tree_for(
            grant,
            "cuda:0",
            MemoryModel::DiscreteVram,
            !cfg!(target_os = "macos"),
        )
        .await
    }

    /// A live tree on a unified-memory device: fresh observation after
    /// whole-tree cleanup, with no discrete-memory threshold.
    async fn live_unified_tree(&self) -> LiveIdle {
        let now = std::time::Instant::now();
        let store = Arc::clone(&self.store);
        let grant = tokio::task::spawn_blocking(move || {
            store.prepare_idle_allocation(crate::store::allocations::NewIdleAllocation {
                model_id: "test.mesh-copy".into(),
                profile_ref: "test.mesh-copy@fixture-r2".into(),
                tracked_bytes: None,
                sample: crate::domain::resources::DeviceSample {
                    device_id: "mps:0".into(),
                    memory: crate::domain::resources::SampledMemory::Unified,
                    started: now,
                    observed: now,
                },
            })
        })
        .await
        .unwrap()
        .unwrap();
        self.live_tree_for(
            grant,
            "mps:0",
            MemoryModel::UnifiedMemory,
            !cfg!(target_os = "macos"),
        )
        .await
    }

    async fn live_tree_for(
        &self,
        grant: crate::store::allocations::IdleGrant,
        device: &str,
        memory_model: MemoryModel,
        forked: bool,
    ) -> LiveIdle {
        let id = grant.grant.allocation_id.clone();
        let store = Arc::clone(&self.store);
        let recorded = id.clone();
        let tree = tokio::task::spawn_blocking(move || {
            let mut tree = IdleTree::launch_worker(grant.launch_nonce, forked, |_| Ok(())).unwrap();
            tree.identity_recorded(|identity| {
                store
                    .record_idle_launch(recorded, identity.clone())
                    .map_err(|_| ())
            })
            .unwrap();
            tree.tree_live(STEP).unwrap();
            tree
        })
        .await
        .unwrap();
        let IdleTree {
            process,
            dir,
            root,
            child,
            ..
        } = tree;
        self.loaded.insert_idle(
            id.as_str(),
            profile(),
            Reservation {
                allocation: Some(grant.grant),
                device_id: Some(device.into()),
                memory_bytes: HELD,
                baseline_free_bytes: (memory_model == MemoryModel::DiscreteVram)
                    .then_some(BASELINE),
                memory_model: Some(memory_model),
            },
        );
        self.loaded.attach_tree(
            id.as_str(),
            LiveTree {
                process,
                stop_gate: None,
                occupancy: None,
            },
        );
        LiveIdle {
            allocation: id,
            root: Arc::new(root.unwrap()),
            child: child.map(Arc::new),
            dir,
        }
    }

    fn allocation_state(&self, id: &crate::store::allocations::AllocationId) -> Option<String> {
        rusqlite::Connection::open(self._dir.path().join("engine").join(DATABASE_NAME))
            .unwrap()
            .query_row(
                "SELECT state FROM accelerator_allocations WHERE allocation_id=?1",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    /// A standalone idle grant of `HELD` bytes on cuda:0, prepared from a
    /// fresh sample and launched with an identity whose tree has exited.
    async fn idle(&self) -> crate::store::allocations::AllocationId {
        let sample = self
            .monitor
            .fresh_sample(
                &crate::resources::DeviceSelector::Ordinal("cuda:0".into()),
                std::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap();
        let store = Arc::clone(&self.store);
        #[cfg(target_os = "macos")]
        let root_path = self._dir.path().join("engine");
        let grant = tokio::task::spawn_blocking(move || {
            let grant = store
                .prepare_idle_allocation(crate::store::allocations::NewIdleAllocation {
                    model_id: "test.mesh-copy".into(),
                    profile_ref: "test.mesh-copy@fixture-r2".into(),
                    tracked_bytes: None,
                    sample,
                })
                .unwrap();
            #[cfg(target_os = "macos")]
            {
                let root = OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap();
                let locator = grant.grant.allocation_id.locator().unwrap();
                root.ensure_private_directory(&locator).unwrap();
                let mut tree = IdleTree::launch_worker(grant.launch_nonce, false, |command| {
                    command.guardian_verdict_directory(&root, &locator)
                })
                .unwrap();
                tree.identity_recorded(|identity| {
                    store
                        .record_idle_launch(grant.grant.allocation_id.clone(), identity.clone())
                        .map_err(|_| ())
                })
                .unwrap();
                tree.tree_live(STEP).unwrap();
                std::fs::write(tree.dir.path().join("stop-root"), b"").unwrap();
                assert!(tree.root.as_ref().unwrap().wait(STEP).unwrap());
                tree.process
                    .terminate_tree(std::time::Instant::now() + STEP)
                    .unwrap();
            }
            #[cfg(not(target_os = "macos"))]
            {
                let mut identity = crate::store::cleanup::test_identity(
                    "ses_00000000000000000000000000000000",
                    "idle",
                );
                identity.session_nonce = grant.launch_nonce;
                store
                    .record_idle_launch(grant.grant.allocation_id.clone(), identity)
                    .unwrap();
            }
            grant.grant
        })
        .await
        .unwrap();
        let id = grant.allocation_id.clone();
        self.loaded.insert_idle(
            id.as_str(),
            profile(),
            Reservation {
                allocation: Some(grant),
                device_id: Some("cuda:0".into()),
                memory_bytes: HELD,
                baseline_free_bytes: Some(BASELINE),
                memory_model: Some(MemoryModel::DiscreteVram),
            },
        );
        id
    }

    /// A GPU attempt that held `HELD` bytes; idle unless `active`.
    fn attempt(&self, attempt_id: &str, active: bool) {
        self.loaded.reserve_active(
            attempt_id,
            profile(),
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
        Self::unload_on(&self.service, self.context.clone(), key).await
    }

    async fn unload_on(
        service: &Arc<UnloadService>,
        context: AuthContext,
        key: &str,
    ) -> Result<dissect3d_api::MaintenanceOperationReceipt, UnloadError> {
        service
            .request_unload(
                context,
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

    /// The projection follows the committed release; wait for it, bounded.
    async fn tracked_becomes(&self, expected: u64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while self.tracked() != expected {
            assert!(
                std::time::Instant::now() < deadline,
                "tracked stayed {} (expected {expected})",
                self.tracked()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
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

    host.idle().await;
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
    host.tracked_becomes(0).await;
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
    host.idle().await;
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
    host.idle().await;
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
    host.idle().await;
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
    host.tracked_becomes(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_unload_fails_when_the_shared_release_ends_unconfirmed() {
    let host = host(300);
    host.idle().await;
    host.free.store(BASELINE - HELD, Ordering::SeqCst);
    let first = host.unload("u-first").await.unwrap();
    let second = host.unload("u-second").await.unwrap();
    let joined = host.settled(&second.operation_id).await;
    assert_eq!(joined.state, OperationState::Failed);
    // CR-RM-03: every receipt naming the faulted member fails with its reason.
    assert_eq!(joined.error.as_deref(), Some("reclamation_timeout"));
    assert_eq!(
        host.settled(&first.operation_id).await.error.as_deref(),
        Some("reclamation_timeout")
    );
    assert_eq!(host.tracked(), HELD);
}

/// The receipt bound to `key`, if acceptance has committed.
async fn bound(
    host: &Host,
    key: &str,
) -> Option<crate::domain::operations::MaintenanceOperationRecord> {
    let store = Arc::clone(&host.store);
    let context = host.context.clone();
    let key = IdempotencyKey::parse(key).unwrap();
    tokio::task::spawn_blocking(move || store.unload_binding(&context, key))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permanent_store_loss_ends_unload_without_fabricating_release() {
    let host = host_with(5_000, true);
    let tree = host.live_tree().await;
    let receipt = host.unload("u-store-loss").await.unwrap();
    host.store.sender.send(Command::Close).unwrap();
    assert_eq!(
        host.store.identity().err(),
        Some(CoreError::StoreUnavailable)
    );
    host.gate.add_permits(1);
    assert!(
        host.loaded
            .releases_drained(std::time::Instant::now() + Duration::from_secs(2))
            .await,
        "release retried a permanently disconnected Store actor"
    );
    assert!(tree.all_stopped());
    assert_eq!(
        host.allocation_state(&tree.allocation).as_deref(),
        Some("held")
    );
    let persisted: String =
        rusqlite::Connection::open(host._dir.path().join("engine").join(DATABASE_NAME))
            .unwrap()
            .query_row(
                "SELECT state FROM core_operations WHERE operation_id=?1",
                [receipt.operation_id.as_str()],
                |r| r.get(0),
            )
            .unwrap();
    assert!(
        matches!(persisted.as_str(), "queued" | "running"),
        "{persisted}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_tree_is_accepted_before_termination_and_stopped_before_reclamation() {
    let host = host_with(5_000, true);
    let tree = host.live_tree().await;
    assert!(tree.all_alive());
    host.watched.lock().unwrap().extend(tree.members().cloned());
    // The caller disconnects once acceptance has committed: the engine owns
    // the release from then on.
    let service = Arc::clone(&host.service);
    let context = host.context.clone();
    let caller = tokio::spawn(async move { Host::unload_on(&service, context, "u-live").await });
    let deadline = std::time::Instant::now() + STEP;
    let accepted = loop {
        if let Some(record) = bound(&host, "u-live").await {
            break record;
        }
        assert!(std::time::Instant::now() < deadline, "never accepted");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    caller.abort();
    // Durable acceptance, with its original member, while the whole tree
    // is still alive: termination waits behind the barrier.
    assert!(matches!(
        accepted.state,
        OperationState::Queued | OperationState::Running
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(tree.all_alive(), "nothing stops before the barrier");
    assert_eq!(
        host.allocation_state(&tree.allocation).as_deref(),
        Some("held")
    );
    assert_eq!(host.tracked(), HELD);
    host.gate.add_permits(1);
    let done = host.settled(&accepted.operation_id).await;
    assert_eq!(
        (done.state, done.phase.as_str(), done.error.as_deref()),
        (OperationState::Succeeded, "unload_committed", None)
    );
    // Both members exited, each witnessed independently, and no probe ran
    // while either was alive.
    assert!(tree.all_stopped());
    assert_eq!(host.probes_beside_live_tree.load(Ordering::SeqCst), 0);
    host.tracked_becomes(0).await;
    assert_eq!(
        host.allocation_state(&tree.allocation).as_deref(),
        Some("released")
    );
    host.watched.lock().unwrap().clear();

    // A replacement loads; replaying the old key returns the original and
    // never stops it.
    let replacement = host.live_tree().await;
    let replay = host.unload("u-live").await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation_id, accepted.operation_id);
    host.gate.add_permits(1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(replacement.all_alive(), "a replay stops nothing");
    assert_eq!(
        host.allocation_state(&replacement.allocation).as_deref(),
        Some("held")
    );
    // Clean up through a new key: the same single release sequence.
    let cleanup = host.unload("u-replacement").await.unwrap();
    assert!(!cleanup.replayed);
    let done = host.settled(&cleanup.operation_id).await;
    assert_eq!(done.state, OperationState::Succeeded);
    assert!(replacement.all_stopped());
    drop((tree.dir, replacement.dir));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_root_that_exits_first_stays_held_until_the_whole_tree_is_cleaned_up() {
    let host = host_with(5_000, true);
    let tree = host
        .live_tree_for(
            host.prepared().await,
            "cuda:0",
            MemoryModel::DiscreteVram,
            true,
        )
        .await;
    let receipt = host.unload("u-orphan").await.unwrap();
    // The root exits by itself while its descendant keeps running: the
    // interim state is still held and never success.
    std::fs::write(tree.dir.path().join("stop-root"), b"").unwrap();
    assert!(tree.root.wait(STEP).unwrap(), "the root exits");
    assert!(!tree.child.as_ref().unwrap().wait(Duration::ZERO).unwrap());
    let interim = bound(&host, "u-orphan").await.unwrap();
    assert!(matches!(
        interim.state,
        OperationState::Queued | OperationState::Running
    ));
    assert_eq!(
        host.allocation_state(&tree.allocation).as_deref(),
        Some("held")
    );
    assert_eq!(host.tracked(), HELD);
    host.gate.add_permits(1);
    let done = host.settled(&receipt.operation_id).await;
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!(done.state, OperationState::Succeeded);
        assert!(tree.all_stopped(), "the descendant is cleaned up too");
    }
    #[cfg(target_os = "macos")]
    {
        assert_eq!(
            (done.state, done.error.as_deref()),
            (OperationState::Failed, Some("cleanup_unconfirmed"))
        );
        assert_eq!(
            host.allocation_state(&tree.allocation).as_deref(),
            Some("fault")
        );
        assert_eq!(host.tracked(), HELD);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unconfirmed_native_verdict_fails_even_with_free_memory() {
    // Injected: a grant whose launch identity was never recorded, so no
    // native evidence can exist. Memory reads fully free throughout.
    let host = host(2_000);
    let grant = host.prepared().await;
    let id = grant.grant.allocation_id.clone();
    host.loaded.insert_idle(
        id.as_str(),
        profile(),
        Reservation {
            allocation: Some(grant.grant),
            device_id: Some("cuda:0".into()),
            memory_bytes: HELD,
            baseline_free_bytes: Some(BASELINE),
            memory_model: Some(MemoryModel::DiscreteVram),
        },
    );
    let receipt = host.unload("u-unverified").await.unwrap();
    let done = host.settled(&receipt.operation_id).await;
    assert_eq!(
        (done.state, done.error.as_deref()),
        (OperationState::Failed, Some("cleanup_identity_unrecorded"))
    );
    assert_eq!(host.allocation_state(&id).as_deref(), Some("fault"));
    assert_eq!(host.tracked(), HELD, "never claimed freed");
    assert!(host.loaded.unconfirmed_on("cuda:0"));
    assert_eq!(
        host.unload("u-again").await,
        Err(UnloadError::CleanupUnconfirmed)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_loaded_needs_every_member_and_unified_memory_still_needs_tree_cleanup() {
    let host = host_with(5_000, true);
    let discrete = host.live_tree().await;
    let unified = host.live_unified_tree().await;
    let receipt = host.unload("u-both").await.unwrap();
    // One member's sequence runs; the receipt waits for the other.
    host.gate.add_permits(1);
    let deadline = std::time::Instant::now() + STEP;
    while discrete.all_alive() && unified.all_alive() {
        assert!(std::time::Instant::now() < deadline, "no member stopped");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let interim = bound(&host, "u-both").await.unwrap();
    assert!(matches!(
        interim.state,
        OperationState::Queued | OperationState::Running
    ));
    host.gate.add_permits(1);
    let done = host.settled(&receipt.operation_id).await;
    assert_eq!(
        (done.state, done.phase.as_str()),
        (OperationState::Succeeded, "unload_committed")
    );
    assert!(discrete.all_stopped());
    assert!(
        unified.all_stopped(),
        "unified memory still needs tree cleanup"
    );
    for member in [&discrete.allocation, &unified.allocation] {
        assert_eq!(host.allocation_state(member).as_deref(), Some("released"));
    }
    // Every release sequence has ended: shutdown has nothing left to drain.
    assert!(
        host.loaded
            .releases_drained(std::time::Instant::now() + Duration::from_secs(1))
            .await
    );
}
