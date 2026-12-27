use super::*;
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::execution::controller::{BoundAttempt, PreparedAttempt};
use dissect3d_platform::PlatformError;
use std::sync::atomic::{AtomicBool, Ordering};

const HELD: &str = "held_by_test";

#[path = "launch_input_integrity_regressions.rs"]
mod launch_input_integrity_regressions;
pub(super) use launch_input_integrity_regressions::change_captured_input;

pub(super) type PrepareHook = fn(&ProductionAttemptSource, &DispatchRecord);

pub(super) struct HeldSource {
    pub(super) inner: Arc<ProductionAttemptSource>,
    pub(super) held: Arc<AtomicBool>,
    pub(super) before_prepare: Option<PrepareHook>,
}

impl AttemptSource for HeldSource {
    type Launcher = PlatformLauncher;

    fn eligibility(&self, candidate: &QueuedCandidate) -> Eligibility {
        self.inner.eligibility(candidate)
    }

    fn dispatch_host(&self) -> Option<crate::preparation::HostSource> {
        self.inner.dispatch_host()
    }

    fn queued_eligibility(
        &self,
        candidate: &QueuedCandidate,
    ) -> crate::execution::scheduler::QueueEligibility {
        self.inner.queued_eligibility(candidate)
    }

    fn dispatch_eligibility(
        &self,
        candidate: &QueuedCandidate,
        clock: &ShutdownClock,
    ) -> Eligibility {
        if self.held.load(Ordering::Acquire) {
            return Eligibility::Blocked(HELD);
        }
        self.inner.dispatch_eligibility(candidate, clock)
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()> {
        self.prepare_bound(record).map(|(prepared, _)| prepared)
    }

    fn prepare_bound(&self, record: &DispatchRecord) -> Result<BoundAttempt<Self::Launcher>, ()> {
        if let Some(before_prepare) = self.before_prepare {
            before_prepare(&self.inner, record);
        }
        self.inner.prepare_bound(record)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    Baseline,
    VerifyReplay,
    FreshUnchanged,
    ChangedAsset,
}

impl Arm {
    fn preserves_verify_check(self) -> bool {
        matches!(self, Self::Baseline | Self::VerifyReplay)
    }
}

async fn observe_job(client: &TestClient, path: &str, expected: impl Fn(&Value) -> bool) -> Value {
    let mut poll = tokio::time::interval(Duration::from_millis(25));
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            poll.tick().await;
            let job = client.get(path).await;
            if expected(&job) {
                return job;
            }
            assert!(
                matches!(job["state"].as_str(), Some("queued" | "running")),
                "unexpected terminal job: {job}"
            );
        }
    })
    .await
    .expect("job did not reach the expected state and blockers")
}

fn queued_with(job: &Value, blocker: &str) -> bool {
    job["state"] == "queued" && job["blockers"] == json!([blocker])
}

async fn observe_list(client: &TestClient, job: &Value) {
    let page = client.get("/v1/jobs?limit=1").await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1, "{page}");
    let entry = &page["items"][0];
    for key in [
        "job_id",
        "acceptance_sequence",
        "state",
        "blockers",
        "attempt_id",
    ] {
        assert_eq!(entry[key], job[key], "{key}: {entry}");
    }
    assert!(page["next_cursor"].is_null(), "{page}");
}

async fn readiness(client: &TestClient) -> Value {
    client.get(&format!("/v1/models/{MODEL}")).await["item"]["observations"][0]["readiness"].clone()
}

fn set_asset_bytes(path: &Path) {
    assert_eq!(std::fs::read(path).unwrap(), WEIGHTS);
    let damage = vec![b'x'; WEIGHTS.len()];
    write_asset_bytes(path, &damage);
}

pub(super) fn write_asset_bytes(path: &Path, bytes: &[u8]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let original = std::fs::metadata(path).unwrap().permissions();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, original).unwrap();
    }
    #[cfg(windows)]
    {
        // Restore the sealing ACL so that verification reaches the changed digest.
        let owner = std::env::var("USERNAME").unwrap();
        let change = |rights| {
            let status = std::process::Command::new("icacls")
                .arg(path)
                .args(["/grant:r", &format!("{owner}:{rights}")])
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
        };
        change("(F)");
        std::fs::write(path, bytes).unwrap();
        change("(RX,D)");
    }
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

pub(super) async fn open_lease(root: &OwnedRoot) -> AuthorityLease {
    let mut poll = tokio::time::interval(Duration::from_millis(25));
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            poll.tick().await;
            match AuthorityLease::acquire(root) {
                Ok(lease) => return lease,
                Err(PlatformError::Busy) => {}
                Err(error) => panic!("reopening controlled Store: {error:?}"),
            }
        }
    })
    .await
    .expect("previous controlled Store did not release its authority lease")
}

#[expect(
    clippy::disallowed_methods,
    reason = "read-only counts after the fixture Store closes"
)]
fn durable_counts(path: &Path) -> (i64, i64, i64) {
    let db = rusqlite::Connection::open_with_flags(
        path.join("metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT (SELECT count(*) FROM job_attempts),
                (SELECT count(*) FROM accelerator_allocations),
                (SELECT count(*) FROM resource_reservations WHERE released=0)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .unwrap()
}

async fn run_matrix_arm(arm: Arm) {
    let interpreter = fixture_interpreter();
    eprintln!(
        "{arm:?} CPython {} archive SHA-256 {}",
        interpreter.0,
        hex(&Sha256::digest(&interpreter.1))
    );
    let origin = start_origin(Case::Quiet, interpreter).await;
    let temp = tempfile::tempdir().unwrap();
    let data_root = temp.path().join("engine");
    let owned = OwnedRoot::create_private(&data_root, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let store = Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    let identity = store.identity().unwrap();
    let bearer = enroll(&store);
    let held = Arc::new(AtomicBool::new(true));
    let provider = start_provider(
        store.clone(),
        &origin,
        bearer.clone(),
        Some(held.clone()),
        None,
    )
    .await;
    let client = &provider.client;
    let activated = prepare_model(client, "models.prepare", "held-prepare").await;
    assert_eq!(activated["phase"], "activated", "{activated}");
    let verify = model_operation("models.verify");
    let first_receipt = client
        .post(
            "/v1/operations",
            "verify-before-admission",
            verify.clone(),
            StatusCode::CREATED,
        )
        .await;
    let first = settled_operation(client, &first_receipt).await;
    assert_eq!(first["phase"], "verified", "{first}");
    let before = readiness(client).await;
    assert_eq!(before["status"], "ready", "{before}");
    assert_eq!(before["freshness"], "fresh", "{before}");
    let body = submit_body(client).await;
    let receipt = client
        .post(
            "/v1/jobs",
            "held-managed-job",
            body.clone(),
            StatusCode::CREATED,
        )
        .await;
    let admitted: dissect3d_api::ResolvedJob = dissect3d_api::decode_submission_json(
        &serde_json::to_vec(&receipt["resolved"]).unwrap(),
        262_144,
    )
    .unwrap();
    let job_id = receipt["job_id"].as_str().unwrap();
    let path = format!("/v1/jobs/{job_id}");
    let queued = observe_job(client, &path, |job| queued_with(job, HELD)).await;
    assert!(queued["attempt_id"].is_null(), "{queued}");
    assert_eq!(queued["resolved"], receipt["resolved"]);
    let target = ResolvedPreparationTarget::Model {
        model_id: admitted.selection.support_id.clone(),
        runtime_id: admitted.selection.runtime_id.clone(),
        variant: Some(admitted.selection.variant.clone()),
    };
    let original = store
        .query_active_installation(target.clone())
        .unwrap()
        .unwrap();
    assert_eq!(before["check_id"], admitted.readiness.check_id);
    assert_eq!(
        before["fingerprint"],
        admitted.readiness.fingerprint.as_str()
    );
    assert_eq!(
        original.realization_id,
        admitted.readiness.runtime_realization
    );
    assert_eq!(original.digest, admitted.readiness.integrity_sha256);

    let later_receipt = match arm {
        Arm::Baseline => None,
        Arm::VerifyReplay => {
            let replay = client
                .post(
                    "/v1/operations",
                    "verify-before-admission",
                    verify,
                    StatusCode::OK,
                )
                .await;
            assert_eq!(
                replay["operation_id"], first_receipt["operation_id"],
                "{replay}"
            );
            assert_eq!(replay["replayed"], true, "{replay}");
            Some(replay)
        }
        Arm::FreshUnchanged | Arm::ChangedAsset => {
            if arm == Arm::ChangedAsset {
                let asset = data_root
                    .join("installations/models")
                    .join(&admitted.selection.support_id)
                    .join(&original.realization_id)
                    .join("assets/weights.bin");
                set_asset_bytes(&asset);
            }
            let fresh = client
                .post(
                    "/v1/operations",
                    "verify-while-held",
                    verify,
                    StatusCode::CREATED,
                )
                .await;
            assert_ne!(
                fresh["operation_id"], first_receipt["operation_id"],
                "{fresh}"
            );
            assert_eq!(fresh["replayed"], false, "{fresh}");
            let result = settled_operation(client, &fresh).await;
            if arm == Arm::ChangedAsset {
                assert_eq!(result["phase"], "failed", "{result}");
                assert_eq!(result["error"], "integrity_check_failed", "{result}");
                assert_eq!(
                    result["findings"][0]["code"], "asset_integrity_failed",
                    "{result}"
                );
            } else {
                assert_eq!(result["phase"], "verified", "{result}");
            }
            Some(fresh)
        }
    };
    let latest = readiness(client).await;
    let active = store
        .query_active_installation(target.clone())
        .unwrap()
        .unwrap();
    assert_eq!(original, active);
    assert_eq!(latest["configuration_id"], before["configuration_id"]);
    assert_eq!(latest["fingerprint"], before["fingerprint"]);
    if arm.preserves_verify_check() {
        assert_eq!(latest, before);
    } else {
        assert_ne!(latest["check_id"], before["check_id"]);
        let (status, freshness) = if arm == Arm::ChangedAsset {
            assert_eq!(
                latest["invalidation_reasons"][0]["code"], "asset_integrity_failed",
                "{latest}"
            );
            ("invalid", "invalidated")
        } else {
            ("ready", "fresh")
        };
        assert_eq!(latest["status"], status, "{latest}");
        assert_eq!(latest["freshness"], freshness, "{latest}");
    }
    let replay = client
        .post("/v1/jobs", "held-managed-job", body, StatusCode::OK)
        .await;
    assert_eq!(replay["replayed"], true, "{replay}");
    for field in ["job_id", "acceptance_sequence", "resolved"] {
        assert_eq!(replay[field], receipt[field], "{field} on replay");
    }
    eprintln!(
        "{arm:?} job={job_id} admitted={} initial_verify={first_receipt} held_verify={later_receipt:?} latest={latest} installation={active:?}",
        receipt["resolved"]["readiness"]
    );

    held.store(false, Ordering::Release);
    provider.handle.wake();
    let released = observe_job(client, &path, |job| match arm {
        Arm::Baseline | Arm::VerifyReplay => job["state"] == "succeeded",
        // This fixed host supplies V1 scope. Only complete V2 checks can substitute.
        Arm::FreshUnchanged | Arm::ChangedAsset => queued_with(job, "not_prepared"),
    })
    .await;
    let dispatched = released["state"] == "succeeded";
    assert_eq!(released["attempt_id"].is_string(), dispatched, "{released}");
    if dispatched {
        assert_eq!(released["cleanup"]["status"], "confirmed", "{released}");
        assert_eq!(
            released["result_ids"].as_array().unwrap().len(),
            1,
            "{released}"
        );
    }
    observe_list(client, &released).await;
    drop(store);
    provider.finish().await;

    let owned = OwnedRoot::open(&data_root, RootPurpose::EngineData).unwrap();
    let lease = open_lease(&owned).await;
    let before_restart = durable_counts(&data_root);
    assert_eq!(before_restart, (i64::from(dispatched), 0, 0));
    let store = Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    let restarted = store.identity().unwrap();
    assert_eq!(restarted.installation_id, identity.installation_id);
    assert_ne!(restarted.instance_id, identity.instance_id);
    assert_eq!(
        store.query_active_installation(target).unwrap().unwrap(),
        active
    );
    let provider = start_provider(store, &origin, bearer, None, None).await;
    let reopened = observe_job(&provider.client, &path, |job| {
        job["state"] == released["state"] && job["blockers"] == released["blockers"]
    })
    .await;
    assert_eq!(reopened, released);
    assert_eq!(readiness(&provider.client).await, latest);
    observe_list(&provider.client, &reopened).await;
    provider.finish().await;
    let owned = OwnedRoot::open(&data_root, RootPurpose::EngineData).unwrap();
    let _lease = open_lease(&owned).await;
    let after_restart = durable_counts(&data_root);
    assert_eq!(after_restart, before_restart);
    eprintln!(
        "{arm:?} state={} blockers={} attempt={} counts(attempts,accelerator_allocations,live_resource_reservations) before={before_restart:?} after={after_restart:?}",
        reopened["state"], reopened["blockers"], reopened["attempt_id"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires DISSECT3D_S09_PYTHON_ARCHIVE and exact DISSECT3D_S09_PYTHON_VERSION"]
async fn queued_verification_baseline_dispatches() {
    run_matrix_arm(Arm::Baseline).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires DISSECT3D_S09_PYTHON_ARCHIVE and exact DISSECT3D_S09_PYTHON_VERSION"]
async fn queued_verification_exact_replay_preserves_dispatch() {
    run_matrix_arm(Arm::VerifyReplay).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires DISSECT3D_S09_PYTHON_ARCHIVE and exact DISSECT3D_S09_PYTHON_VERSION"]
async fn queued_verification_observes_fresh_unchanged_check() {
    run_matrix_arm(Arm::FreshUnchanged).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires DISSECT3D_S09_PYTHON_ARCHIVE and exact DISSECT3D_S09_PYTHON_VERSION"]
async fn queued_verification_changed_asset_invalidates_readiness() {
    run_matrix_arm(Arm::ChangedAsset).await;
}
