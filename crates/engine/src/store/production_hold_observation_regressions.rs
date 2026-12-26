//! Managed discovery after a Store-backed accelerator grant survives restart.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module inherits a compound cfg gate"
)]

use super::*;
use crate::domain::resources::ResourcePolicy;
use crate::execution::controller::ExecutionHandle;
use crate::execution::production_source::ProductionFacts;
use crate::preparation::{HostSource, PreparationService};
use crate::resources::{ProbeConfig, ResourceMonitor};
use crate::support::{InspectionScope, InspectionSelection, ObservationSource};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
use serde_json::json;
use std::sync::Arc;
#[cfg(not(target_os = "macos"))]
use std::sync::atomic::{AtomicBool, Ordering};

fn monitor(
    devices: impl Fn() -> serde_json::Value + Send + Sync + 'static,
) -> Arc<ResourceMonitor> {
    Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            let devices = devices();
            let status = if devices.as_array().unwrap().is_empty() {
                "no_supported_accelerator"
            } else {
                "ok"
            };
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: serde_json::to_vec(&json!({
                    "probe_version": "1.0",
                    "status": status,
                    "error_code": null,
                    "devices": devices,
                }))
                .unwrap(),
                stdout_truncated: false,
                stderr: Vec::new(),
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        })),
        ResourcePolicy {
            recovery_probe_cooldown_ms: 25,
            ..ResourcePolicy::default()
        },
    ))
}

#[cfg(not(target_os = "macos"))]
fn reported_gpu(ordinal: &str, free: u64) -> serde_json::Value {
    json!([{
        "device_id": ordinal,
        "physical_device_id": GPU_A,
        "accelerator_kind": "cuda",
        "name": "Controlled GPU",
        "driver_or_os_version": "566.14",
        "memory_model": "discrete_vram",
        "memory": {
            "total_bytes": 20 * GIB,
            "driver_free_bytes": free,
            "total_unified_bytes": null,
            "recommended_working_set_bytes": null,
            "current_allocated_bytes": null,
        }
    }])
}

fn inspection(record: &execution::DispatchRecord) -> InspectionSelection {
    let resolved: dissect3d_api::ResolvedJob = serde_json::from_str(&record.resolved_json).unwrap();
    let selection = resolved.selection;
    InspectionSelection {
        support_ref: selection.support_ref,
        task: dissect3d_api::TaskKey::new(&selection.task.id, &selection.task.version).unwrap(),
        runtime_ref: selection.runtime_ref,
        variant: selection.variant,
        unresolved_paths: Vec::new(),
    }
}

async fn start(
    store: Store,
    resources: Arc<ResourceMonitor>,
) -> (ProductionFacts, Arc<ExecutionHandle>) {
    let catalog = Arc::new(crate::support::Catalog::empty());
    let store = Arc::new(store);
    let preparation = Arc::new(PreparationService::new(
        store.clone(),
        catalog.clone(),
        HostSource::Live(resources.clone()),
    ));
    resources.refresh().await;
    let handle = crate::startup::start_catalog_execution(
        store,
        catalog.clone(),
        preparation.clone(),
        resources.clone(),
    )
    .await
    .unwrap();
    let observations = ProductionFacts {
        base: preparation.observations(Arc::new(crate::support::PhaseTwoFacts)),
        catalog,
        loaded: handle.loaded(),
        resources,
    };
    (observations, handle)
}

fn persisted_cleanup(
    db: &rusqlite::Connection,
    job: &dissect3d_api::JobId,
) -> (String, Option<String>, i64, i64) {
    db.query_row(
        "SELECT e.cleanup_status,e.cleanup_reason,e.snapshot_revision,
            (SELECT count(*) FROM resource_reservations r JOIN job_attempts a
               USING(attempt_id) WHERE a.job_id=e.job_id AND r.released=0)
         FROM job_execution e WHERE e.job_id=?1",
        [job.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )
    .unwrap()
}

fn assert_held(observations: &ProductionFacts, selection: &InspectionSelection) {
    let held = observations.facts(&InspectionScope::Selection(selection.clone()));
    assert_eq!(held.loaded_status, "unknown");
    assert_eq!(held.allocation_ids, ["cuda:0"]);
    assert!(
        held.blockers
            .iter()
            .any(|reason| reason.code == "cleanup_unconfirmed")
    );
    let sibling = InspectionSelection {
        variant: format!("{}-sibling", selection.variant),
        ..selection.clone()
    };
    let sibling = observations.facts(&InspectionScope::Selection(sibling));
    assert_eq!(sibling.loaded_status, "not_loaded");
    assert!(sibling.allocation_ids.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_restore_reports_a_native_fault_even_with_the_original_gpu_absent() {
    let f = Fixture::new();
    let job = accept(&f, "observation-unrecorded").job_id;
    let resolved_json = db(&f)
        .query_row(
            "SELECT resolved_json FROM jobs WHERE job_id=?1",
            [job.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let record = f
        .store
        .dispatch_attempt_with_evidence(
            execution::DispatchRequest {
                job_id: job.clone(),
                expected_revision: 1,
                resolved_json,
                resources: vec!["cuda:0".into()],
            },
            DispatchEvidence {
                model_id: "partcrafter-object".into(),
                sample: discrete("cuda:0", GPU_A, 20 * GIB, 16 * GIB),
                deadline: Instant::now() + Duration::from_secs(5),
                required_bytes: Some(4 * GIB),
                tracked_on_device: 0,
            },
        )
        .unwrap();
    let f = reopen(f);
    let db = db(&f);
    let (observations, handle) = start(f.store, monitor(|| json!([]))).await;
    assert_held(&observations, &inspection(&record));
    let (status, reason, _, held) = persisted_cleanup(&db, &job);
    assert_eq!(status, "fault");
    assert_eq!(reason.as_deref(), Some("cleanup_identity_unrecorded"));
    assert_eq!(held, 1);
    assert!(handle.loaded().tracked_by_device().is_empty());
}

// A record naming no live members establishes the native verdict on these
// platforms. macOS also requires a durable guardian verdict.
#[cfg(not(target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_restore_clears_only_after_recovery_commits_the_grant_release() {
    let f = Fixture::new();
    let record = launched_grant(&f, "observation-recovery");
    let job = record.job_id.clone();
    let selection = inspection(&record);
    let f = reopen(f);
    let reclaimed = Arc::new(AtomicBool::new(false));
    let resources = monitor({
        let reclaimed = reclaimed.clone();
        move || {
            if reclaimed.load(Ordering::Acquire) {
                reported_gpu("cuda:2", 16 * GIB)
            } else {
                reported_gpu("cuda:2", 5 * GIB)
            }
        }
    });
    let db = db(&f);
    let (observations, handle) = start(f.store, resources).await;
    assert_held(&observations, &selection);
    assert_eq!(handle.loaded().tracked_by_device()["cuda:2"], 4 * GIB);
    let (status, _, revision, held) = persisted_cleanup(&db, &job);
    assert_eq!((status.as_str(), held), ("pending", 1));

    reclaimed.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let observation = observations.facts(&InspectionScope::Selection(selection.clone()));
            if observation.loaded_status == "not_loaded" {
                assert!(observation.allocation_ids.is_empty());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (status, _, released_revision, held) = persisted_cleanup(&db, &job);
    assert_eq!(
        (status.as_str(), released_revision, held),
        ("confirmed", revision + 1, 0)
    );
    assert!(handle.loaded().tracked_by_device().is_empty());
}
