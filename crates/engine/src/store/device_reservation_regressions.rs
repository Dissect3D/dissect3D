//! Live queued blockers against the real Store's exclusive reservations.
use super::finalize_tests::install_model_check;
use super::retry_tests::{accept, authorize, db};
use super::*;
use crate::domain::preparation::DispatchReadiness;
use crate::domain::resources::{DeviceSample, PhysicalDeviceId, ResourcePolicy, SampledMemory};
use crate::execution::loaded::{LoadedProfile, LoadedWorkers, Reservation};
use crate::execution::scheduler::{
    Eligibility, QueueEligibility, QueuedDevice, queued_blockers, verified_blockers,
};
use crate::preparation::HostSource;
use crate::resources::{ProbeConfig, ResourceMonitor};
use crate::store::allocations::{DispatchEvidence, IdleRelease, NewIdleAllocation};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
use serde_json::{Value, json};
use std::collections::HashMap;

fn probe_output(devices: Value) -> ProbeOutput {
    ProbeOutput {
        status: ProbeExitStatus::Exited(0),
        stdout: serde_json::to_vec(&json!({
            "probe_version": "1.0", "status": "ok", "error_code": null, "devices": devices,
        }))
        .unwrap(),
        stdout_truncated: false,
        stderr: Vec::new(),
        stderr_truncated: false,
        cleanup_confirmed: true,
    }
}

fn selection(device: &str, required_bytes: Option<u64>) -> QueueEligibility {
    QueueEligibility::Device(QueuedDevice {
        device_id: device.into(),
        required_bytes,
        fixture: false,
        readiness: None,
    })
}

fn mps_monitor() -> ResourceMonitor {
    let monitor = ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(|| {
            let mps = |id| {
                json!({
                    "device_id": id, "accelerator_kind": "mps", "name": "Fixture GPU",
                    "driver_or_os_version": "fixture", "memory_model": "unified_memory",
                    "memory": {"total_bytes": null, "driver_free_bytes": null, "total_unified_bytes": null,
                               "recommended_working_set_bytes": null, "current_allocated_bytes": null}
                })
            };
            Ok(probe_output(json!([mps("mps:0"), mps("mps:1")])))
        })),
        ResourcePolicy::default(),
    );
    monitor.refresh_blocking();
    monitor
}

#[test]
fn a_selected_device_hold_is_visible_in_queued_reads_until_release() {
    let f = Fixture::new();
    let auth = authorize(&f);
    let job = accept(&f, "selected-device").job_id;
    let unrelated = accept(&f, "unrelated-device").job_id;
    let ineligible = accept(&f, "missing-preparation").job_id;
    let now = Instant::now();
    let grant = f
        .store
        .prepare_idle_allocation(NewIdleAllocation {
            model_id: "fixture.model".into(),
            profile_ref: "fixture.profile@1".into(),
            tracked_bytes: None,
            sample: DeviceSample {
                device_id: "mps:0".into(),
                memory: SampledMemory::Unified,
                started: now,
                observed: now,
            },
        })
        .unwrap();
    let allocation = grant.grant.allocation_id;
    let unchanged_events = || {
        db(&f)
            .query_row(
                "SELECT count(*) FROM job_events WHERE job_id=?1",
                [job.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
    };
    let initial_events = unchanged_events();
    let unblocked_snapshot = || {
        f.store
            .execution_job_snapshot_with(auth.clone(), job.clone(), Some(&|_| HashMap::new()))
            .unwrap()
    };
    let initial = unblocked_snapshot();
    let monitor = mps_monitor();
    let loaded = LoadedWorkers::default();
    let cached = queued_blockers(&f.store, |candidate| {
        if candidate.job_id == ineligible {
            return Eligibility::Blocked("not_prepared").into();
        }
        selection(
            if candidate.job_id == unrelated {
                "mps:1"
            } else {
                "mps:0"
            },
            None,
        )
    })
    .unwrap();
    let blocker = |jobs: &[JobId]| {
        verified_blockers(
            &f.store,
            Some(&monitor),
            &loaded,
            None,
            cached
                .iter()
                .filter(|(job, _)| jobs.contains(job))
                .cloned()
                .collect(),
        )
    };
    let assert_reserved = || {
        let shown = f
            .store
            .execution_job_snapshot_with(auth.clone(), job.clone(), Some(&blocker))
            .unwrap();
        let listed = f
            .store
            .execution_job_page_with(auth.clone(), JobsQuery::default(), Some(&blocker))
            .unwrap();
        assert_eq!(shown.summary.blockers, ["device_reserved"]);
        assert_eq!(listed.items[0], shown.summary);
        assert!(listed.items[1].blockers.is_empty());
        assert_eq!(listed.items[2].blockers, ["not_prepared"]);
        let mut without_blocker = shown;
        without_blocker.summary.blockers.clear();
        assert_eq!(without_blocker, initial);
        assert_eq!(unchanged_events(), initial_events);
    };
    assert_reserved();
    f.store
        .release_idle_allocation(
            allocation.clone(),
            IdleRelease::Fault("cleanup_unconfirmed".into()),
        )
        .unwrap();
    assert_reserved();
    f.store
        .release_idle_allocation(allocation, IdleRelease::NeverLaunched)
        .unwrap();
    // Reuse the exact same scan to model a release while the next turn is parked.
    let shown = f
        .store
        .execution_job_snapshot_with(auth.clone(), job.clone(), Some(&blocker))
        .unwrap();
    let listed = f
        .store
        .execution_job_page_with(auth, JobsQuery::default(), Some(&blocker))
        .unwrap();
    assert_eq!(shown, initial);
    assert_eq!(listed.items[0], initial.summary);
    assert_eq!(listed.items[2].blockers, ["not_prepared"]);
    assert_eq!(unchanged_events(), initial_events);
}

#[test]
fn cuda_holds_follow_a_unique_physical_device_across_ordinals() {
    const HELD: &str = "GPU-0123abcd-0000-4000-8000-000000000001";
    const FREE: &str = "GPU-0123abcd-0000-4000-8000-000000000002";
    let f = Fixture::new();
    let relocated = accept(&f, "relocated-cuda-device").job_id;
    let other = accept(&f, "other-cuda-device").job_id;
    let now = Instant::now();
    let grant = f
        .store
        .prepare_idle_allocation(NewIdleAllocation {
            model_id: "fixture.model".into(),
            profile_ref: "fixture.profile@1".into(),
            tracked_bytes: None,
            sample: DeviceSample {
                device_id: "cuda:0".into(),
                memory: SampledMemory::Discrete {
                    physical_id: PhysicalDeviceId::parse(HELD).unwrap(),
                    total_bytes: 17_179_869_184,
                    free_bytes: 15_032_385_536,
                },
                started: now,
                observed: now,
            },
        })
        .unwrap();
    let monitor = |first| {
        let device = |ordinal, physical| {
            json!({
                "device_id": ordinal, "physical_device_id": physical,
                "accelerator_kind": "cuda", "name": "Fixture GPU", "driver_or_os_version": "566.14",
                "memory_model": "discrete_vram", "memory": {
                    "total_bytes": 17_179_869_184u64, "driver_free_bytes": 15_032_385_536u64,
                    "total_unified_bytes": null, "recommended_working_set_bytes": null,
                    "current_allocated_bytes": null
                }
            })
        };
        let stdout = serde_json::to_vec(&json!({
            "probe_version": "1.0", "status": "ok", "error_code": null,
            "devices": [device("cuda:0", first), device("cuda:1", HELD)]
        }))
        .unwrap();
        let monitor = ResourceMonitor::new(
            ProbeConfig::Scripted(Arc::new(move || {
                Ok(ProbeOutput {
                    status: ProbeExitStatus::Exited(0),
                    stdout: stdout.clone(),
                    stdout_truncated: false,
                    stderr: Vec::new(),
                    stderr_truncated: false,
                    cleanup_confirmed: true,
                })
            })),
            ResourcePolicy::default(),
        );
        monitor.refresh_blocking();
        monitor
    };
    let loaded = LoadedWorkers::default();
    let scan = |monitor: &ResourceMonitor| {
        let cached = queued_blockers(&f.store, |candidate| {
            selection(
                if candidate.job_id == other {
                    "cuda:0"
                } else {
                    "cuda:1"
                },
                None,
            )
        })
        .unwrap();
        verified_blockers(
            &f.store,
            Some(monitor),
            &loaded,
            None,
            cached.into_iter().collect(),
        )
    };
    let healthy = monitor(FREE);
    assert_eq!(
        scan(&healthy),
        HashMap::from([(relocated.clone(), "device_reserved")])
    );
    assert!(scan(&monitor(HELD)).is_empty(), "ambiguous device identity");
    f.store
        .release_idle_allocation(grant.grant.allocation_id, IdleRelease::NeverLaunched)
        .unwrap();
    assert!(scan(&healthy).is_empty());

    // An ordinal-only legacy hold fences dispatch globally, but proves no physical match.
    let owner = accept(&f, "legacy-ordinal-holder").job_id;
    let candidate = f
        .store
        .queued_candidates(0, 10)
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.job_id == owner)
        .unwrap();
    f.store
        .dispatch_attempt(execution::DispatchRequest {
            job_id: owner,
            expected_revision: candidate.snapshot_revision,
            resolved_json: candidate.resolved_json,
            resources: vec!["cuda:1".into()],
        })
        .unwrap();
    let candidate = f
        .store
        .queued_candidates(0, 10)
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.job_id == relocated)
        .unwrap();
    let now = Instant::now();
    let dispatch = f.store.dispatch_attempt_with_evidence(
        execution::DispatchRequest {
            job_id: relocated,
            expected_revision: candidate.snapshot_revision,
            resolved_json: candidate.resolved_json,
            resources: vec!["cuda:1".into()],
        },
        DispatchEvidence {
            model_id: "fixture.model".into(),
            sample: DeviceSample {
                device_id: "cuda:1".into(),
                memory: SampledMemory::Discrete {
                    physical_id: PhysicalDeviceId::parse(HELD).unwrap(),
                    total_bytes: 17_179_869_184,
                    free_bytes: 15_032_385_536,
                },
                started: now,
                observed: now,
            },
            deadline: now + Duration::from_secs(5),
            required_bytes: None,
            tracked_on_device: 0,
        },
    );
    assert_eq!(dispatch.unwrap_err(), CoreError::Busy);
    assert!(scan(&healthy).is_empty());
}

#[test]
fn cached_selection_uses_current_probe_and_tracked_memory_without_a_rescan() {
    use std::sync::atomic::{AtomicU8, Ordering};

    const HELD: &str = "GPU-0123abcd-0000-4000-8000-000000000001";
    const FREE: &str = "GPU-0123abcd-0000-4000-8000-000000000002";
    const NEED: u64 = 8_000_000_000;
    let f = Fixture::new();
    let job = accept(&f, "remapped-cuda-device").job_id;
    let now = Instant::now();
    f.store
        .prepare_idle_allocation(NewIdleAllocation {
            model_id: "fixture.model".into(),
            profile_ref: "fixture.profile@1".into(),
            tracked_bytes: None,
            sample: DeviceSample {
                device_id: "cuda:0".into(),
                memory: SampledMemory::Discrete {
                    physical_id: PhysicalDeviceId::parse(HELD).unwrap(),
                    total_bytes: 17_179_869_184,
                    free_bytes: 15_032_385_536,
                },
                started: now,
                observed: now,
            },
        })
        .unwrap();
    let remapped = Arc::new(AtomicU8::new(0));
    let probe_remapped = remapped.clone();
    let monitor = ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(move || {
            let (physical, bytes) = match probe_remapped.load(Ordering::SeqCst) {
                1 => (HELD, 1_000_000_000u64),
                2 => (HELD, 15_032_385_536),
                _ => (FREE, 15_032_385_536),
            };
            if probe_remapped.load(Ordering::SeqCst) == 3 {
                let mut failed = probe_output(json!([]));
                failed.status = ProbeExitStatus::Exited(1);
                return Ok(failed);
            }
            Ok(probe_output(json!([{
                "device_id": "cuda:0", "physical_device_id": physical,
                "accelerator_kind": "cuda", "name": "Fixture GPU", "driver_or_os_version": "566.14",
                "memory_model": "discrete_vram", "memory": {
                    "total_bytes": 17_179_869_184u64, "driver_free_bytes": bytes,
                    "total_unified_bytes": null, "recommended_working_set_bytes": null,
                    "current_allocated_bytes": null
                }
            }])))
        })),
        ResourcePolicy::default(),
    );
    let loaded = LoadedWorkers::default();
    monitor.refresh_blocking();
    let cached: HashMap<_, _> = queued_blockers(&f.store, |_| {
        // Deliver a new observation before the prepared selection reaches the cache.
        remapped.store(1, Ordering::SeqCst);
        monitor.refresh_blocking();
        selection("cuda:0", Some(NEED))
    })
    .unwrap()
    .into_iter()
    .collect();
    let blocker = || {
        verified_blockers(&f.store, Some(&monitor), &loaded, None, cached.clone())
            .get(&job)
            .copied()
    };
    assert_eq!(blocker(), Some("insufficient_memory"));

    remapped.store(2, Ordering::SeqCst);
    monitor.refresh_blocking();
    assert_eq!(blocker(), Some("device_reserved"));
    monitor.refresh_blocking();
    assert_eq!(
        blocker(),
        Some("device_reserved"),
        "an identical refresh does not invalidate the cache"
    );

    // Dispatch may add its tracked bytes after the eligibility scan has finished.
    loaded.reserve_active(
        "held-attempt",
        LoadedProfile {
            support_ref: "fixture.model".into(),
            task_id: "fixture.task".into(),
            task_version: "1".into(),
            runtime_ref: "fixture.runtime".into(),
            variant: "test".into(),
        },
        vec!["cuda:0".into()],
        Reservation {
            allocation: None,
            device_id: Some("cuda:0".into()),
            memory_bytes: 10_000_000_000,
            baseline_free_bytes: None,
            memory_model: None,
        },
    );
    assert_eq!(blocker(), Some("insufficient_memory"));
    loaded.cleaned("held-attempt");
    assert_eq!(blocker(), Some("device_reserved"));

    remapped.store(3, Ordering::SeqCst);
    monitor.refresh_blocking();
    assert_eq!(blocker(), Some("hardware_unknown"));
    remapped.store(2, Ordering::SeqCst);
    monitor.refresh_blocking();
    assert_eq!(blocker(), Some("device_reserved"));

    remapped.store(0, Ordering::SeqCst);
    monitor.refresh_blocking();
    assert_eq!(blocker(), None);
}

#[test]
fn an_old_preparation_check_cannot_explain_a_current_device_hold() {
    let f = Fixture::new();
    let auth = authorize(&f);
    let monitor = Arc::new(mps_monitor());
    let (facts, scope) = HostSource::Live(monitor.clone()).snapshot();
    let host = HostSource::FixedScope(facts, scope.clone());
    let revision = &f.prepared.catalog.revision;
    let request = f.request(&f.capture());
    let mut initial_readiness = f.prepared.readiness.snapshot.clone();
    initial_readiness.check_id = "check_g11_original".into();
    let prepared = crate::submission::admission::PreparedAdmission::from_verified_profile(
        f.prepared.readiness.resolved.clone(),
        initial_readiness,
        revision,
    );
    let candidate = f.candidate_with_prepared(&request, &prepared);
    let admitted = &candidate.facts().resolved;
    let (target, ready) = install_model_check(
        &f,
        &admitted.selection,
        &admitted.readiness,
        revision,
        Some(scope.clone()),
    );
    let job = f
        .store
        .accept_execution_job(
            f.auth.clone(),
            IdempotencyKey::parse("preparation-check-changed").unwrap(),
            request,
            candidate,
        )
        .unwrap()
        .job_id;
    let now = Instant::now();
    f.store
        .prepare_idle_allocation(NewIdleAllocation {
            model_id: "fixture.model".into(),
            profile_ref: "fixture.profile@1".into(),
            tracked_bytes: None,
            sample: DeviceSample {
                device_id: "mps:0".into(),
                memory: SampledMemory::Unified,
                started: now,
                observed: now,
            },
        })
        .unwrap();
    let cached: HashMap<_, _> = queued_blockers(&f.store, |_| {
        QueueEligibility::Device(QueuedDevice {
            device_id: "mps:0".into(),
            required_bytes: None,
            fixture: false,
            readiness: Some(Arc::new(DispatchReadiness {
                check_id: ready.check_id.clone(),
                scope: crate::domain::preparation::StoredReadinessScope::V1(scope.clone()),
            })),
        })
    })
    .unwrap()
    .into_iter()
    .collect();
    let loaded = LoadedWorkers::default();
    let check = |host: &HostSource, expected| {
        let blocker = |_: &[JobId]| {
            verified_blockers(
                &f.store,
                Some(&monitor),
                &loaded,
                Some(host),
                cached.clone(),
            )
        };
        let shown = f
            .store
            .execution_job_snapshot_with(auth.clone(), job.clone(), Some(&blocker))
            .unwrap();
        let listed = f
            .store
            .execution_job_page_with(auth.clone(), JobsQuery::default(), Some(&blocker))
            .unwrap();
        assert_eq!(shown.summary.blockers, [expected]);
        assert_eq!(listed.items[0], shown.summary);
        assert_eq!(shown.summary.snapshot_revision, 1);
        assert_eq!(shown.resolved.readiness.check_id, ready.check_id);
    };
    check(&host, "device_reserved");
    let changed_host = HostSource::FixedScope(
        host.facts(),
        crate::domain::preparation::ReadinessScope {
            driver_version: Some("changed-driver".into()),
            ..scope
        },
    );
    check(&changed_host, "not_prepared");
    check(&host, "device_reserved");

    let mut newer = ready.clone();
    newer.check_id = "check_g11_superseded".into();
    newer.checked_at_ms += 1;
    f.store.record_preparation_readiness(newer).unwrap();
    let latest = f
        .store
        .query_active_readiness(target, revision.clone())
        .unwrap()
        .unwrap()
        .readiness
        .unwrap();
    assert_eq!(latest.check_id, "check_g11_superseded");
    assert!(latest.ready_and_fresh());
    check(&host, "not_prepared");
}
