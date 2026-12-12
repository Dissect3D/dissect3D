//! Post-exit accelerator reclamation gate (FEAT-07a AC-06, Behaviour rule 3).
//!
//! After whole-tree termination is confirmed for an attempt that held a
//! discrete-VRAM device, the driver may still be releasing its memory. The
//! reservation is released (by the single Store cleanup writer, through
//! publish or finalize) only once the device's driver-reported free memory
//! has returned near its pre-attempt baseline. If it does not within the
//! bounded reclamation deadline, or the probe fails, the cleanup becomes a
//! fault: the reservation and tracked memory stay held and the device is
//! marked unhealthy. Unified memory needs only confirmed termination; its
//! observation is refreshed.
use super::loaded::Reservation;
use super::progress::{AttemptPhase, ObservationUpdate};
use super::shutdown::ShutdownClock;
use super::types::{AttemptEnd, AttemptExit};
use crate::domain::resources::{DeviceSample, SampledMemory, memory_has_reclaimed};
use crate::resources::{DeviceSelector, ResourceMonitor, SampleError};
use crate::store::allocations::AllocationGrant;
use crate::store::cleanup::CleanupEvidence;
use crate::store::finalize::AttemptCleanup;
use dissect3d_api::MemoryModel;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Observe only while the acknowledged worker's original root is still alive.
/// The supervisor drops this future before issuing stop, even with a probe parked.
pub(crate) async fn observe_occupied(
    resources: &Arc<ResourceMonitor>,
    grant: &AllocationGrant,
    root: dissect3d_platform::ProcessWatcher,
    mut updates: watch::Receiver<Option<ObservationUpdate>>,
    anchor: &mut Option<DeviceSample>,
) -> Option<Instant> {
    let (Some(physical_id), Some((total, _)), Some(1..)) =
        (&grant.physical_id, grant.baseline, grant.tracked_bytes)
    else {
        return None;
    };
    if updates
        .wait_for(|update| {
            update
                .as_ref()
                .is_some_and(|update| update.phase == AttemptPhase::Executing)
        })
        .await
        .is_err()
    {
        return None;
    }
    let selector = DeviceSelector::Physical(physical_id.clone());
    let policy = resources.policy();
    let window = Duration::from_millis(policy.reclamation_timeout_ms.min(policy.probe_timeout_ms));
    let cooldown = Duration::from_millis(policy.recovery_probe_cooldown_ms);
    while matches!(root.wait(Duration::ZERO), Ok(false)) {
        let sample = resources
            .fresh_sample(&selector, Instant::now() + window)
            .await;
        if !matches!(root.wait(Duration::ZERO), Ok(false)) {
            break;
        }
        if let Ok(sample) = sample
            && matches!(sample.memory, SampledMemory::Discrete { total_bytes, .. } if total_bytes == total)
        {
            *anchor = Some(sample);
        }
        tokio::time::sleep(cooldown).await;
    }
    Some(Instant::now())
}

pub(crate) fn freeze_occupied(
    anchor: &mut Option<DeviceSample>,
    boundary: Instant,
    window: Duration,
) {
    if anchor.as_ref().is_some_and(|sample| {
        boundary
            .checked_duration_since(sample.observed)
            .is_none_or(|age| age > window)
    }) {
        *anchor = None;
    }
}

/// The latest observation of a retained idle tree. The stop owner can take
/// this evidence without joining the sampler or waiting for its probe slot.
#[cfg(feature = "test-support")]
pub(crate) struct IdleOccupancy {
    latest: watch::Receiver<IdleObservation>,
    task: tokio::task::JoinHandle<()>,
    shutdown_snapshot: Option<IdleObservation>,
}

#[cfg(feature = "test-support")]
#[derive(Default, Clone)]
struct IdleObservation {
    eligible: Option<DeviceSample>,
    exited: Option<Instant>,
}

#[cfg(feature = "test-support")]
impl IdleOccupancy {
    pub(crate) fn start(
        resources: Arc<ResourceMonitor>,
        grant: &AllocationGrant,
        witnesses: [dissect3d_platform::ProcessWatcher; 2],
    ) -> Option<Self> {
        let (Some(1..), Some(physical), Some((total, _))) =
            (grant.tracked_bytes, &grant.physical_id, grant.baseline)
        else {
            return None;
        };
        let selector = DeviceSelector::Physical(physical.clone());
        let policy = resources.policy();
        let window =
            Duration::from_millis(policy.reclamation_timeout_ms.min(policy.probe_timeout_ms));
        let cooldown = Duration::from_millis(policy.recovery_probe_cooldown_ms);
        let (observed, latest) = watch::channel(IdleObservation::default());
        let task = tokio::spawn(async move {
            let live = || {
                witnesses
                    .iter()
                    .all(|member| matches!(member.wait(Duration::ZERO), Ok(false)))
            };
            loop {
                if !live() {
                    break;
                }
                let sampled = resources
                    .fresh_sample(&selector, Instant::now() + window)
                    .await;
                if !live() {
                    break;
                }
                if let Ok(sample) = sampled
                    && matches!(sample.memory, SampledMemory::Discrete { total_bytes, .. } if total_bytes == total)
                {
                    observed.send_modify(|latest| latest.eligible = Some(sample));
                }
                tokio::time::sleep(cooldown).await;
            }
            let exited = Instant::now();
            observed.send_modify(|latest| latest.exited = Some(exited));
        });
        Some(Self {
            latest,
            task,
            shutdown_snapshot: None,
        })
    }

    pub(crate) fn stop_sampling(&mut self) {
        if self.shutdown_snapshot.is_none() {
            self.shutdown_snapshot = Some(self.latest.borrow().clone());
            self.task.abort();
        }
    }

    pub(crate) fn freeze(mut self, window: Duration) -> Option<DeviceSample> {
        // Capture the boundary and the last eligible sample under the same
        // read guard so a completing probe cannot replace the snapshot.
        let (stopping, latest) = if let Some(snapshot) = self.shutdown_snapshot.take() {
            // An accepted unload can reach the tree after shutdown begins.
            // It can still use the last completed sample if it is fresh.
            (Instant::now(), snapshot)
        } else {
            let latest = self.latest.borrow();
            (Instant::now(), latest.clone())
        };
        self.task.abort();
        let mut sample = latest.eligible;
        freeze_occupied(
            &mut sample,
            latest.exited.map_or(stopping, |exit| exit.min(stopping)),
            window,
        );
        sample
    }
}

#[cfg(feature = "test-support")]
impl Drop for IdleOccupancy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Gate a confirmed exit of an evidence-backed grant on convergence of its
/// own GPU. On a reclamation fault the exit keeps every hold, and the
/// established native verdict is returned with it so engine-owned recovery
/// (FEAT-07b T-05) can later attach a qualifying sample to it.
pub(crate) async fn gate_evidenced_cleanup(
    resources: &Arc<ResourceMonitor>,
    grant: &AllocationGrant,
    occupied: Option<&DeviceSample>,
    clock: &ShutdownClock,
    timing: &crate::store::execution::AttemptTiming,
    mut exit: AttemptExit,
) -> (AttemptExit, Option<CleanupEvidence>) {
    let native = match &mut exit {
        AttemptExit::Candidate { cleanup, .. } => cleanup,
        AttemptExit::Ended {
            cleanup: AttemptCleanup::Confirmed(cleanup),
            ..
        } => cleanup,
        _ => return (exit, None),
    };
    let deadline =
        native.confirmed_at() + Duration::from_millis(resources.policy().reclamation_timeout_ms);
    let occupied_free = occupied.and_then(|sample| match sample.memory {
        SampledMemory::Discrete { free_bytes, .. } => Some(free_bytes),
        SampledMemory::Unified => None,
    });
    let verdict = clock
        .within(
            deadline,
            reclaim_grant(resources, grant, occupied_free, deadline),
        )
        .await
        .unwrap_or(Err("reclamation_timeout"));
    match verdict {
        Ok(sample) => {
            *native = native.clone().with_reclamation(sample);
            (exit, None)
        }
        Err(reason) => {
            let established = native.clone();
            if let Some(physical_id) = &grant.physical_id {
                resources.mark_physical_unhealthy(physical_id, reason);
            } else {
                resources.mark_unhealthy(&grant.device_id, reason);
            }
            let deadline_elapsed = timing.expired();
            let was_candidate = matches!(exit, AttemptExit::Candidate { .. });
            let mut held = hold(exit, reason);
            if was_candidate
                && deadline_elapsed
                && let AttemptExit::Ended { end, .. } = &mut held
            {
                *end = AttemptEnd::DeadlineExceeded;
            }
            (held, Some(established))
        }
    }
}

async fn reclaim_grant(
    resources: &Arc<ResourceMonitor>,
    grant: &AllocationGrant,
    occupied_free: Option<u64>,
    deadline: Instant,
) -> Result<DeviceSample, &'static str> {
    let selector = grant.physical_id.clone().map_or_else(
        || DeviceSelector::Ordinal(grant.device_id.clone()),
        DeviceSelector::Physical,
    );
    let occupied = occupied_free.zip(grant.tracked_bytes);
    loop {
        let sample =
            resources
                .fresh_sample(&selector, deadline)
                .await
                .map_err(|error| match error {
                    SampleError::Timeout => "reclamation_timeout",
                    _ => "reclamation_probe_failed",
                })?;
        match (&sample.memory, grant.baseline) {
            (SampledMemory::Unified, None) if sample.device_id == grant.device_id => {
                return Ok(sample);
            }
            (
                SampledMemory::Discrete {
                    total_bytes,
                    free_bytes,
                    ..
                },
                Some((total, baseline)),
            ) if *total_bytes == total => {
                if memory_has_reclaimed(total, baseline, *free_bytes, occupied) {
                    return Ok(sample);
                }
            }
            _ => return Err("reclamation_probe_failed"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Mark the granted device unhealthy for a declared accelerator failure
/// (AC-07). Runs after the reclamation gate, whose successful probe would
/// otherwise restore health, and before the outcome is written.
pub(crate) fn mark_device_fault(
    resources: &ResourceMonitor,
    reservation: &Reservation,
    exit: &AttemptExit,
) {
    let fault = match exit {
        AttemptExit::Ended { end, .. } => end.device_fault(),
        AttemptExit::Candidate { .. } => None,
    };
    if let (Some(reason), Some(device_id)) = (fault, &reservation.device_id) {
        resources.mark_unhealthy(device_id, reason);
    }
}

/// Gate `exit` on post-exit reclamation of the attempt's device, waiting at
/// most `timeout` (the policy bound, capped by any shutdown deadline).
pub(crate) async fn gate_cleanup(
    resources: &Arc<ResourceMonitor>,
    reservation: &Reservation,
    timeout: Duration,
    exit: AttemptExit,
) -> AttemptExit {
    // Only a confirmed termination can release anything: a launch that
    // never happened held nothing, and a fault already keeps every hold.
    let confirmed = matches!(
        exit,
        AttemptExit::Candidate { .. }
            | AttemptExit::Ended {
                cleanup: AttemptCleanup::Confirmed(_),
                ..
            }
    );
    if !confirmed {
        return exit;
    }
    match reclaim(resources, reservation, timeout).await {
        Ok(()) => exit,
        Err(reason) => hold(exit, reason),
    }
}

/// Wait at most `timeout` for the device memory `reservation` held to be
/// reclaimed. On a fault the device is marked unhealthy and the safe reason
/// returned; a reservation without a device holds nothing, while a device
/// whose memory model was never observed cannot be shown reclaimed.
pub(crate) async fn reclaim(
    resources: &Arc<ResourceMonitor>,
    reservation: &Reservation,
    timeout: Duration,
) -> Result<(), &'static str> {
    let Some(device_id) = reservation.device_id.clone() else {
        return Ok(());
    };
    let verdict = match reservation.memory_model {
        Some(MemoryModel::DiscreteVram) => match reservation.baseline_free_bytes {
            Some(baseline) => {
                let monitor = Arc::clone(resources);
                let device = device_id.clone();
                let delta = reservation.memory_bytes;
                tokio::task::spawn_blocking(move || {
                    monitor.wait_reclamation_blocking(&device, baseline, delta, timeout)
                })
                .await
                .unwrap_or(Err("reclamation_probe_failed"))
            }
            // No pre-attempt observation: convergence cannot be shown.
            None => Err("reclamation_probe_failed"),
        },
        Some(MemoryModel::UnifiedMemory) => {
            resources.refresh().await;
            Ok(())
        }
        // A device was reserved but never observed: nothing shows release.
        None => Err("reclamation_probe_failed"),
    };
    if let Err(reason) = verdict {
        resources.mark_unhealthy(&device_id, reason);
    }
    verdict
}

/// Downgrade a confirmed exit to a cleanup fault that keeps every hold.
fn hold(exit: AttemptExit, reason: &'static str) -> AttemptExit {
    match exit {
        AttemptExit::Candidate { diagnostics, .. } => AttemptExit::Ended {
            end: AttemptEnd::CleanupUnconfirmed,
            cleanup: AttemptCleanup::Fault(reason),
            diagnostics,
        },
        AttemptExit::Ended {
            end, diagnostics, ..
        } => AttemptExit::Ended {
            end,
            cleanup: AttemptCleanup::Fault(reason),
            diagnostics,
        },
    }
}

/// Reclamation of a standalone idle grant after its native whole-tree
/// evidence (FEAT-07b T-06): the same rule and bound as an attempt, from
/// `native`'s confirmation, capped by shutdown. On success the qualifying
/// sample is attached to the evidence; on a fault the device is marked
/// unhealthy and the safe reason returned with the evidence unchanged.
pub(crate) async fn reclaim_standalone(
    resources: &Arc<ResourceMonitor>,
    grant: &AllocationGrant,
    occupied_free: Option<u64>,
    native: CleanupEvidence,
    clock: &ShutdownClock,
) -> Result<CleanupEvidence, (Box<CleanupEvidence>, &'static str)> {
    let deadline =
        native.confirmed_at() + Duration::from_millis(resources.policy().reclamation_timeout_ms);
    let verdict = clock
        .within(
            deadline,
            reclaim_grant(resources, grant, occupied_free, deadline),
        )
        .await
        .unwrap_or(Err("reclamation_timeout"));
    match verdict {
        Ok(sample) => Ok(native.with_reclamation(sample)),
        Err(reason) => {
            if let Some(physical_id) = &grant.physical_id {
                resources.mark_physical_unhealthy(physical_id, reason);
            } else {
                resources.mark_unhealthy(&grant.device_id, reason);
            }
            Err((Box::new(native), reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cleanup_proof::NeverLaunched;
    use crate::domain::attempt_outcome::StopIntent;
    use crate::domain::resources::ResourcePolicy;
    use crate::resources::ProbeConfig;
    use crate::store::cleanup::{CleanupEvidence, test_identity};
    use crate::worker_protocol::{CandidateReport, DiagnosticCapture};
    use dissect3d_api::DeviceHealth;
    use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BASELINE: u64 = 15_000_000_000;
    const WAIT: Duration = Duration::from_millis(300);

    #[test]
    fn occupied_age_is_inclusive_at_stop_and_never_accepts_a_late_sample() {
        let boundary = Instant::now();
        for (observed, qualifying) in [
            (boundary - WAIT, true),
            (boundary - WAIT - Duration::from_millis(1), false),
            (boundary + Duration::from_millis(1), false),
        ] {
            let mut anchor = Some(DeviceSample {
                device_id: "cuda:0".into(),
                memory: SampledMemory::Discrete {
                    physical_id: crate::domain::resources::PhysicalDeviceId::parse(
                        "GPU-0123abcd-0000-4000-8000-00000000000a",
                    )
                    .unwrap(),
                    total_bytes: BASELINE + 1,
                    free_bytes: BASELINE,
                },
                started: observed,
                observed,
            });
            freeze_occupied(&mut anchor, boundary, WAIT);
            assert_eq!(anchor.is_some(), qualifying);
        }
    }

    fn cuda(free: u64) -> Vec<u8> {
        format!(
            r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{{
            "device_id":"cuda:0","accelerator_kind":"cuda","name":"Fixture GPU",
            "driver_or_os_version":"566.14","memory_model":"discrete_vram","memory":{{
            "total_bytes":17179869184,"driver_free_bytes":{free},"total_unified_bytes":null,
            "recommended_working_set_bytes":null,"current_allocated_bytes":null}}}}]}}"#
        )
        .into_bytes()
    }

    /// A monitor whose probes report `frees` in turn (then the last one);
    /// `None` is a crashed probe. Returns it with its probe counter.
    fn scripted(frees: Vec<Option<u64>>) -> (Arc<ResourceMonitor>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let script = move || {
            let index = counter.fetch_add(1, Ordering::SeqCst).min(frees.len() - 1);
            let (status, stdout) = match frees[index] {
                Some(free) => (ProbeExitStatus::Exited(0), cuda(free)),
                None => (ProbeExitStatus::Exited(1), Vec::new()),
            };
            Ok(ProbeOutput {
                status,
                stdout,
                stdout_truncated: false,
                stderr: Vec::new(),
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        };
        let policy = ResourcePolicy {
            reclamation_timeout_ms: 300,
            ..ResourcePolicy::default()
        };
        let monitor = Arc::new(ResourceMonitor::new(
            ProbeConfig::Scripted(Arc::new(script)),
            policy,
        ));
        (monitor, calls)
    }

    fn gpu(baseline: Option<u64>) -> Reservation {
        Reservation {
            allocation: None,
            device_id: Some("cuda:0".into()),
            memory_bytes: 4_000_000_000,
            baseline_free_bytes: baseline,
            memory_model: Some(MemoryModel::DiscreteVram),
        }
    }

    fn evidence() -> CleanupEvidence {
        CleanupEvidence::for_test(test_identity(&format!("ses_{}", "1".repeat(32)), "gate"))
    }

    fn canceled() -> AttemptExit {
        AttemptExit::Ended {
            end: AttemptEnd::Stopped(StopIntent::UserCancel),
            cleanup: AttemptCleanup::Confirmed(evidence()),
            diagnostics: DiagnosticCapture::default().summary(),
        }
    }

    fn candidate() -> AttemptExit {
        AttemptExit::Candidate {
            report: CandidateReport {
                description_handle: "desc".into(),
                files: Vec::new(),
            },
            cleanup: evidence(),
            diagnostics: DiagnosticCapture::default().summary(),
        }
    }

    fn health(monitor: &ResourceMonitor) -> DeviceHealth {
        monitor.snapshot(&HashMap::new()).devices[0].health
    }

    #[tokio::test]
    async fn delayed_reclamation_releases_after_convergence() {
        let (monitor, calls) = scripted(vec![Some(1_000_000_000), Some(BASELINE)]);
        let exit = gate_cleanup(&monitor, &gpu(Some(BASELINE)), WAIT, canceled()).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                end: AttemptEnd::Stopped(StopIntent::UserCancel),
                cleanup: AttemptCleanup::Confirmed(_),
                ..
            }
        ));
        assert!(calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(health(&monitor), DeviceHealth::Healthy);
        let exit = gate_cleanup(&monitor, &gpu(Some(BASELINE)), WAIT, candidate()).await;
        assert!(matches!(exit, AttemptExit::Candidate { .. }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_caps_reclaim_waiting_for_a_slot_or_a_child() {
        use crate::domain::resources::PhysicalDeviceId;
        use crate::execution::shutdown::COMPLETION_RESERVE;
        use crate::store::allocations::AllocationId;
        use crate::store::execution::AttemptTiming;
        use std::sync::{Mutex, mpsc};

        const GPU: &str = "GPU-0123abcd-0000-4000-8000-00000000000a";
        for slot_held in [false, true] {
            let (started, mut signal) = tokio::sync::oneshot::channel();
            let started = Mutex::new(Some(started));
            let (release, parked) = mpsc::channel();
            let parked = Mutex::new(parked);
            let report = String::from_utf8(cuda(BASELINE)).unwrap().replace(
                "\"device_id\":\"cuda:0\"",
                &format!("\"device_id\":\"cuda:0\",\"physical_device_id\":\"{GPU}\""),
            );
            let resources = Arc::new(ResourceMonitor::new(
                ProbeConfig::Scripted(Arc::new(move || {
                    if let Some(started) = started.lock().unwrap().take() {
                        let _ = started.send(());
                        let _ = parked.lock().unwrap().recv_timeout(Duration::from_secs(3));
                    }
                    Ok(ProbeOutput {
                        status: ProbeExitStatus::Exited(0),
                        stdout: report.as_bytes().to_vec(),
                        stdout_truncated: false,
                        stderr: Vec::new(),
                        stderr_truncated: false,
                        cleanup_confirmed: true,
                    })
                })),
                ResourcePolicy::default(),
            ));
            let monitor = Arc::clone(&resources);
            let competing = slot_held.then(|| tokio::spawn(async move { monitor.refresh().await }));
            if slot_held {
                tokio::time::timeout(Duration::from_secs(2), &mut signal)
                    .await
                    .unwrap()
                    .unwrap();
            }
            let clock = Arc::new(ShutdownClock::default());
            let grant = AllocationGrant {
                allocation_id: AllocationId::parse(&format!("alc_{}", "1".repeat(32))).unwrap(),
                device_id: "cuda:0".into(),
                memory_model: MemoryModel::DiscreteVram,
                baseline: Some((17_179_869_184, BASELINE)),
                physical_id: PhysicalDeviceId::parse(GPU),
                tracked_bytes: None,
            };
            let stop = Arc::clone(&clock);
            let reclaim = tokio::spawn(async move {
                let timing = AttemptTiming::for_supervision_test(None);
                gate_evidenced_cleanup(&resources, &grant, None, &stop, &timing, canceled())
                    .await
                    .0
            });
            if !slot_held {
                tokio::time::timeout(Duration::from_secs(2), signal)
                    .await
                    .unwrap()
                    .unwrap();
            }
            clock.begin(Instant::now() + COMPLETION_RESERVE + Duration::from_millis(35));
            let verdict = tokio::time::timeout(Duration::from_secs(1), reclaim)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                verdict,
                AttemptExit::Ended {
                    end: AttemptEnd::Stopped(StopIntent::UserCancel),
                    cleanup: AttemptCleanup::Fault("reclamation_timeout"),
                    ..
                }
            ));
            release.send(()).unwrap();
            if let Some(competing) = competing {
                competing.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn stuck_vram_keeps_the_hold_and_marks_the_device_unhealthy() {
        let (monitor, _) = scripted(vec![Some(1_000_000_000)]);
        let exit = gate_cleanup(&monitor, &gpu(Some(BASELINE)), WAIT, canceled()).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                end: AttemptEnd::Stopped(StopIntent::UserCancel),
                cleanup: AttemptCleanup::Fault("reclamation_timeout"),
                ..
            }
        ));
        assert_eq!(health(&monitor), DeviceHealth::Unhealthy);

        let (monitor, _) = scripted(vec![Some(1_000_000_000)]);
        let exit = gate_cleanup(&monitor, &gpu(Some(BASELINE)), WAIT, candidate()).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                end: AttemptEnd::CleanupUnconfirmed,
                cleanup: AttemptCleanup::Fault("reclamation_timeout"),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_failed_probe_or_missing_baseline_is_a_reclamation_fault() {
        let (monitor, _) = scripted(vec![Some(BASELINE), None]);
        monitor.refresh_blocking();
        let exit = gate_cleanup(&monitor, &gpu(Some(BASELINE)), WAIT, canceled()).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                cleanup: AttemptCleanup::Fault("reclamation_probe_failed"),
                ..
            }
        ));
        assert_eq!(health(&monitor), DeviceHealth::Unhealthy);

        let (monitor, calls) = scripted(vec![Some(BASELINE)]);
        let exit = gate_cleanup(&monitor, &gpu(None), WAIT, canceled()).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                cleanup: AttemptCleanup::Fault("reclamation_probe_failed"),
                ..
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_device_reserved_without_an_observed_memory_model_is_a_fault() {
        let (monitor, calls) = scripted(vec![Some(BASELINE)]);
        monitor.refresh_blocking();
        let unobserved = Reservation {
            memory_model: None,
            baseline_free_bytes: None,
            ..gpu(None)
        };
        assert_eq!(
            reclaim(&monitor, &unobserved, WAIT).await,
            Err("reclamation_probe_failed")
        );
        assert_eq!(health(&monitor), DeviceHealth::Unhealthy);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "only the setup probe ran");
        let cpu = Reservation {
            allocation: None,
            device_id: None,
            ..unobserved
        };
        assert_eq!(reclaim(&monitor, &cpu, WAIT).await, Ok(()));
    }

    #[tokio::test]
    async fn unconfirmed_or_unlaunched_or_cpu_attempts_are_not_gated() {
        let (monitor, calls) = scripted(vec![Some(1_000_000_000)]);
        let never = AttemptExit::Ended {
            end: AttemptEnd::LaunchFailed,
            cleanup: AttemptCleanup::NeverLaunched(NeverLaunched::for_test("fixture-attempt")),
            diagnostics: DiagnosticCapture::default().summary(),
        };
        let exit = gate_cleanup(&monitor, &gpu(Some(BASELINE)), WAIT, never).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                cleanup: AttemptCleanup::NeverLaunched(_),
                ..
            }
        ));
        let fault = AttemptExit::Ended {
            end: AttemptEnd::WorkerFailed,
            cleanup: AttemptCleanup::Fault("cleanup_unconfirmed"),
            diagnostics: DiagnosticCapture::default().summary(),
        };
        let exit = gate_cleanup(&monitor, &gpu(Some(BASELINE)), WAIT, fault).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                cleanup: AttemptCleanup::Fault("cleanup_unconfirmed"),
                ..
            }
        ));
        let cpu = Reservation {
            allocation: None,
            device_id: None,
            memory_bytes: 0,
            baseline_free_bytes: None,
            memory_model: None,
        };
        let exit = gate_cleanup(&monitor, &cpu, WAIT, canceled()).await;
        assert!(matches!(
            exit,
            AttemptExit::Ended {
                cleanup: AttemptCleanup::Confirmed(_),
                ..
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0, "nothing was probed");
    }
}
