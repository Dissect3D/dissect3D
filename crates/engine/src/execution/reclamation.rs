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
use super::loaded::{LoadedWorkers, Reservation};
use super::types::{AttemptCleanup, AttemptEnd, AttemptExit};
use crate::resources::ResourceMonitor;
use dissect3d_api::{MemoryModel, ProbeStatus};
use std::sync::Arc;
use std::time::Duration;

/// Observe the reserved device just before launch, so a stale-low cached
/// baseline is raised to a fresh one. The job is already visible as running
/// here, so the reading may only raise the baseline (see
/// [`LoadedWorkers::observe_baseline`]); a failed probe keeps the
/// dispatch-time observation.
pub(crate) async fn observe_baseline(
    resources: &Arc<ResourceMonitor>,
    loaded: &LoadedWorkers,
    attempt_id: &str,
) {
    let Some(device_id) = loaded
        .reservation(attempt_id)
        .and_then(|reservation| reservation.device_id)
    else {
        return;
    };
    let inventory = resources.refresh().await;
    if inventory.probe_status != ProbeStatus::Ok {
        return;
    }
    if let Some(device) = inventory
        .devices
        .iter()
        .find(|device| device.device_id == device_id)
    {
        loaded.observe_baseline(
            attempt_id,
            device.memory.driver_free_bytes,
            device.memory_model,
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::resources::ResourcePolicy;
    use crate::execution::types::{NeverLaunched, StopIntent};
    use crate::resources::ProbeConfig;
    use crate::store::cleanup::{CleanupEvidence, test_identity};
    use crate::worker_protocol::{CandidateReport, DiagnosticCapture};
    use dissect3d_api::DeviceHealth;
    use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BASELINE: u64 = 15_000_000_000;
    const WAIT: Duration = Duration::from_millis(300);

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
            cleanup: AttemptCleanup::NeverLaunched(NeverLaunched::for_test()),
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
