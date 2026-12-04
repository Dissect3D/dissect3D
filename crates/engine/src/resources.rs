//! Accelerator inventory and device health (FEAT-07a C-01, C-02, Behaviour
//! rules 1, 2 and 4).
//!
//! [`ResourceMonitor`] owns the last probe observation and per-device health.
//! Probes run one at a time on the calling (blocking) thread; [`refresh`]
//! moves that work off the async executor. No lock is held across `.await`.
//!
//! [`refresh`]: ResourceMonitor::refresh

pub(crate) mod probe;
pub(crate) mod unload;

pub(crate) use probe::ProbeConfig;
use probe::ProbeOutcome;

use crate::domain::resources::{ResourcePolicy, effective_free_bytes, reclamation_converged};
use dissect3d_api::{
    DeviceHealth, DeviceInventoryEntry, DeviceMemoryInventory, MemoryModel, ProbeDeviceDescriptor,
    ProbeProvenance, ProbeStatus, RESOURCE_MANAGEMENT_CAPABILITY_VERSION,
    RESOURCE_MANAGEMENT_GRANT, ResourceInventory, ResourceManagementCapability,
    ResourceManagementLimits, TimestampMs,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Pause between reclamation probes.
const RECLAMATION_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// What dispatch may do with one device right now.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(test, feature = "test-support")),
    expect(
        dead_code,
        reason = "only the explicit execution host gates on devices"
    )
)]
pub(crate) enum DeviceDispatchState {
    Available {
        descriptor: ProbeDeviceDescriptor,
        effective_free_bytes: Option<u64>,
    },
    /// The last successful probe does not report the device.
    Unavailable,
    Unhealthy(&'static str),
    /// No current probe observation vouches for the device.
    ProbeFailed,
}

struct DeviceRecord {
    descriptor: ProbeDeviceDescriptor,
    health: DeviceHealth,
    unhealthy_reason: Option<&'static str>,
    observed_at_ms: TimestampMs,
    /// Probes started when the device was marked unhealthy: only a
    /// successful probe started later restores it.
    unhealthy_after_probe: u64,
}

struct Inventory {
    probe_status: ProbeStatus,
    probe_error_code: Option<String>,
    observed_at_ms: TimestampMs,
    devices: Vec<DeviceRecord>,
    /// Start number of the probe this observation came from.
    probe_number: u64,
}

impl Inventory {
    fn apply(&mut self, outcome: ProbeOutcome, observed_at_ms: TimestampMs, probe_number: u64) {
        self.observed_at_ms = observed_at_ms;
        self.probe_number = probe_number;
        match outcome {
            ProbeOutcome::Report(report) => {
                self.probe_status = report.status;
                self.probe_error_code = None;
                // A fresh successful observation restores health (rule 4),
                // but never a mark made while this probe was running.
                let previous = std::mem::take(&mut self.devices);
                self.devices = report
                    .devices
                    .into_iter()
                    .map(|descriptor| {
                        let kept = previous.iter().find(|old| {
                            old.descriptor.device_id == descriptor.device_id
                                && old.health == DeviceHealth::Unhealthy
                                && old.unhealthy_after_probe >= probe_number
                        });
                        DeviceRecord {
                            descriptor,
                            health: kept.map_or(DeviceHealth::Healthy, |old| old.health),
                            unhealthy_reason: kept.and_then(|old| old.unhealthy_reason),
                            observed_at_ms,
                            unhealthy_after_probe: kept.map_or(0, |old| old.unhealthy_after_probe),
                        }
                    })
                    .collect();
            }
            ProbeOutcome::Failed(code) => {
                self.probe_status = ProbeStatus::ProbeFailed;
                self.probe_error_code = Some(code);
                // Known devices stay listed; none remains vouched for as
                // healthy, and unhealthy ones stay unhealthy (rule 4).
                for device in &mut self.devices {
                    if device.health != DeviceHealth::Unhealthy {
                        device.health = DeviceHealth::ProbeFailed;
                    }
                }
            }
        }
    }

    fn device(&self, device_id: &str) -> Option<&DeviceRecord> {
        self.devices
            .iter()
            .find(|device| device.descriptor.device_id == device_id)
    }
}

/// The engine's accelerator inventory and device-health authority.
pub(crate) struct ResourceMonitor {
    config: ProbeConfig,
    policy: ResourcePolicy,
    provenance: ProbeProvenance,
    /// Held for the whole of one probe run, so probes never overlap.
    flight: Mutex<()>,
    /// Number of probes started so far.
    probes_started: AtomicU64,
    state: Mutex<Inventory>,
}

impl ResourceMonitor {
    pub(crate) fn new(config: ProbeConfig, policy: ResourcePolicy) -> Self {
        Self {
            provenance: config.provenance(),
            config,
            policy,
            flight: Mutex::new(()),
            probes_started: AtomicU64::new(0),
            state: Mutex::new(Inventory {
                probe_status: ProbeStatus::ProbeFailed,
                probe_error_code: Some("probe_not_run".to_owned()),
                observed_at_ms: now(),
                devices: Vec::new(),
                probe_number: 0,
            }),
        }
    }

    /// A monitor that never probes, for in-process hosts and harnesses.
    pub(crate) fn disabled() -> Arc<Self> {
        Arc::new(Self::new(ProbeConfig::Disabled, ResourcePolicy::default()))
    }

    pub(crate) fn policy(&self) -> &ResourcePolicy {
        &self.policy
    }

    /// The `resource_management` block of `GET /v1/info` (C-02).
    pub(crate) fn capability(&self) -> ResourceManagementCapability {
        ResourceManagementCapability {
            contract_version: RESOURCE_MANAGEMENT_CAPABILITY_VERSION.to_owned(),
            operations: vec![RESOURCE_MANAGEMENT_GRANT.to_owned()],
            limits: ResourceManagementLimits {
                probe_timeout_ms: self.policy.probe_timeout_ms,
                reclamation_timeout_ms: self.policy.reclamation_timeout_ms,
                max_active_gpu_attempts_per_device: self.policy.max_active_gpu_attempts_per_device,
            },
        }
    }

    /// Probe now (or share a probe that started after this call) and return
    /// the resulting inventory without tracked allocations.
    pub(crate) fn refresh_blocking(&self) -> ResourceInventory {
        self.probe_blocking(Duration::from_millis(self.policy.probe_timeout_ms));
        self.snapshot(&HashMap::new())
    }

    /// [`Self::refresh_blocking`] off the async executor.
    pub(crate) async fn refresh(self: &Arc<Self>) -> ResourceInventory {
        let monitor = Arc::clone(self);
        match tokio::task::spawn_blocking(move || monitor.refresh_blocking()).await {
            Ok(inventory) => inventory,
            Err(_) => self.snapshot(&HashMap::new()),
        }
    }

    fn probe_blocking(&self, timeout: Duration) {
        let entered_after = self.probes_started.load(Ordering::Acquire);
        let _flight = self.flight.lock().unwrap_or_else(PoisonError::into_inner);
        // A probe that started after this call already observed later state.
        if self.state().probe_number > entered_after {
            return;
        }
        let probe_number = self.probes_started.fetch_add(1, Ordering::AcqRel) + 1;
        let outcome = probe::run(&self.config, timeout, self.policy.max_probe_output_bytes);
        self.state().apply(outcome, now(), probe_number);
    }

    /// The current inventory with `tracked_by_device` engine allocations.
    pub(crate) fn snapshot(&self, tracked_by_device: &HashMap<String, u64>) -> ResourceInventory {
        let state = self.state();
        let devices = state
            .devices
            .iter()
            .map(|device| {
                let descriptor = &device.descriptor;
                let memory = &descriptor.memory;
                let tracked = tracked_by_device
                    .get(&descriptor.device_id)
                    .copied()
                    .unwrap_or(0);
                DeviceInventoryEntry {
                    device_id: descriptor.device_id.clone(),
                    accelerator_kind: descriptor.accelerator_kind,
                    name: descriptor.name.clone(),
                    driver_or_os_version: descriptor.driver_or_os_version.clone(),
                    memory_model: descriptor.memory_model,
                    health: device.health,
                    unhealthy_reason: device.unhealthy_reason.map(str::to_owned),
                    observed_at_ms: device.observed_at_ms,
                    memory: DeviceMemoryInventory {
                        total_bytes: memory.total_bytes,
                        driver_free_bytes: memory.driver_free_bytes,
                        tracked_allocated_bytes: tracked,
                        effective_free_bytes: device_effective_free(descriptor, tracked),
                        total_unified_bytes: memory.total_unified_bytes,
                        recommended_working_set_bytes: memory.recommended_working_set_bytes,
                        current_allocated_bytes: memory.current_allocated_bytes,
                    },
                }
            })
            .collect();
        ResourceInventory {
            probe_status: state.probe_status,
            probe_error_code: state.probe_error_code.clone(),
            observed_at_ms: state.observed_at_ms,
            provenance: self.provenance,
            devices,
        }
    }

    /// Record an outcome that makes `device_id` unsafe to dispatch to until
    /// a later successful probe reports it again.
    pub(crate) fn mark_unhealthy(&self, device_id: &str, reason: &'static str) {
        let mut state = self.state();
        // Read under the state lock: any probe numbered up to here may have
        // started before the mark, and none of those clears it.
        let started = self.probes_started.load(Ordering::Acquire);
        if let Some(device) = state
            .devices
            .iter_mut()
            .find(|device| device.descriptor.device_id == device_id)
        {
            device.health = DeviceHealth::Unhealthy;
            device.unhealthy_reason = Some(reason);
            device.unhealthy_after_probe = started;
        }
    }

    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "only the explicit execution host gates on devices"
        )
    )]
    pub(crate) fn device_state(&self, device_id: &str, tracked_bytes: u64) -> DeviceDispatchState {
        let state = self.state();
        let Some(device) = state.device(device_id) else {
            return if state.probe_status == ProbeStatus::ProbeFailed {
                DeviceDispatchState::ProbeFailed
            } else {
                DeviceDispatchState::Unavailable
            };
        };
        match device.health {
            DeviceHealth::Healthy => DeviceDispatchState::Available {
                descriptor: device.descriptor.clone(),
                effective_free_bytes: device_effective_free(&device.descriptor, tracked_bytes),
            },
            DeviceHealth::Unhealthy => DeviceDispatchState::Unhealthy(
                device.unhealthy_reason.unwrap_or("device_unhealthy"),
            ),
            DeviceHealth::ProbeFailed => DeviceDispatchState::ProbeFailed,
        }
    }

    #[cfg_attr(
        not(any(test, feature = "test-support")),
        expect(
            dead_code,
            reason = "only the explicit execution host schedules recovery probes"
        )
    )]
    pub(crate) fn any_unhealthy(&self) -> bool {
        self.state()
            .devices
            .iter()
            .any(|device| device.health == DeviceHealth::Unhealthy)
    }

    /// Probe until discrete VRAM on `device_id` returns within tolerance of
    /// `baseline_free` (Behaviour rule 3) or `timeout` passes. Unified memory
    /// needs only the refreshed observation.
    pub(crate) fn wait_reclamation_blocking(
        &self,
        device_id: &str,
        baseline_free: u64,
        tracked_delta: u64,
        timeout: Duration,
    ) -> Result<(), &'static str> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or("reclamation_timeout")?;
        let probe_timeout = Duration::from_millis(self.policy.probe_timeout_ms);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("reclamation_timeout");
            }
            self.probe_blocking(probe_timeout.min(remaining));
            {
                let state = self.state();
                if state.probe_status == ProbeStatus::ProbeFailed {
                    let timed_out = state.probe_error_code.as_deref() == Some("probe_timeout")
                        && Instant::now() >= deadline;
                    return Err(if timed_out {
                        "reclamation_timeout"
                    } else {
                        "reclamation_probe_failed"
                    });
                }
                let Some(device) = state.device(device_id) else {
                    return Err("reclamation_probe_failed");
                };
                let memory = &device.descriptor.memory;
                match device.descriptor.memory_model {
                    MemoryModel::UnifiedMemory => return Ok(()),
                    MemoryModel::DiscreteVram => {
                        if let (Some(total), Some(current)) =
                            (memory.total_bytes, memory.driver_free_bytes)
                            && reclamation_converged(total, baseline_free, current, tracked_delta)
                        {
                            return Ok(());
                        }
                    }
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(RECLAMATION_POLL_INTERVAL.min(remaining));
        }
    }

    fn state(&self) -> MutexGuard<'_, Inventory> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Conservative free memory on discrete VRAM; unknown on unified memory.
fn device_effective_free(descriptor: &ProbeDeviceDescriptor, tracked: u64) -> Option<u64> {
    match descriptor.memory_model {
        MemoryModel::DiscreteVram => effective_free_bytes(
            descriptor.memory.total_bytes,
            descriptor.memory.driver_free_bytes,
            tracked,
        ),
        MemoryModel::UnifiedMemory => None,
    }
}

fn now() -> TimestampMs {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
    TimestampMs::saturating(millis)
}

#[cfg(test)]
#[path = "resources_tests.rs"]
mod tests;
