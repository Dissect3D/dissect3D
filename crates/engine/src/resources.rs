//! Accelerator inventory and device health.
//!
//! [`ResourceMonitor`] owns the last probe observation and per-device health.
//! Probes run one at a time through a single slot; [`refresh`] moves that work
//! off the async executor and [`fresh_sample`] takes private evidence from its
//! own child within an absolute deadline. No lock is held
//! across `.await`.
//!
//! [`refresh`]: ResourceMonitor::refresh
//! [`fresh_sample`]: ResourceMonitor::fresh_sample

pub(crate) mod probe;
mod slot;

use crate::support::declarations::evidence_attachment::HardwareClass;
#[cfg(feature = "test-support")]
pub(crate) use probe::FixtureIdentity;
pub(crate) use probe::ProbeConfig;
use probe::ProbeOutcome;
use slot::{ProbeSlot, SlotPermit};

use crate::domain::resources::{
    DeviceSample, PhysicalDeviceId, ResourcePolicy, SampledMemory, effective_free_bytes,
    reclamation_converged,
};
use dissect3d_api::{
    AcceleratorKind, DeviceHealth, DeviceInventoryEntry, DeviceMemoryInventory, MemoryModel,
    ProbeDeviceDescriptor, ProbeProvenance, ProbeReport, ProbeStatus,
    RESOURCE_MANAGEMENT_CAPABILITY_VERSION, RESOURCE_MANAGEMENT_GRANT, ResourceInventory,
    ResourceManagementCapability, ResourceManagementLimits, TimestampMs,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Pause between reclamation probes.
const RECLAMATION_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Which device a fresh sample must describe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DeviceSelector {
    /// The device at this enumeration ordinal, such as `cuda:0`.
    Ordinal(String),
    /// The device with this physical identity, at whatever ordinal it has now.
    Physical(PhysicalDeviceId),
}

/// Why no usable fresh sample exists. None of these is release evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SampleError {
    /// The deadline passed while waiting for the slot or the child.
    Timeout,
    /// The probe child failed with this safe code.
    ProbeFailed(String),
    /// The probe succeeded but did not report the selected device.
    NotReported,
    /// The selected device's report cannot serve as evidence.
    Invalid(&'static str),
}

/// The probe owns its slot until native cleanup, even when its caller leaves.
struct CancelProbe(Arc<AtomicBool>);
impl Drop for CancelProbe {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// A startup probe reserved before any caller can request a later sample.
pub(crate) struct InitialProbe {
    monitor: Arc<ResourceMonitor>,
    permit: SlotPermit,
}

/// The engine owns the first probe child through cancellation and reaping.
pub(crate) struct RunningInitialProbe {
    cancel: CancelInitialProbe,
    task: tokio::task::JoinHandle<bool>,
    monitor: Arc<ResourceMonitor>,
    deadline: Instant,
    probe_number: u64,
}

struct CancelInitialProbe(Arc<OnceLock<Instant>>);
impl Drop for CancelInitialProbe {
    fn drop(&mut self) {
        let _ = self.0.set(Instant::now());
    }
}

impl InitialProbe {
    pub(crate) fn start(
        self,
        on_completion: impl FnOnce() + Send + 'static,
    ) -> RunningInitialProbe {
        let cancel = CancelInitialProbe(Arc::new(OnceLock::new()));
        let shutdown = Arc::clone(&cancel.0);
        let deadline = Instant::now() + Duration::from_millis(self.monitor.policy.probe_timeout_ms);
        let monitor = Arc::clone(&self.monitor);
        let probe_number = monitor.probes_started.fetch_add(1, Ordering::AcqRel) + 1;
        let task = tokio::task::spawn_blocking(move || {
            let Self { monitor, permit } = self;
            if shutdown.get().is_some() {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let (outcome, cleanup_confirmed) = if remaining.is_zero() {
                (ProbeOutcome::Failed("probe_timeout".to_owned()), true)
            } else {
                probe::run_initial(
                    &monitor.config,
                    remaining,
                    monitor.policy.max_probe_output_bytes,
                    || shutdown.get().copied(),
                )
            };
            let published = shutdown.get().is_none()
                && monitor.publish_initial_observation(outcome, deadline, probe_number);
            drop(permit);
            if published && shutdown.get().is_none() {
                on_completion();
            }
            cleanup_confirmed
        });
        RunningInitialProbe {
            cancel,
            task,
            monitor,
            deadline,
            probe_number,
        }
    }
}

impl RunningInitialProbe {
    /// Fail the public observation at its deadline while the native runner
    /// keeps the child and probe permit through cleanup.
    pub(crate) async fn expire_observation(&self) -> bool {
        tokio::time::sleep_until(self.deadline.into()).await;
        self.monitor.publish_initial_observation(
            ProbeOutcome::Failed("probe_timeout".to_owned()),
            self.deadline,
            self.probe_number,
        )
    }

    pub(crate) async fn cancel_and_join(
        self,
        deadline: Instant,
    ) -> Result<bool, tokio::task::JoinError> {
        let _ = self.cancel.0.set(deadline);
        match tokio::time::timeout_at(deadline.into(), self.task).await {
            Ok(result) => result.map(|confirmed| confirmed && Instant::now() < deadline),
            // The blocking task still owns the child and its probe permit.
            Err(_) => Ok(false),
        }
    }
}

/// What dispatch may do with one device right now.
#[derive(Clone, Debug, PartialEq, Eq)]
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

pub(crate) struct PrivateDeviceSnapshot {
    pub(crate) ordinal: String,
    pub(crate) kind: AcceleratorKind,
    pub(crate) driver: String,
    pub(crate) hardware_class: Option<HardwareClass>,
    pub(crate) physical_id: Option<PhysicalDeviceId>,
}

struct DeviceRecord {
    descriptor: ProbeDeviceDescriptor,
    hardware_class: Option<HardwareClass>,
    mps_identity: Option<PhysicalDeviceId>,
    health: DeviceHealth,
    unhealthy_reason: Option<&'static str>,
    observed_at_ms: TimestampMs,
    /// Probes started when the device was marked unhealthy: only a
    /// successful probe started later restores it.
    unhealthy_after_probe: u64,
}

impl DeviceRecord {
    fn preparation_snapshot(&self) -> PrivateDeviceSnapshot {
        let descriptor = &self.descriptor;
        PrivateDeviceSnapshot {
            ordinal: descriptor.device_id.clone(),
            kind: descriptor.accelerator_kind,
            driver: descriptor.driver_or_os_version.clone(),
            hardware_class: self.hardware_class.clone(),
            physical_id: match descriptor.accelerator_kind {
                AcceleratorKind::Cuda => physical_identity(descriptor),
                AcceleratorKind::Mps => self.mps_identity.clone(),
            },
        }
    }
}

struct Inventory {
    initial_probe_pending: bool,
    probe_status: ProbeStatus,
    probe_error_code: Option<String>,
    observed_at_ms: TimestampMs,
    devices: Vec<DeviceRecord>,
    /// Unresolved reclamation faults follow their physical GPU across probes.
    reclamation_faults: HashMap<PhysicalDeviceId, &'static str>,
    /// Legacy recovery marks lack a physical ID and apply to the first
    /// completed inventory that actually reports their ordinal.
    deferred_ordinal_faults: HashMap<String, &'static str>,
    bind_recovered_devices: Option<BindRecoveredDevices>,
    /// Start number of the probe this observation came from.
    probe_number: u64,
    /// Changes whenever eligibility or the selected device may have changed.
    observation_generation: u64,
}

type BindRecoveredDevices = Box<dyn Fn(&[ProbeDeviceDescriptor]) + Send>;

impl Inventory {
    fn apply(&mut self, outcome: ProbeOutcome, observed_at_ms: TimestampMs, probe_number: u64) {
        self.observed_at_ms = observed_at_ms;
        self.probe_number = probe_number;
        self.observation_generation = self.observation_generation.wrapping_add(1);
        match outcome {
            ProbeOutcome::Report(report, mut hardware, mps_identity) => {
                self.probe_status = report.status;
                self.probe_error_code = None;
                if let Some(bind) = &self.bind_recovered_devices {
                    bind(&report.devices);
                }
                // A successful probe can clear older health marks, but not a
                // concurrent fault or an unresolved reclamation failure.
                let previous = std::mem::take(&mut self.devices);
                self.devices = report
                    .devices
                    .into_iter()
                    .map(|descriptor| {
                        let fault = descriptor
                            .physical_device_id
                            .as_deref()
                            .and_then(PhysicalDeviceId::parse)
                            .and_then(|id| self.reclamation_faults.get(&id).copied())
                            .or_else(|| self.deferred_ordinal_faults.remove(&descriptor.device_id));
                        let kept = previous.iter().find(|old| {
                            old.descriptor.device_id == descriptor.device_id
                                && old.descriptor.physical_device_id
                                    == descriptor.physical_device_id
                                && old.health == DeviceHealth::Unhealthy
                                && old.unhealthy_after_probe >= probe_number
                        });
                        DeviceRecord {
                            hardware_class: hardware.remove(&descriptor.device_id),
                            mps_identity: (descriptor.device_id == "mps:0")
                                .then(|| mps_identity.clone())
                                .flatten(),
                            descriptor,
                            health: if fault.is_some() {
                                DeviceHealth::Unhealthy
                            } else {
                                kept.map_or(DeviceHealth::Healthy, |old| old.health)
                            },
                            unhealthy_reason: fault
                                .or_else(|| kept.and_then(|old| old.unhealthy_reason)),
                            observed_at_ms,
                            unhealthy_after_probe: if fault.is_some() {
                                probe_number
                            } else {
                                kept.map_or(0, |old| old.unhealthy_after_probe)
                            },
                        }
                    })
                    .collect();
            }
            ProbeOutcome::Failed(code) => {
                self.probe_status = ProbeStatus::ProbeFailed;
                self.probe_error_code = Some(code);
                // Keep known devices visible. A failed probe invalidates a
                // healthy reading without erasing an existing device fault.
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

    fn device_dispatch_state(&self, device_id: &str, tracked_bytes: u64) -> DeviceDispatchState {
        let Some(device) = self.device(device_id) else {
            return if self.probe_status == ProbeStatus::ProbeFailed {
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
}

/// The engine's accelerator inventory and device-health authority.
pub(crate) struct ResourceMonitor {
    config: ProbeConfig,
    policy: ResourcePolicy,
    provenance: ProbeProvenance,
    /// Held for the whole of one probe run, so probes never overlap.
    slot: Arc<ProbeSlot>,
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
            slot: ProbeSlot::new(),
            probes_started: AtomicU64::new(0),
            state: Mutex::new(Inventory {
                initial_probe_pending: false,
                probe_status: ProbeStatus::ProbeFailed,
                probe_error_code: Some("probe_not_run".to_owned()),
                observed_at_ms: now(),
                devices: Vec::new(),
                reclamation_faults: HashMap::new(),
                deferred_ordinal_faults: HashMap::new(),
                bind_recovered_devices: None,
                probe_number: 0,
                observation_generation: 0,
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

    /// Reserve the first probe before startup gives the monitor to other services.
    pub(crate) fn prepare_initial_probe(self: &Arc<Self>) -> Option<InitialProbe> {
        if matches!(self.config, ProbeConfig::Disabled) {
            self.probe_blocking(Duration::from_millis(self.policy.probe_timeout_ms));
            return None;
        }
        let permit = self.slot.take_blocking();
        self.state().initial_probe_pending = true;
        Some(InitialProbe {
            monitor: Arc::clone(self),
            permit,
        })
    }

    pub(crate) fn initial_probe_pending(&self) -> bool {
        self.state().initial_probe_pending
    }

    pub(crate) fn needs_inventory_observation(&self) -> bool {
        !matches!(self.config, ProbeConfig::Disabled)
            && self.state().probe_status != ProbeStatus::Ok
    }

    fn publish_initial_observation(
        &self,
        outcome: ProbeOutcome,
        deadline: Instant,
        probe_number: u64,
    ) -> bool {
        let mut state = self.state();
        if !state.initial_probe_pending {
            return false;
        }
        let outcome = if Instant::now() >= deadline {
            ProbeOutcome::Failed("probe_timeout".to_owned())
        } else {
            outcome
        };
        state.apply(outcome, now(), probe_number);
        state.initial_probe_pending = false;
        true
    }

    /// Keep recovered discrete holds bound to the physical accelerator as
    /// inventory becomes available or its device ordinals change.
    pub(crate) fn bind_recovered_devices(
        &self,
        bind: impl Fn(&[ProbeDeviceDescriptor]) + Send + 'static,
    ) {
        self.state().bind_recovered_devices = Some(Box::new(bind));
    }

    /// The `resource_management` block of `GET /v1/info`.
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
    #[cfg(test)]
    pub(crate) fn refresh_blocking(&self) -> ResourceInventory {
        self.probe_blocking(Duration::from_millis(self.policy.probe_timeout_ms));
        self.snapshot(&HashMap::new())
    }

    /// Coalesce inventory refreshes off the executor, with a bounded slot
    /// wait and the same cancellation on drop as a private evidence probe.
    pub(crate) async fn refresh(self: &Arc<Self>) -> ResourceInventory {
        let entered_after = self.probes_started.load(Ordering::Acquire);
        let deadline = Instant::now() + Duration::from_millis(self.policy.probe_timeout_ms);
        let deadline_at = tokio::time::Instant::from_std(deadline);
        let Some(permit) = self.slot.take_until(deadline_at).await else {
            return self.snapshot(&HashMap::new());
        };
        let cancel = CancelProbe(Arc::new(AtomicBool::new(false)));
        let flag = Arc::clone(&cancel.0);
        let monitor = Arc::clone(self);
        let work = tokio::task::spawn_blocking(move || {
            let remaining = deadline.saturating_duration_since(Instant::now());
            monitor.refresh_with_slot(permit, entered_after, remaining, Some(&flag));
        });
        let _ = work.await;
        self.snapshot(&HashMap::new())
    }

    fn probe_blocking(&self, timeout: Duration) {
        let entered_after = self.probes_started.load(Ordering::Acquire);
        let permit = self.slot.take_blocking();
        self.refresh_with_slot(permit, entered_after, timeout, None);
    }

    fn refresh_with_slot(
        &self,
        _permit: SlotPermit,
        entered_after: u64,
        timeout: Duration,
        canceled: Option<&AtomicBool>,
    ) {
        let canceled_now = || canceled.is_some_and(|flag| flag.load(Ordering::Acquire));
        // A probe that started after this call already observed later state.
        if timeout.is_zero() || canceled_now() || self.state().probe_number > entered_after {
            return;
        }
        let probe_number = self.probes_started.fetch_add(1, Ordering::AcqRel) + 1;
        let outcome = probe::run(
            &self.config,
            timeout,
            self.policy.max_probe_output_bytes,
            canceled,
        );
        if !canceled_now() {
            self.state().apply(outcome, now(), probe_number);
        }
    }

    /// A fresh sample of the selected device from a probe child started for
    /// this call, never a shared or earlier observation. The
    /// slot wait and the child share the absolute `deadline`; at the deadline
    /// the caller gets [`SampleError::Timeout`] and any later reading is
    /// discarded. A child still running then keeps the slot until its bounded
    /// termination and output drain finish. The result also refreshes the
    /// inventory, which stays readable throughout.
    pub(crate) async fn fresh_sample(
        self: &Arc<Self>,
        selector: &DeviceSelector,
        deadline: Instant,
    ) -> Result<DeviceSample, SampleError> {
        self.probe_sample(selector, deadline, false)
            .await
            .map(|(sample, _)| sample)
    }

    /// Keep the memory and private readiness facts from the same probe.
    pub(crate) async fn fresh_sample_with_device(
        self: &Arc<Self>,
        selector: &DeviceSelector,
        deadline: Instant,
    ) -> Result<(DeviceSample, PrivateDeviceSnapshot), SampleError> {
        self.probe_sample(selector, deadline, true).await
    }

    async fn probe_sample(
        self: &Arc<Self>,
        selector: &DeviceSelector,
        deadline: Instant,
        publish_unusable_report: bool,
    ) -> Result<(DeviceSample, PrivateDeviceSnapshot), SampleError> {
        let deadline_at = tokio::time::Instant::from_std(deadline);
        let permit = self
            .slot
            .take_until(deadline_at)
            .await
            .ok_or(SampleError::Timeout)?;
        let monitor = Arc::clone(self);
        let cancel = CancelProbe(Arc::new(AtomicBool::new(false)));
        let flag = Arc::clone(&cancel.0);
        let selector = selector.clone();
        let work = tokio::task::spawn_blocking(move || {
            monitor.sample_blocking(permit, &selector, deadline, &flag, publish_unusable_report)
        });
        match tokio::time::timeout_at(deadline_at, work).await {
            Ok(Ok(sample)) if Instant::now() < deadline => sample,
            Ok(Err(_)) => Err(SampleError::ProbeFailed("probe_failed".to_owned())),
            _ => Err(SampleError::Timeout),
        }
    }

    /// Run one probe holding `permit`, with whatever time remains now.
    fn sample_blocking(
        &self,
        permit: SlotPermit,
        selector: &DeviceSelector,
        deadline: Instant,
        canceled: &AtomicBool,
        publish_unusable_report: bool,
    ) -> Result<(DeviceSample, PrivateDeviceSnapshot), SampleError> {
        let _permit = permit;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || canceled.load(Ordering::Acquire) {
            return Err(SampleError::Timeout);
        }
        let timeout = remaining.min(Duration::from_millis(self.policy.probe_timeout_ms));
        let probe_number = self.probes_started.fetch_add(1, Ordering::AcqRel) + 1;
        let started = Instant::now();
        let outcome = probe::run(
            &self.config,
            timeout,
            self.policy.max_probe_output_bytes,
            Some(canceled),
        );
        let observed = Instant::now();
        if observed >= deadline || canceled.load(Ordering::Acquire) {
            return Err(SampleError::Timeout);
        }
        let sample = match &outcome {
            ProbeOutcome::Report(report, _, _) => {
                select_sample(report, selector, started, observed)
            }
            ProbeOutcome::Failed(code) => Err(SampleError::ProbeFailed(code.clone())),
        };
        // An unusable report can supersede readiness for fresh dispatch.
        // Reclamation retains the tracked hold when a sample cannot be used.
        if let Err(error) = &sample
            && !publish_unusable_report
            && matches!(outcome, ProbeOutcome::Report(..))
        {
            return Err(error.clone());
        }
        let mut inventory = self.state();
        inventory.apply(outcome, now(), probe_number);
        let sample = sample?;
        let private = inventory
            .device(&sample.device_id)
            .ok_or(SampleError::NotReported)?
            .preparation_snapshot();
        Ok((sample, private))
    }

    /// Private device facts from one successful observation.
    pub(crate) fn preparation_devices(&self) -> (ProbeStatus, Vec<PrivateDeviceSnapshot>) {
        let inventory = self.state();
        if inventory.initial_probe_pending || inventory.probe_status != ProbeStatus::Ok {
            return (inventory.probe_status, Vec::new());
        }
        let devices = inventory
            .devices
            .iter()
            .map(DeviceRecord::preparation_snapshot)
            .collect();
        (inventory.probe_status, devices)
    }

    /// Verify that the bounded refresh observed the device after this call began.
    pub(crate) async fn refresh_for_preparation(self: &Arc<Self>) -> bool {
        let before = self.probes_started.load(Ordering::Acquire);
        self.refresh().await;
        let inventory = self.state();
        inventory.probe_number > before && inventory.probe_status == ProbeStatus::Ok
    }

    /// The current inventory with `tracked_by_device` engine allocations.
    pub(crate) fn snapshot(&self, tracked_by_device: &HashMap<String, u64>) -> ResourceInventory {
        self.snapshot_locked(&self.state(), tracked_by_device)
    }

    /// Read an API observation and the corresponding tracker projection together.
    pub(crate) fn observed_snapshot(
        &self,
        tracked_by_device: impl FnOnce() -> HashMap<String, u64>,
    ) -> Option<ResourceInventory> {
        let state = self.state();
        (!state.initial_probe_pending).then(|| self.snapshot_locked(&state, &tracked_by_device()))
    }

    fn snapshot_locked(
        &self,
        state: &Inventory,
        tracked_by_device: &HashMap<String, u64>,
    ) -> ResourceInventory {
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
        state.observation_generation = state.observation_generation.wrapping_add(1);
        if let Some(device) = state
            .devices
            .iter_mut()
            .find(|device| device.descriptor.device_id == device_id)
        {
            device.health = DeviceHealth::Unhealthy;
            device.unhealthy_reason = Some(reason);
            device.unhealthy_after_probe = started;
        } else if state.initial_probe_pending {
            state
                .deferred_ordinal_faults
                .insert(device_id.to_owned(), reason);
        }
    }

    pub(crate) fn mark_physical_unhealthy(
        &self,
        physical_id: &PhysicalDeviceId,
        reason: &'static str,
    ) {
        let mut state = self.state();
        state.reclamation_faults.insert(physical_id.clone(), reason);
        state.observation_generation = state.observation_generation.wrapping_add(1);
        let after = self.probes_started.load(Ordering::Acquire);
        for entry in &mut state.devices {
            if entry
                .descriptor
                .physical_device_id
                .as_deref()
                .and_then(PhysicalDeviceId::parse)
                .as_ref()
                == Some(physical_id)
            {
                entry.health = DeviceHealth::Unhealthy;
                entry.unhealthy_reason = Some(reason);
                entry.unhealthy_after_probe = after;
            }
        }
    }

    /// Clear the reclamation fault for `physical_id` after the Store releases
    /// its hold. The device recovers if that was its only fault.
    pub(crate) fn clear_physical_fault(&self, physical_id: &PhysicalDeviceId) {
        let mut state = self.state();
        let Some(reason) = state.reclamation_faults.remove(physical_id) else {
            return;
        };
        state.observation_generation = state.observation_generation.wrapping_add(1);
        for entry in &mut state.devices {
            if entry.health == DeviceHealth::Unhealthy
                && entry.unhealthy_reason == Some(reason)
                && entry
                    .descriptor
                    .physical_device_id
                    .as_deref()
                    .and_then(PhysicalDeviceId::parse)
                    .as_ref()
                    == Some(physical_id)
            {
                entry.health = DeviceHealth::Healthy;
                entry.unhealthy_reason = None;
            }
        }
    }

    /// The current ordinal of a physical GPU in the latest observation.
    pub(crate) fn ordinal_of(&self, physical_id: &PhysicalDeviceId) -> Option<String> {
        self.state()
            .devices
            .iter()
            .find(|entry| {
                entry
                    .descriptor
                    .physical_device_id
                    .as_deref()
                    .and_then(PhysicalDeviceId::parse)
                    .as_ref()
                    == Some(physical_id)
            })
            .map(|entry| entry.descriptor.device_id.clone())
    }

    pub(crate) fn observation_generation(&self) -> u64 {
        self.state().observation_generation
    }

    pub(crate) fn device_state(&self, device_id: &str, tracked_bytes: u64) -> DeviceDispatchState {
        self.state().device_dispatch_state(device_id, tracked_bytes)
    }

    /// Derive eligibility and exclusive identity from a single observation.
    pub(crate) fn device_state_with_identity(
        &self,
        device_id: &str,
        tracked_bytes: u64,
    ) -> (DeviceDispatchState, Option<PhysicalDeviceId>, u64) {
        let state = self.state();
        let status = state.device_dispatch_state(device_id, tracked_bytes);
        let physical = match &status {
            DeviceDispatchState::Available { descriptor, .. }
                if descriptor.memory_model == MemoryModel::DiscreteVram
                    && descriptor
                        .memory
                        .total_bytes
                        .zip(descriptor.memory.driver_free_bytes)
                        .is_some_and(|(total, free)| {
                            total > 0 && free <= total && i64::try_from(total).is_ok()
                        }) =>
            {
                physical_identity(descriptor).filter(|id| {
                    state
                        .devices
                        .iter()
                        .filter_map(|device| physical_identity(&device.descriptor))
                        .filter(|other| other == id)
                        .count()
                        == 1
                })
            }
            _ => None,
        };
        (status, physical, state.observation_generation)
    }

    pub(crate) fn any_unhealthy(&self) -> bool {
        self.state()
            .devices
            .iter()
            .any(|device| device.health == DeviceHealth::Unhealthy)
    }

    /// Probe until discrete VRAM on `device_id` returns within tolerance of
    /// `baseline_free` or `timeout` passes. Unified memory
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

/// The selected device's evidence from one validated report. Discrete VRAM
/// needs a unique valid physical identity and consistent counters from the
/// same device entry; a unified-memory device needs only to be reported.
fn select_sample(
    report: &ProbeReport,
    selector: &DeviceSelector,
    started: Instant,
    observed: Instant,
) -> Result<DeviceSample, SampleError> {
    let mut matching = report.devices.iter().filter(|device| match selector {
        DeviceSelector::Ordinal(device_id) => device.device_id == *device_id,
        DeviceSelector::Physical(physical_id) => {
            physical_identity(device).as_ref() == Some(physical_id)
        }
    });
    let device = matching.next().ok_or(SampleError::NotReported)?;
    if matching.next().is_some() {
        return Err(SampleError::Invalid("ambiguous_device_identity"));
    }
    let memory = match device.memory_model {
        MemoryModel::UnifiedMemory => SampledMemory::Unified,
        MemoryModel::DiscreteVram => {
            let physical_id =
                physical_identity(device).ok_or(SampleError::Invalid("missing_device_identity"))?;
            let shared = report
                .devices
                .iter()
                .filter(|other| physical_identity(other).as_ref() == Some(&physical_id))
                .count();
            if shared != 1 {
                return Err(SampleError::Invalid("ambiguous_device_identity"));
            }
            let (Some(total_bytes), Some(free_bytes)) =
                (device.memory.total_bytes, device.memory.driver_free_bytes)
            else {
                return Err(SampleError::Invalid("missing_memory_counters"));
            };
            if total_bytes == 0 || free_bytes > total_bytes {
                return Err(SampleError::Invalid("inconsistent_memory_counters"));
            }
            SampledMemory::Discrete {
                physical_id,
                total_bytes,
                free_bytes,
            }
        }
    };
    Ok(DeviceSample {
        device_id: device.device_id.clone(),
        memory,
        started,
        observed,
    })
}

fn physical_identity(device: &ProbeDeviceDescriptor) -> Option<PhysicalDeviceId> {
    device
        .physical_device_id
        .as_deref()
        .and_then(PhysicalDeviceId::parse)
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
