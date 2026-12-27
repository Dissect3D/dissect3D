//! Accelerator grants, resource policy and conservative memory arithmetic
//! shared by the Store and resource services.
use dissect3d_api::{AcceleratorKind, MemoryModel};
use std::time::Instant;

/// The exclusive device grant the engine passes to a worker on `load` and
/// `execute`; workers use only the granted device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceGrant {
    pub(crate) device_id: String,
    pub(crate) accelerator_kind: AcceleratorKind,
    pub(crate) memory_budget_bytes: Option<u64>,
}

/// Stable NVML identity of a whole GPU, encoded as `GPU-` and a lowercase
/// UUID. `Debug` redacts it. The supervisor passes the expected CUDA device
/// to the worker through its private start gate.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct PhysicalDeviceId(String);

impl PhysicalDeviceId {
    /// Normalizes `GPU-xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (hex digits in
    /// either case). A MIG or other identity, a malformed one and the
    /// all-zero UUID are `None`.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let uuid = raw.strip_prefix("GPU-")?;
        let mut groups = uuid.split('-');
        for length in [8, 4, 4, 4, 12] {
            let group = groups.next()?;
            if group.len() != length || !group.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
        }
        if groups.next().is_some() || uuid.bytes().all(|byte| byte == b'0' || byte == b'-') {
            return None;
        }
        Some(Self(format!("GPU-{}", uuid.to_ascii_lowercase())))
    }

    pub(crate) fn parse_mps(raw: &str) -> Option<Self> {
        let uuid = raw.strip_prefix("MPS-")?;
        (uuid.len() == 32
            && uuid.bytes().all(|byte| byte.is_ascii_hexdigit())
            && uuid.bytes().any(|byte| byte != b'0'))
        .then(|| Self(format!("MPS-{}", uuid.to_ascii_lowercase())))
    }

    /// The canonical text, for the Store's private physical key only.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PhysicalDeviceId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PhysicalDeviceId(<redacted>)")
    }
}

/// Private evidence from a dedicated probe child for one device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceSample {
    /// The device's current enumeration ordinal, such as `cuda:0`.
    pub(crate) device_id: String,
    pub(crate) memory: SampledMemory,
    /// When this sample's probe child was launched, and when its report was
    /// read back.
    pub(crate) started: Instant,
    pub(crate) observed: Instant,
}

/// The memory evidence of a [`DeviceSample`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SampledMemory {
    /// Whole-GPU counters read from the same handle as `physical_id`, with
    /// `free_bytes <= total_bytes` and a positive total.
    Discrete {
        physical_id: PhysicalDeviceId,
        total_bytes: u64,
        free_bytes: u64,
    },
    /// A refreshed unified-memory observation; it carries no byte threshold.
    Unified,
}

impl SampledMemory {
    pub(crate) fn memory_model(&self) -> MemoryModel {
        match self {
            Self::Discrete { .. } => MemoryModel::DiscreteVram,
            Self::Unified => MemoryModel::UnifiedMemory,
        }
    }
}

/// Bounded probe, reclamation and recovery timing plus device concurrency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResourcePolicy {
    pub(crate) vram_headroom_bytes: u64,
    pub(crate) probe_timeout_ms: u64,
    pub(crate) reclamation_timeout_ms: u64,
    pub(crate) recovery_probe_cooldown_ms: u64,
    pub(crate) max_active_gpu_attempts_per_device: u32,
    pub(crate) max_probe_output_bytes: usize,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            vram_headroom_bytes: 0,
            probe_timeout_ms: 15_000,
            reclamation_timeout_ms: 5_000,
            recovery_probe_cooldown_ms: 1_000,
            max_active_gpu_attempts_per_device: 1,
            max_probe_output_bytes: 65_536,
        }
    }
}

/// `min(driver_free, total - tracked)` on discrete VRAM, saturating at zero
/// when tracked allocations exceed the reported total; `None` when either
/// driver value is unknown (always the case on unified memory).
pub(crate) fn effective_free_bytes(
    total: Option<u64>,
    driver_free: Option<u64>,
    tracked: u64,
) -> Option<u64> {
    Some(driver_free?.min(total?.saturating_sub(tracked)))
}

/// Known discrete memory must cover the workstation margin plus any declared
/// workload estimate. Absence of an estimate still requires the margin.
pub(crate) fn vram_is_insufficient(
    required: Option<u64>,
    effective_free: Option<u64>,
    headroom: u64,
) -> bool {
    effective_free.is_some_and(|free| {
        free.checked_sub(headroom)
            .is_none_or(|available| available < required.unwrap_or(0))
    })
}

/// Post-exit reclamation tolerance: `min(64 MiB, 5% of total)`.
pub(crate) fn reclamation_tolerance_bytes(total: u64) -> u64 {
    (64 * 1024 * 1024).min(total / 20)
}

/// Both sides use the same inclusive baseline and strictly positive occupied gain.
pub(crate) fn memory_has_reclaimed(
    total: u64,
    baseline: u64,
    current: u64,
    occupied: Option<(u64, u64)>,
) -> bool {
    let tolerance = reclamation_tolerance_bytes(total);
    current >= baseline.saturating_sub(tolerance)
        || occupied.is_some_and(|(free, tracked)| {
            tracked > 0
                && current.checked_sub(free).is_some_and(|increase| {
                    increase > 0 && increase >= tracked.saturating_sub(tolerance)
                })
        })
}

/// Whether driver-reported free VRAM has returned to within tolerance of the
/// pre-attempt baseline. An attempt that tracked no allocation has nothing
/// to reclaim. A partial recovery is not convergence: the baseline is the
/// only reference observed before the attempt allocated.
pub(crate) fn reclamation_converged(
    total: u64,
    baseline_free: u64,
    current_free: u64,
    tracked_delta: u64,
) -> bool {
    tracked_delta == 0
        || current_free >= baseline_free.saturating_sub(reclamation_tolerance_bytes(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn evidence_requires_baseline_or_positive_occupied_gain() {
        assert!(memory_has_reclaimed(1000, 900, 850, None));
        assert!(!memory_has_reclaimed(1000, 900, 849, None));
        assert!(memory_has_reclaimed(1000, 900, 550, Some((400, 200))));
        assert!(!memory_has_reclaimed(1000, 900, 549, Some((400, 200))));
        assert!(!memory_has_reclaimed(1000, 900, 400, Some((400, 40))));
        assert!(!memory_has_reclaimed(1000, 900, 399, Some((400, 40))));
        assert!(!memory_has_reclaimed(1000, 900, 500, Some((400, 0))));
    }

    #[test]
    fn effective_free_is_the_smaller_of_driver_free_and_untracked_total() {
        // The reservation estimate is lower than the driver's free-memory reading.
        assert_eq!(
            effective_free_bytes(Some(25_757_220_864), Some(20_000_000_000), 8_000_000_000),
            Some(17_757_220_864)
        );
        assert_eq!(
            effective_free_bytes(Some(25_757_220_864), Some(20_000_000_000), 0),
            Some(20_000_000_000)
        );
    }

    #[test]
    fn effective_free_saturates_when_tracked_exceeds_total() {
        assert_eq!(
            effective_free_bytes(Some(4 * GIB), Some(GIB), 8 * GIB),
            Some(0)
        );
    }

    #[test]
    fn effective_free_is_unknown_without_both_driver_values() {
        assert_eq!(effective_free_bytes(None, Some(GIB), 0), None);
        assert_eq!(effective_free_bytes(Some(GIB), None, 0), None);
        assert_eq!(effective_free_bytes(None, None, 0), None);
    }

    #[test]
    fn tolerance_is_capped_at_64_mib_or_five_percent() {
        assert_eq!(reclamation_tolerance_bytes(16 * GIB), 64 * 1024 * 1024);
        assert_eq!(reclamation_tolerance_bytes(GIB), GIB / 20);
        assert_eq!(reclamation_tolerance_bytes(0), 0);
    }

    #[test]
    fn reclamation_converges_back_near_the_baseline_only() {
        let total = 17_179_869_184;
        let baseline = 15_000_000_000;
        assert!(reclamation_converged(
            total,
            baseline,
            baseline,
            4_000_000_000
        ));
        assert!(reclamation_converged(
            total,
            baseline,
            baseline - 60 * 1024 * 1024,
            4_000_000_000
        ));
        // Stuck low or only partly recovered.
        assert!(!reclamation_converged(
            total,
            baseline,
            1_000_000_000,
            4_000_000_000
        ));
        assert!(!reclamation_converged(
            total,
            baseline,
            baseline - 65 * 1024 * 1024,
            4_000_000_000
        ));
    }

    #[test]
    fn an_attempt_without_tracked_memory_needs_no_reclamation() {
        assert!(reclamation_converged(16 * GIB, 15 * GIB, GIB, 0));
    }

    #[test]
    fn physical_identities_normalize_and_reject_everything_else() {
        let id = PhysicalDeviceId::parse("GPU-8C7A1D2E-0b4f-4c3a-9e21-5F6A7B8C9D0E").unwrap();
        assert_eq!(id.as_str(), "GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e");
        assert_eq!(
            PhysicalDeviceId::parse("GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e"),
            Some(id.clone())
        );
        assert!(!format!("{id:?}").contains("8c7a"));
        for raw in [
            "",
            "GPU-",
            "gpu-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e",
            "MIG-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e",
            "GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0",
            "GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0ee",
            "GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e-1",
            "GPU-8c7a1d2e0b4f-4c3a-9e21-5f6a7b8c9d0e",
            "GPU-zc7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e",
            " GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e",
            "GPU-00000000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(PhysicalDeviceId::parse(raw), None, "{raw}");
        }
    }

    #[test]
    fn sampled_memory_reports_its_model() {
        let discrete = SampledMemory::Discrete {
            physical_id: PhysicalDeviceId::parse("GPU-8c7a1d2e-0b4f-4c3a-9e21-5f6a7b8c9d0e")
                .unwrap(),
            total_bytes: 2,
            free_bytes: 1,
        };
        assert_eq!(discrete.memory_model(), MemoryModel::DiscreteVram);
        assert_eq!(
            SampledMemory::Unified.memory_model(),
            MemoryModel::UnifiedMemory
        );
    }

    #[test]
    fn default_policy_matches_the_contract_limits() {
        let policy = ResourcePolicy::default();
        assert_eq!(policy.probe_timeout_ms, 15_000);
        assert_eq!(policy.reclamation_timeout_ms, 5_000);
        assert_eq!(policy.recovery_probe_cooldown_ms, 1_000);
        assert_eq!(policy.max_active_gpu_attempts_per_device, 1);
        assert_eq!(policy.max_probe_output_bytes, 65_536);
    }
}
