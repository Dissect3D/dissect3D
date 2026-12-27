//! Finite resource policy for the core service.

use std::num::NonZeroUsize;

/// One unload must be able to account for the complete admitted idle fleet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AllocationPolicy {
    pub(crate) standalone: NonZeroUsize,
    pub(crate) unload_members: NonZeroUsize,
}

impl AllocationPolicy {
    pub(crate) fn from_capacity(standalone: NonZeroUsize) -> Self {
        Self {
            standalone,
            unload_members: standalone,
        }
    }
}

/// Finite resource limits used by the metadata actor.
///
/// The queue bounds accepted concurrent store work, the busy timeout bounds
/// SQLite lock waiting, and the value limit caps individual SQLite values. The
/// last limit is not a maximum database-file size.
#[derive(Clone, Debug)]
pub struct CorePolicy {
    pub(crate) allocations: AllocationPolicy,
    pub(crate) vram_headroom_bytes: u64,
    pub(crate) queue_capacity: usize,
    pub(crate) busy_timeout_ms: u32,
    pub(crate) maximum_value_bytes: usize,
    pub(crate) control_response_bytes: usize,
    pub(crate) request_timeout_ms: u32,
    pub(crate) shutdown_timeout_ms: u32,
}

impl Default for CorePolicy {
    fn default() -> Self {
        Self {
            allocations: AllocationPolicy::from_capacity(NonZeroUsize::MIN.saturating_add(1)),
            vram_headroom_bytes: 0,
            queue_capacity: 64,
            busy_timeout_ms: 2_000,
            maximum_value_bytes: 1_048_576,
            control_response_bytes: 262_144,
            request_timeout_ms: 5_000,
            shutdown_timeout_ms: 5_000,
        }
    }
}
