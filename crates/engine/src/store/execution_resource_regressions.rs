//! 2026-12-04 regression (FEAT-07a feature-gate reopen): a queued job blocked
//! as `insufficient_memory` or `hardware_unknown` was judged on the cached
//! device reading, and only `device_unhealthy` armed a re-probe. A cancel
//! that landed before launch (`NeverLaunched`, so no reclamation probe) left
//! a low pre-launch reading cached and the next job queued forever (S-05(a);
//! AC-04, AC-05, AC-06). Such work is now re-probed on the bounded cooldown.
use super::execution_controller_tests::{Faults, Shared, Source, accept, terminal, until};
use super::execution_resource_tests::{GPU, controller, device, monitor};
use super::*;
use crate::domain::resources::ResourcePolicy;
use crate::execution::fake_worker::Behavior;
use std::sync::atomic::Ordering;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_blocked_on_a_stale_device_reading_is_re_probed_without_a_wake() {
    for (blocker, low_free, failing) in [
        ("insufficient_memory", 1_000_000_000, false),
        ("hardware_unknown", 15_000_000_000, true),
    ] {
        let shared = Shared::new(Fixture::new(), Faults::default());
        let gpu = device(low_free);
        gpu.failing.store(failing, Ordering::SeqCst);
        let policy = ResourcePolicy {
            recovery_probe_cooldown_ms: 100,
            ..ResourcePolicy::default()
        };
        let monitor = monitor(&gpu, policy);
        let mut source = Source::new(&shared, Behavior::default());
        source.device = Some((GPU.0.into(), GPU.1));
        source.health = Some(Arc::clone(&monitor));
        let source = Arc::new(source);
        let (job, input) = accept(&shared.f, blocker);
        source.input(&job, input);
        let handle = controller(&shared, &source, &monitor);
        until(blocker, || handle.blocker(&job) == Some(blocker)).await;
        // The device recovers with no wake, release or new submission.
        gpu.failing.store(false, Ordering::SeqCst);
        gpu.free.store(15_000_000_000, Ordering::SeqCst);
        let (state, outcome, held, _) = terminal(&shared.f, &job).await;
        assert_eq!(
            (state.as_str(), outcome.as_deref(), held),
            ("succeeded", None, 0),
            "{blocker}"
        );
    }
}
