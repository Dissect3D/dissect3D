//! FEAT-07b T-05 engine-owned recovery of unresolved holds: cadence, the
//! shared probe slot, same-GPU identity, shutdown and ambiguous Store
//! replies. Scripted probe output stands in for the native child; the Store
//! is replaced by a recording settlement (its rule is tested in
//! `store::hold_recovery_tests`).
use super::*;
use crate::domain::resources::{PhysicalDeviceId, ResourcePolicy};
use crate::resources::ProbeConfig;
use crate::store::cleanup::test_identity;
use dissect3d_api::{JobId, MemoryModel};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
use std::sync::atomic::{AtomicUsize, Ordering};

const GPU_A: &str = "GPU-0123abcd-0000-4000-8000-00000000000a";
const GPU_B: &str = "GPU-0123abcd-0000-4000-8000-00000000000b";
const TOTAL: u64 = 17_179_869_184;
const BASELINE: u64 = 15_000_000_000;
const COOLDOWN: Duration = Duration::from_millis(120);

/// A probe report with `(ordinal, gpu, free)` devices.
fn report(devices: &[(&str, &str, u64)]) -> Vec<u8> {
    let devices = devices
        .iter()
        .map(|(ordinal, gpu, free)| {
            format!(
                r#"{{"device_id":"{ordinal}","physical_device_id":"{gpu}","accelerator_kind":"cuda",
                "name":"Fixture GPU","driver_or_os_version":"566.14","memory_model":"discrete_vram",
                "memory":{{"total_bytes":{TOTAL},"driver_free_bytes":{free},
                "total_unified_bytes":null,"recommended_working_set_bytes":null,
                "current_allocated_bytes":null}}}}"#
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(r#"{{"probe_version":"1.0","status":"ok","error_code":null,"devices":[{devices}]}}"#)
        .into_bytes()
}

fn output(stdout: Vec<u8>) -> ProbeOutput {
    ProbeOutput {
        status: ProbeExitStatus::Exited(0),
        stdout,
        stdout_truncated: false,
        stderr: Vec::new(),
        stderr_truncated: false,
        cleanup_confirmed: true,
    }
}

/// A monitor whose probes report `script` in turn (then the last entry),
/// with the probe start instants recorded.
fn monitor(script: Vec<Vec<u8>>) -> (Arc<ResourceMonitor>, Arc<Mutex<Vec<Instant>>>) {
    let starts = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&starts);
    let calls = AtomicUsize::new(0);
    let probe = move || {
        seen.lock().unwrap().push(Instant::now());
        let index = calls.fetch_add(1, Ordering::SeqCst).min(script.len() - 1);
        Ok(output(script[index].clone()))
    };
    let policy = ResourcePolicy {
        recovery_probe_cooldown_ms: COOLDOWN.as_millis() as u64,
        reclamation_timeout_ms: 1_000,
        ..ResourcePolicy::default()
    };
    (
        Arc::new(ResourceMonitor::new(
            ProbeConfig::Scripted(Arc::new(probe)),
            policy,
        )),
        starts,
    )
}

fn attempt(n: char) -> AttemptRef {
    AttemptRef {
        job_id: JobId::parse(format!("job_{}", n.to_string().repeat(32))).unwrap(),
        attempt_id: format!("att_{}", n.to_string().repeat(32)),
        session_id: format!("ses_{}", n.to_string().repeat(32)),
        grant_id: format!("grt_{}", n.to_string().repeat(32)),
    }
}

fn hold(n: char, gpu: &str) -> UnresolvedHold {
    let attempt = attempt(n);
    UnresolvedHold {
        evidence: CleanupEvidence::for_test(test_identity(&attempt.session_id, "hold")),
        target: HoldTarget::Job(attempt),
        grant: AllocationGrant {
            allocation_id: AllocationId::parse(&format!("alc_{}", n.to_string().repeat(32)))
                .unwrap(),
            device_id: "cuda:0".into(),
            memory_model: MemoryModel::DiscreteVram,
            baseline: Some((TOTAL, BASELINE)),
            physical_id: PhysicalDeviceId::parse(gpu),
            tracked_bytes: Some(4_000_000_000),
        },
        occupied_free: None,
        reason: Some("reclamation_timeout".into()),
        profile: None,
    }
}

/// Records every settlement; answers from `replies` in turn, then `Ok`.
#[derive(Default)]
struct Recording {
    settled: Mutex<Vec<(HoldTarget, DeviceSample)>>,
    replies: Mutex<VecDeque<Result<(), CoreError>>>,
}
impl HoldSettlement for Recording {
    fn settle_hold(
        &self,
        hold: &UnresolvedHold,
        sample: DeviceSample,
        _: Instant,
    ) -> Result<(), CoreError> {
        self.settled
            .lock()
            .unwrap()
            .push((hold.target.clone(), sample));
        self.replies.lock().unwrap().pop_front().unwrap_or(Ok(()))
    }
}

struct Running {
    queue: Arc<HoldQueue>,
    store: Arc<Recording>,
    clock: Arc<ShutdownClock>,
    released: mpsc::UnboundedReceiver<UnresolvedHold>,
    task: tokio::task::JoinHandle<()>,
}
fn start(resources: Arc<ResourceMonitor>, store: Recording) -> Running {
    let queue = Arc::new(HoldQueue::default());
    let store = Arc::new(store);
    let clock = Arc::new(ShutdownClock::default());
    let (tx, released) = mpsc::unbounded_channel();
    let task = tokio::spawn(run(
        Arc::clone(&queue),
        resources,
        Arc::clone(&store),
        Arc::clone(&clock),
        tx,
    ));
    Running {
        queue,
        store,
        clock,
        released,
        task,
    }
}

async fn next_release(running: &mut Running) -> UnresolvedHold {
    tokio::time::timeout(Duration::from_secs(5), running.released.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_is_reprobed_on_its_cooldown_until_one_qualifying_release() {
    let low = report(&[("cuda:0", GPU_A, 1_000_000_000)]);
    let back = report(&[("cuda:0", GPU_A, BASELINE)]);
    let (resources, starts) = monitor(vec![low.clone(), low, back]);
    let mut running = start(resources, Recording::default());
    let registered = Instant::now();
    running.queue.register(hold('1', GPU_A));
    let released = next_release(&mut running).await;
    assert_eq!(released.target, HoldTarget::Job(attempt('1')));
    let starts = starts.lock().unwrap().clone();
    assert_eq!(
        starts.len(),
        3,
        "two insufficient samples, then the release"
    );
    // First retry no sooner than the cooldown after registration, then no
    // sooner than the cooldown after the previous probe.
    assert!(
        starts[0] - registered >= COOLDOWN,
        "{:?}",
        starts[0] - registered
    );
    for pair in starts.windows(2) {
        assert!(pair[1] - pair[0] >= COOLDOWN, "{:?}", pair[1] - pair[0]);
    }
    // Only the qualifying sample reached the Store, once.
    let settled = running.store.settled.lock().unwrap().clone();
    assert_eq!(settled.len(), 1);
    // A repeat registration after release starts a new, separate recovery;
    // nothing is probed while no hold is registered.
    tokio::time::sleep(COOLDOWN * 3).await;
    assert_eq!(running.store.settled.lock().unwrap().len(), 1);
    running.clock.begin(Instant::now() + Duration::from_secs(1));
    tokio::time::timeout(Duration::from_secs(2), running.task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_gpu_at_the_old_ordinal_never_qualifies_and_the_original_moves() {
    // GPU_B now answers at cuda:0 with plenty free; GPU_A is absent, then
    // reappears at cuda:1.
    let impostor = report(&[("cuda:0", GPU_B, BASELINE)]);
    let moved = report(&[("cuda:0", GPU_B, BASELINE), ("cuda:1", GPU_A, BASELINE)]);
    let (resources, starts) = monitor(vec![impostor.clone(), impostor, moved]);
    let mut running = start(resources, Recording::default());
    running.queue.register(hold('2', GPU_A));
    next_release(&mut running).await;
    assert_eq!(starts.lock().unwrap().len(), 3);
    let settled = running.store.settled.lock().unwrap().clone();
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].1.device_id, "cuda:1");
    running.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unestablished_store_reply_is_retried_and_ready_holds_rotate() {
    let back = report(&[("cuda:0", GPU_A, BASELINE), ("cuda:1", GPU_B, BASELINE)]);
    let (resources, _) = monitor(vec![back]);
    let store = Recording::default();
    // The first two settlements fail without an established outcome.
    store
        .replies
        .lock()
        .unwrap()
        .extend([Err(CoreError::StoreUnavailable), Err(CoreError::Busy)]);
    let mut running = start(resources, store);
    running.queue.register(hold('3', GPU_A));
    running.queue.register(hold('4', GPU_B));
    let first = next_release(&mut running).await;
    let second = next_release(&mut running).await;
    let order: Vec<_> = running
        .store
        .settled
        .lock()
        .unwrap()
        .iter()
        .map(|(target, _)| target.clone())
        .collect();
    // Each failed hold went to the back, so neither starved the other.
    assert_eq!(
        order,
        vec![
            HoldTarget::Job(attempt('3')),
            HoldTarget::Job(attempt('4')),
            HoldTarget::Job(attempt('3')),
            HoldTarget::Job(attempt('4')),
        ]
    );
    assert_eq!(first.target, HoldTarget::Job(attempt('3')));
    assert_eq!(second.target, HoldTarget::Job(attempt('4')));
    running.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_during_a_parked_probe_discards_its_completion() {
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, parked) = std::sync::mpsc::channel::<()>();
    let parked = Mutex::new(parked);
    let back = report(&[("cuda:0", GPU_A, BASELINE)]);
    let probe = move || {
        let _ = started_tx.send(());
        let _ = parked.lock().unwrap().recv_timeout(Duration::from_secs(3));
        Ok(output(back.clone()))
    };
    let policy = ResourcePolicy {
        recovery_probe_cooldown_ms: COOLDOWN.as_millis() as u64,
        ..ResourcePolicy::default()
    };
    let resources = Arc::new(ResourceMonitor::new(
        ProbeConfig::Scripted(Arc::new(probe)),
        policy,
    ));
    let running = start(resources, Recording::default());
    running.queue.register(hold('5', GPU_A));
    tokio::task::spawn_blocking(move || started.recv_timeout(Duration::from_secs(3)))
        .await
        .unwrap()
        .unwrap();
    running
        .clock
        .begin(Instant::now() + Duration::from_millis(400));
    tokio::time::timeout(Duration::from_millis(300), running.task)
        .await
        .expect("recovery stops without waiting for the parked probe")
        .unwrap();
    release.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        running.store.settled.lock().unwrap().is_empty(),
        "a late completion is no evidence"
    );
}

#[test]
fn the_local_rule_mirrors_both_convergence_paths_and_needs_a_later_sample() {
    let sample = |gpu: &str, total: u64, free: u64| {
        let now = Instant::now();
        DeviceSample {
            device_id: "cuda:0".into(),
            memory: SampledMemory::Discrete {
                physical_id: PhysicalDeviceId::parse(gpu).unwrap(),
                total_bytes: total,
                free_bytes: free,
            },
            started: now,
            observed: now,
        }
    };
    const GB: u64 = 1_000_000_000;
    let early = sample(GPU_A, TOTAL, BASELINE);
    std::thread::sleep(Duration::from_millis(2));
    let mut held = hold('6', GPU_A);
    std::thread::sleep(Duration::from_millis(2));
    assert!(!held.qualifies(&early), "taken before the native verdict");
    let tolerance = 64 * 1024 * 1024;
    assert!(held.qualifies(&sample(GPU_A, TOTAL, BASELINE - tolerance)));
    assert!(!held.qualifies(&sample(GPU_A, TOTAL, BASELINE - tolerance - 1)));
    assert!(!held.qualifies(&sample(GPU_B, TOTAL, BASELINE)));
    assert!(!held.qualifies(&sample(GPU_A, TOTAL + 1, BASELINE)));
    // The occupied path: baseline 15, sealed occupied 5, tracked 4.
    held.occupied_free = Some(5 * GB);
    assert!(held.qualifies(&sample(GPU_A, TOTAL, 9 * GB)));
    assert!(!held.qualifies(&sample(GPU_A, TOTAL, 8 * GB)));
    // Unknown tracked memory falls back to the baseline only.
    held.grant.tracked_bytes = None;
    assert!(!held.qualifies(&sample(GPU_A, TOTAL, 9 * GB)));
}
