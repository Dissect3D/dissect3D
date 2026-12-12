//! The contained CPU idle tree used by the explicit execution fixture host.
use super::preparation::PreparedExecutionFixture;
use crate::execution::loaded::{LiveTree, LoadedProfile, LoadedWorkers, Reservation};
use crate::resources::{DeviceSelector, ResourceMonitor};
use crate::store::allocations::{IdleRelease, NewIdleAllocation};
use crate::{CoreError, Store};
use dissect3d_platform::{OwnedRoot, ProcessIdentity, ProcessWatcher, WorkerProcess};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const MODE_ENV: &str = "D3D_IDLE_TREE";
pub(super) const DIR_ENV: &str = "D3D_IDLE_TREE_DIR";
const MEMBER_LIFETIME: Duration = Duration::from_secs(30);

/// The execution worker and the Rust test harness share the same tree body.
pub(super) fn run_member(child_args: &[&str]) -> Option<i32> {
    let mode = std::env::var(MODE_ENV).ok()?;
    Some(if member(&mode, child_args).is_ok() {
        0
    } else {
        1
    })
}

fn member(mode: &str, child_args: &[&str]) -> Result<(), ()> {
    let dir = PathBuf::from(std::env::var_os(DIR_ENV).ok_or(())?);
    let record = |name: &str| {
        let id = dissect3d_platform::current_process_identity().map_err(|_| ())?;
        let temporary = dir.join(format!("{name}.tmp"));
        std::fs::write(&temporary, format!("{} {}", id.pid, id.start_marker)).map_err(|_| ())?;
        std::fs::rename(temporary, dir.join(format!("{name}.id"))).map_err(|_| ())
    };
    if mode == "child" {
        if std::env::var_os(dissect3d_platform::WORKER_GATE_ENV).is_some() {
            return Err(());
        }
        record("child")?;
        std::thread::sleep(MEMBER_LIFETIME);
        return Ok(());
    }
    if mode != "root" && !(cfg!(test) && mode == "single") {
        return Err(());
    }
    if !matches!(dissect3d_platform::worker_wait_start_gate(), Ok(Some(_))) {
        return std::fs::write(dir.join("refused"), b"").map_err(|_| ());
    }
    record("root")?;
    if mode == "root" {
        let mut child = std::process::Command::new(std::env::current_exe().map_err(|_| ())?);
        child
            .args(child_args)
            .env(MODE_ENV, "child")
            .env_remove(dissect3d_platform::WORKER_GATE_ENV)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // The descendant deliberately remains live after an early root exit.
        drop(child.spawn().map_err(|_| ())?);
    }
    let deadline = Instant::now() + MEMBER_LIFETIME;
    while !dir.join("stop-root").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

pub(super) fn wait_identity(dir: &Path, name: &str, deadline: Instant) -> Option<ProcessIdentity> {
    loop {
        if let Ok(text) = std::fs::read_to_string(dir.join(format!("{name}.id"))) {
            let (pid, marker) = text.split_once(' ')?;
            return Some(ProcessIdentity {
                pid: pid.parse().ok()?,
                start_marker: marker.to_owned(),
            });
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Prepare the standalone grant and bind native identity before the gate opens.
pub(crate) async fn install(
    fixture: &PreparedExecutionFixture,
    store: Arc<Store>,
    root: Arc<OwnedRoot>,
    loaded: Arc<LoadedWorkers>,
    resources: &Arc<ResourceMonitor>,
    device: (String, Option<u64>),
    peer: bool,
) -> Result<(), CoreError> {
    let (device_id, tracked_bytes) = device;
    let sample = resources
        .fresh_sample(
            &DeviceSelector::Ordinal(device_id),
            Instant::now() + Duration::from_millis(resources.policy().probe_timeout_ms),
        )
        .await
        .map_err(|_| CoreError::Conflict)?;
    let mut command = fixture.command(&root).map_err(|_| CoreError::Conflict)?;
    let mut model_id = fixture.resolved.support_id.clone();
    let mut profile = profile(fixture);
    // The secondary tree is a separate model in the allocation ledger so
    // only the all-loaded request claims it. It has no prepared job route.
    if peer {
        model_id = "test.idle-peer".into();
        profile.support_ref = "test.idle-peer@fixture".into();
    }
    let profile_ref = profile.support_ref.clone();
    let (grant, process, dir, witnesses) = tokio::task::spawn_blocking(move || {
        let prepared = store.prepare_idle_allocation(NewIdleAllocation {
            model_id,
            profile_ref,
            sample,
            tracked_bytes,
        })?;
        let grant = prepared.grant;
        let id = grant.allocation_id.clone();
        let locator = id.locator()?;
        root.ensure_private_directory(&locator)
            .map_err(CoreError::Platform)?;
        let dir = root.path_for_native_vfs(&locator);
        command.args.clear();
        command.environment.extend([
            (MODE_ENV.into(), "root".into()),
            (DIR_ENV.into(), OsString::from(&dir)),
        ]);
        #[cfg(target_os = "macos")]
        command
            .guardian_verdict_directory(&root, &locator)
            .map_err(CoreError::Platform)?;
        command.start_gate(None).map_err(CoreError::Platform)?;
        let mut process = WorkerProcess::launch(command, prepared.launch_nonce)
            .map_err(|_| CoreError::StoreUnavailable)?;
        if let Err(error) = store.record_idle_launch(id.clone(), process.identity()) {
            process.abandon_start_gate();
            return Err(error);
        }
        let tree_ready = (|| {
            process.open_start_gate().map_err(|_| ())?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let parent = wait_identity(&dir, "root", deadline).ok_or(())?;
            let child = wait_identity(&dir, "child", deadline).ok_or(())?;
            if parent != process.identity().process {
                return Err(());
            }
            Ok([
                ProcessWatcher::new(&parent).map_err(|_| ())?,
                ProcessWatcher::new(&child).map_err(|_| ())?,
            ])
        })();
        let Ok(witnesses) = tree_ready else {
            let _ = process.terminate_tree(Instant::now() + Duration::from_secs(5));
            store.release_idle_allocation(id, IdleRelease::Fault("cleanup_unconfirmed".into()))?;
            return Err(CoreError::StoreUnavailable);
        };
        Ok((grant, process, dir, witnesses))
    })
    .await
    .map_err(|_| CoreError::StoreUnavailable)??;
    let id = grant.allocation_id.clone();
    let occupancy = crate::execution::reclamation::IdleOccupancy::start(
        Arc::clone(resources),
        &grant,
        witnesses,
    );
    loaded.insert_idle(
        id.as_str(),
        profile,
        Reservation {
            device_id: Some(grant.device_id.clone()),
            memory_bytes: grant.tracked_bytes.unwrap_or(0),
            baseline_free_bytes: grant.baseline.map(|(_, free)| free),
            memory_model: Some(grant.memory_model),
            allocation: Some(grant),
        },
    );
    loaded.attach_tree(id.as_str(), LiveTree::fixture(process, dir, occupancy));
    Ok(())
}

pub(crate) fn profile(fixture: &PreparedExecutionFixture) -> LoadedProfile {
    let resolved = &fixture.resolved;
    LoadedProfile {
        support_ref: resolved.support_ref.clone(),
        task_id: resolved.task.id().to_owned(),
        task_version: resolved.task.version().to_owned(),
        runtime_ref: resolved.runtime_ref.clone(),
        variant: resolved.variant.clone(),
    }
}
