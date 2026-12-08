//! FEAT-07b T-02: a separately contained CPU root and child held at a launch
//! barrier, for the future standalone idle allocation. The engine owns the
//! native tree through `WorkerProcess`; the fixture only adds bounded,
//! test-only handshakes. Here the identity callback is a test closure; the
//! FEAT-07b T-06 unload tests (`store::unload_service_tests`) record it in
//! the Store and hand the tree to the engine's unload release.
//!
//! Members are watched through handles opened at fixture startup: on Windows
//! independent process handles, on Unix a pid checked against its recorded
//! start identity. Injected faults (a failing identity callback) are tested
//! separately from actual OS observations.
#[cfg(not(target_os = "macos"))]
use dissect3d_platform::CleanupConfirmed;
use dissect3d_platform::{
    ProcessIdentity, ProcessWatcher, WorkerCommand, WorkerIdentity, WorkerProcess,
};
use std::path::Path;
use std::time::{Duration, Instant};

const ENTRY: &str = "execution_fixture::idle_tree_tests::idle_tree_member";
use super::idle_tree::{DIR_ENV, MODE_ENV};
/// Handshakes per fixture; more is an ordering error.
const HANDSHAKES_MAX: usize = 8;

/// Test-only handshakes, in the only order the fixture accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Handshake {
    IdentityRecorded,
    TreeLive,
    BeforeStop,
    RootExitedDescendantLive,
    WholeTreeConfirmed,
    ProbeStarted,
    DurableCommit,
}
const ORDER: [Handshake; 7] = [
    Handshake::IdentityRecorded,
    Handshake::TreeLive,
    Handshake::BeforeStop,
    Handshake::RootExitedDescendantLive,
    Handshake::WholeTreeConfirmed,
    Handshake::ProbeStarted,
    Handshake::DurableCommit,
];

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FixtureError {
    /// A handshake out of order or past the bound.
    Order,
    /// A bounded wait expired.
    Timeout,
    /// The identity callback refused; the gate was abandoned.
    Unrecorded,
    /// A native call failed or a member did not match its identity.
    Native,
}

pub(crate) struct IdleTree {
    pub(crate) process: WorkerProcess,
    pub(crate) dir: tempfile::TempDir,
    pub(crate) root: Option<ProcessWatcher>,
    pub(crate) child: Option<ProcessWatcher>,
    forked: bool,
    log: Vec<Handshake>,
}

impl IdleTree {
    /// Launch the root held at its start gate. Nothing runs until
    /// [`IdleTree::identity_recorded`].
    pub(crate) fn launch(nonce: [u8; 16]) -> Result<Self, FixtureError> {
        Self::launch_worker(nonce, true, |_| Ok(()))
    }

    pub(crate) fn launch_worker(
        nonce: [u8; 16],
        forked: bool,
        configure: impl FnOnce(&mut WorkerCommand) -> Result<(), dissect3d_platform::PlatformError>,
    ) -> Result<Self, FixtureError> {
        let dir = tempfile::tempdir().map_err(|_| FixtureError::Native)?;
        let mut command = member_command(dir.path(), if forked { "root" } else { "single" })?;
        configure(&mut command).map_err(|_| FixtureError::Native)?;
        command.start_gate(None).map_err(|_| FixtureError::Native)?;
        let process = WorkerProcess::launch(command, nonce).map_err(|_| FixtureError::Native)?;
        Ok(Self {
            process,
            dir,
            root: None,
            child: None,
            forked,
            log: Vec::new(),
        })
    }

    fn step(&mut self, next: Handshake) -> Result<(), FixtureError> {
        if self.log.len() >= HANDSHAKES_MAX || ORDER.get(self.log.len()) != Some(&next) {
            return Err(FixtureError::Order);
        }
        self.log.push(next);
        Ok(())
    }

    fn identity(&self) -> WorkerIdentity {
        self.process.identity()
    }

    /// Run the (T-06: Store) identity callback, then open the gate. A
    /// refused callback abandons the gate: the root exits without a child.
    pub(crate) fn identity_recorded(
        &mut self,
        record: impl FnOnce(&WorkerIdentity) -> Result<(), ()>,
    ) -> Result<(), FixtureError> {
        if record(&self.identity()).is_err() {
            self.process.abandon_start_gate();
            return Err(FixtureError::Unrecorded);
        }
        self.process
            .open_start_gate()
            .map_err(|_| FixtureError::Native)?;
        self.step(Handshake::IdentityRecorded)
    }

    /// Wait for every member, then hold a handle to each.
    pub(crate) fn tree_live(&mut self, timeout: Duration) -> Result<(), FixtureError> {
        let deadline = Instant::now() + timeout;
        let root = wait_identity(self.dir.path(), "root", deadline)?;
        if root != self.identity().process {
            return Err(FixtureError::Native);
        }
        self.root = Some(ProcessWatcher::new(&root).map_err(|_| FixtureError::Native)?);
        if self.forked {
            let child = wait_identity(self.dir.path(), "child", deadline)?;
            self.child = Some(ProcessWatcher::new(&child).map_err(|_| FixtureError::Native)?);
        }
        self.step(Handshake::TreeLive)
    }

    /// The last point before stop; then the root alone is told to exit.
    pub(crate) fn before_stop(&mut self) -> Result<(), FixtureError> {
        self.step(Handshake::BeforeStop)?;
        touch(self.dir.path(), "stop-root")
    }

    /// The root has exited while its descendant is still running.
    pub(crate) fn root_exited_descendant_live(
        &mut self,
        timeout: Duration,
    ) -> Result<(), FixtureError> {
        let root = self.root.as_ref().ok_or(FixtureError::Order)?;
        let child = self.child.as_ref().ok_or(FixtureError::Order)?;
        if !root.wait(timeout).map_err(|_| FixtureError::Native)? {
            return Err(FixtureError::Timeout);
        }
        if child
            .wait(Duration::ZERO)
            .map_err(|_| FixtureError::Native)?
        {
            return Err(FixtureError::Native);
        }
        self.step(Handshake::RootExitedDescendantLive)
    }

    /// Native whole-tree confirmation, checked against the startup handles.
    #[cfg(not(target_os = "macos"))]
    fn whole_tree_confirmed(
        &mut self,
        timeout: Duration,
    ) -> Result<CleanupConfirmed, FixtureError> {
        let confirmed = self
            .process
            .terminate_tree(Instant::now() + timeout)
            .map_err(|_| FixtureError::Native)?;
        for member in [&self.root, &self.child].into_iter().flatten() {
            if !member
                .wait(Duration::ZERO)
                .map_err(|_| FixtureError::Native)?
            {
                return Err(FixtureError::Native);
            }
        }
        self.step(Handshake::WholeTreeConfirmed)?;
        Ok(confirmed)
    }

    /// Engine-side markers T-04/T-06 emit around reclamation and commit.
    fn probe_started(&mut self) -> Result<(), FixtureError> {
        self.step(Handshake::ProbeStarted)
    }
    #[cfg(not(target_os = "macos"))]
    fn durable_commit(&mut self) -> Result<(), FixtureError> {
        self.step(Handshake::DurableCommit)
    }
}

fn member_command(dir: &Path, mode: &str) -> Result<WorkerCommand, FixtureError> {
    let exe = std::env::current_exe().map_err(|_| FixtureError::Native)?;
    let mut command = WorkerCommand::new(exe.clone());
    command.args = ["--exact", ENTRY, "--nocapture", "--test-threads=1"]
        .map(Into::into)
        .to_vec();
    command.environment = vec![
        (MODE_ENV.into(), mode.into()),
        (DIR_ENV.into(), dir.as_os_str().into()),
    ];
    #[cfg(unix)]
    {
        // Built with `cargo build -p dissect3d-platform --bins`; missing
        // fails the launch rather than skipping it.
        let guardian = exe
            .parent()
            .and_then(Path::parent)
            .ok_or(FixtureError::Native)?
            .join("dissect3d-worker-guardian");
        command.guardian = Some(guardian);
    }
    Ok(command)
}

fn touch(dir: &Path, name: &str) -> Result<(), FixtureError> {
    std::fs::write(dir.join(name), b"").map_err(|_| FixtureError::Native)
}

fn wait_identity(
    dir: &Path,
    name: &str,
    deadline: Instant,
) -> Result<ProcessIdentity, FixtureError> {
    super::idle_tree::wait_identity(dir, name, deadline).ok_or(FixtureError::Timeout)
}

/// Member entry; a no-op in a normal test run.
#[test]
fn idle_tree_member() {
    if let Some(code) =
        super::idle_tree::run_member(&["--exact", ENTRY, "--nocapture", "--test-threads=1"])
    {
        std::process::exit(code);
    }
}

pub(crate) const STEP: Duration = Duration::from_secs(10);

#[test]
fn the_held_tree_goes_through_every_handshake_in_order() {
    // Actual OS observations, no injected fault.
    let mut tree = IdleTree::launch([31; 16]).unwrap();
    // Held at the barrier: nothing is created before the identity records.
    assert_eq!(
        wait_identity(
            tree.dir.path(),
            "root",
            Instant::now() + Duration::from_millis(300)
        ),
        Err(FixtureError::Timeout)
    );
    let mut recorded = None;
    tree.identity_recorded(|identity| {
        recorded = Some(identity.clone());
        Ok(())
    })
    .unwrap();
    assert_eq!(recorded, Some(tree.identity()));
    tree.tree_live(STEP).unwrap();
    // Out of order is refused before any effect.
    assert_eq!(tree.probe_started(), Err(FixtureError::Order));
    tree.before_stop().unwrap();
    tree.root_exited_descendant_live(STEP).unwrap();
    #[cfg(not(target_os = "macos"))]
    {
        let confirmed = tree.whole_tree_confirmed(STEP).unwrap();
        assert_eq!(confirmed.identity(), &tree.identity());
        tree.probe_started().unwrap();
        tree.durable_commit().unwrap();
        assert_eq!(tree.log, ORDER);
        assert_eq!(tree.durable_commit(), Err(FixtureError::Order));
    }
    #[cfg(target_os = "macos")]
    {
        assert!(matches!(
            tree.process.terminate_tree(Instant::now() + STEP),
            Err(dissect3d_platform::CleanupFault::OwnershipLost),
        ));
        assert_eq!(tree.log, ORDER[..4]);
    }
}

#[test]
fn an_unrecorded_identity_abandons_the_barrier_without_a_child() {
    // Injected fault: the identity callback refuses.
    let mut tree = IdleTree::launch([32; 16]).unwrap();
    assert_eq!(
        tree.identity_recorded(|_| Err(())),
        Err(FixtureError::Unrecorded)
    );
    let deadline = Instant::now() + STEP;
    while !tree.dir.path().join("refused").exists() {
        assert!(Instant::now() < deadline, "root never saw the closed gate");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!tree.dir.path().join("root.id").exists());
    assert!(!tree.dir.path().join("child.id").exists());
    assert!(tree.log.is_empty());
    tree.process.terminate_tree(Instant::now() + STEP).unwrap();
}

#[test]
fn a_stalled_handshake_ends_at_its_bound() {
    let mut tree = IdleTree::launch([33; 16]).unwrap();
    // Never opened: the tree cannot become live; the wait is bounded.
    let started = Instant::now();
    assert_eq!(
        tree.tree_live(Duration::from_millis(300)),
        Err(FixtureError::Timeout)
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(tree.before_stop(), Err(FixtureError::Order));
    tree.process.terminate_tree(Instant::now() + STEP).unwrap();
}
