//! FEAT-07b T-02: a separately contained CPU root and child held at a launch
//! barrier, for the future standalone idle allocation. The engine owns the
//! native tree through `WorkerProcess`; the fixture only adds bounded,
//! test-only handshakes. It never becomes idle or live in the engine until
//! T-06 wires the T-03 Store transaction and launch-identity callback; until
//! then the identity callback here is a test closure.
//!
//! Members are watched through handles opened at fixture startup: on Windows
//! independent process handles, on Unix a pid checked against its recorded
//! start identity. Injected faults (a failing identity callback) are tested
//! separately from actual OS observations.
use dissect3d_platform::{
    CleanupConfirmed, ProcessIdentity, ProcessWatcher, WorkerCommand, WorkerIdentity, WorkerProcess,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ENTRY: &str = "execution_fixture::idle_tree_tests::idle_tree_member";
const MODE_ENV: &str = "D3D_IDLE_TREE";
const DIR_ENV: &str = "D3D_IDLE_TREE_DIR";
/// Any member outlives no test by more than this, even if leaked.
const MEMBER_LIFETIME: Duration = Duration::from_secs(30);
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
enum FixtureError {
    /// A handshake out of order or past the bound.
    Order,
    /// A bounded wait expired.
    Timeout,
    /// The identity callback refused; the gate was abandoned.
    Unrecorded,
    /// A native call failed or a member did not match its identity.
    Native,
}

struct IdleTree {
    process: WorkerProcess,
    dir: tempfile::TempDir,
    root: Option<ProcessWatcher>,
    child: Option<ProcessWatcher>,
    log: Vec<Handshake>,
}

impl IdleTree {
    /// Launch the root held at its start gate. Nothing runs until
    /// [`IdleTree::identity_recorded`].
    fn launch(nonce: [u8; 16]) -> Result<Self, FixtureError> {
        let dir = tempfile::tempdir().map_err(|_| FixtureError::Native)?;
        let mut command = member_command(dir.path(), "root")?;
        command.start_gate(None).map_err(|_| FixtureError::Native)?;
        let process = WorkerProcess::launch(command, nonce).map_err(|_| FixtureError::Native)?;
        Ok(Self {
            process,
            dir,
            root: None,
            child: None,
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
    fn identity_recorded(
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

    /// Wait for both members, then hold a handle to each.
    fn tree_live(&mut self, timeout: Duration) -> Result<(), FixtureError> {
        let deadline = Instant::now() + timeout;
        let root = wait_identity(self.dir.path(), "root", deadline)?;
        let child = wait_identity(self.dir.path(), "child", deadline)?;
        if root != self.identity().process {
            return Err(FixtureError::Native);
        }
        self.root = Some(ProcessWatcher::new(&root).map_err(|_| FixtureError::Native)?);
        self.child = Some(ProcessWatcher::new(&child).map_err(|_| FixtureError::Native)?);
        self.step(Handshake::TreeLive)
    }

    /// The last point before stop; then the root alone is told to exit.
    fn before_stop(&mut self) -> Result<(), FixtureError> {
        self.step(Handshake::BeforeStop)?;
        touch(self.dir.path(), "stop-root")
    }

    /// The root has exited while its descendant is still running.
    fn root_exited_descendant_live(&mut self, timeout: Duration) -> Result<(), FixtureError> {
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
    loop {
        if let Ok(text) = std::fs::read_to_string(dir.join(format!("{name}.id"))) {
            let (pid, marker) = text.split_once(' ').ok_or(FixtureError::Native)?;
            return Ok(ProcessIdentity {
                pid: pid.parse().map_err(|_| FixtureError::Native)?,
                start_marker: marker.to_owned(),
            });
        }
        if Instant::now() >= deadline {
            return Err(FixtureError::Timeout);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Member entry; a no-op in a normal test run.
#[test]
fn idle_tree_member() {
    let Ok(mode) = std::env::var(MODE_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var_os(DIR_ENV).unwrap());
    let record = |name: &str| {
        let id = dissect3d_platform::current_process_identity().unwrap();
        let temporary = dir.join(format!("{name}.tmp"));
        std::fs::write(&temporary, format!("{} {}", id.pid, id.start_marker)).unwrap();
        std::fs::rename(temporary, dir.join(format!("{name}.id"))).unwrap();
    };
    let started = Instant::now();
    if mode == "child" {
        assert!(std::env::var_os(dissect3d_platform::WORKER_GATE_ENV).is_none());
        record("child");
        while started.elapsed() < MEMBER_LIFETIME {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::process::exit(0);
    }
    // Root: nothing (no child, no identity file) before the gate opens.
    if !matches!(dissect3d_platform::worker_wait_start_gate(), Ok(Some(_))) {
        std::fs::write(dir.join("refused"), b"").unwrap();
        std::process::exit(0);
    }
    record("root");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", ENTRY, "--nocapture", "--test-threads=1"])
        .env(MODE_ENV, "child")
        .env_remove(dissect3d_platform::WORKER_GATE_ENV)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // The descendant is never waited for: it must outlive the root.
    drop(child.spawn().unwrap());
    while !dir.join("stop-root").exists() && started.elapsed() < MEMBER_LIFETIME {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::process::exit(0);
}

const STEP: Duration = Duration::from_secs(10);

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
    let confirmed = tree.whole_tree_confirmed(STEP).unwrap();
    assert_eq!(confirmed.identity(), &tree.identity());
    tree.probe_started().unwrap();
    tree.durable_commit().unwrap();
    assert_eq!(tree.log, ORDER);
    assert_eq!(tree.durable_commit(), Err(FixtureError::Order));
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
