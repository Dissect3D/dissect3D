//! Test-only native witness controls for FEAT-06a S-17 (feature
//! `native-test-hooks`; absent from ordinary builds).
//!
//! [`NativeWitness`] is a file side channel in a private directory named by
//! `DISSECT3D_NATIVE_WITNESS_DIR`. The witness CLI and its `Esc` reader write
//! boundary markers there and wait for driver releases, so the driver can
//! fence ordinary native dequeue and arming independently of the CLI's own
//! stdout and stderr. Every wait is bounded and gives up at its deadline.
//!
//! The `driver` module owns the native terminal operations the
//! `polling_native_driver` example needs: a dedicated Windows Console or a
//! Unix controlling PTY, one injected bare `Esc`, a nondestructive pending
//! witness, and the native input mode.

use crate::console::Control;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
#[path = "native_witness/unix.rs"]
pub mod driver;
#[cfg(windows)]
#[path = "native_witness/windows.rs"]
pub mod driver;

/// Names the private witness directory of one witness CLI run.
pub const WITNESS_DIR_ENV: &str = "DISSECT3D_NATIVE_WITNESS_DIR";
/// Marker: the foreground CLI validated and saved its acceptance receipt.
pub const RECEIPT: &str = "receipt";
/// Marker: the foreground CLI entered ordinary accepted observation.
pub const OBSERVATION_STARTED: &str = "observation-started";
/// Marker: the armed foreground observer validated a real job read.
pub const OBSERVATION_READ: &str = "observation-read";
/// Marker: the reader is holding ordinary native dequeue.
pub const DEQUEUE_FENCED: &str = "dequeue-fenced";
/// Marker: the reader received an arming request and holds it.
pub const ARM_FENCED: &str = "arm-fenced";
/// Marker: arming finished; the body is `discarded=N` or `failed`.
pub const ARMED: &str = "armed";
/// Marker prefix: the reader delivered its Nth bare `Esc` (`esc-1`, ...).
pub const ESC_DELIVERED: &str = "esc-";
/// Release: ordinary native dequeue may proceed.
pub const RELEASE_DEQUEUE: &str = "release-dequeue";
/// Release: a held arming request may proceed.
pub const RELEASE_ARMING: &str = "release-arming";
/// Bound on every fence; a crashed driver never wedges the witness CLI.
pub const FENCE_DEADLINE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(5);
const MARKER_LIMIT: u64 = 4096;

/// One witness directory.
#[derive(Clone, Debug)]
pub struct NativeWitness {
    dir: PathBuf,
}

impl NativeWitness {
    /// The witness named by [`WITNESS_DIR_ENV`], if it is an absolute directory.
    pub fn from_env() -> Option<Self> {
        let dir = PathBuf::from(std::env::var_os(WITNESS_DIR_ENV)?);
        (dir.is_absolute() && dir.is_dir()).then_some(Self { dir })
    }

    /// A witness directory chosen by the driver.
    pub fn at(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    /// Publish `name` with `body`; the file appears complete or not at all.
    pub fn mark(&self, name: &str, body: &str) {
        let pending = self.dir.join(format!(".{name}.pending"));
        if std::fs::write(&pending, body).is_ok() {
            let _ = std::fs::rename(&pending, self.dir.join(name));
        }
    }

    /// The body of a published marker or release.
    pub fn read(&self, name: &str) -> Option<String> {
        let path = self.dir.join(name);
        use std::io::Read;
        let mut body = String::new();
        std::fs::File::open(path)
            .ok()?
            .take(MARKER_LIMIT + 1)
            .read_to_string(&mut body)
            .ok()?;
        (body.len() as u64 <= MARKER_LIMIT).then_some(body)
    }

    /// Whether `name` has been published.
    pub fn exists(&self, name: &str) -> bool {
        self.dir.join(name).is_file()
    }

    /// Wait until `name` is published, `stop` returns true or the fence
    /// deadline passes. Returns whether `name` was published.
    pub fn wait_for(&self, name: &str, mut stop: impl FnMut(Duration) -> bool) -> bool {
        let deadline = Instant::now() + FENCE_DEADLINE;
        while Instant::now() < deadline {
            if self.exists(name) {
                return true;
            }
            // `stop` waits up to `POLL` on its own cancellation source.
            if stop(POLL) {
                return false;
            }
        }
        self.exists(name)
    }
}

/// Reader-side witness hooks: hold ordinary dequeue and arming until the
/// driver releases them, and publish arming and delivery markers.
#[derive(Default)]
pub(crate) struct ReaderWitness {
    witness: Option<NativeWitness>,
    fenced: bool,
    delivered: usize,
}

impl ReaderWitness {
    pub(crate) fn from_env() -> Self {
        Self {
            witness: NativeWitness::from_env(),
            ..Self::default()
        }
    }

    fn hold(&mut self, release: &str, control: &mut impl FnMut(Duration) -> Control) -> Control {
        let Some(witness) = &self.witness else {
            return Control::Idle;
        };
        let deadline = Instant::now() + FENCE_DEADLINE;
        while !witness.exists(release) && Instant::now() < deadline {
            match control(POLL) {
                Control::Idle => {}
                other => return other,
            }
        }
        Control::Idle
    }

    pub(crate) fn hold_dequeue(&mut self, mut control: impl FnMut(Duration) -> Control) -> Control {
        if let Some(witness) = &self.witness
            && !self.fenced
            && !witness.exists(RELEASE_DEQUEUE)
        {
            self.fenced = true;
            witness.mark(DEQUEUE_FENCED, "");
        }
        self.hold(RELEASE_DEQUEUE, &mut control)
    }

    pub(crate) fn hold_arming(&mut self, mut control: impl FnMut(Duration) -> Control) -> bool {
        if let Some(witness) = &self.witness {
            witness.mark(ARM_FENCED, "");
        }
        self.hold(RELEASE_ARMING, &mut control) != Control::Stop
    }

    pub(crate) fn armed(&mut self, discarded: Option<usize>) {
        if let Some(witness) = &self.witness {
            let body = discarded.map_or_else(|| "failed".to_owned(), |n| format!("discarded={n}"));
            witness.mark(ARMED, &body);
        }
    }

    pub(crate) fn delivered(&mut self) {
        if let Some(witness) = &self.witness {
            self.delivered += 1;
            witness.mark(&format!("{ESC_DELIVERED}{}", self.delivered), "");
        }
    }
}
