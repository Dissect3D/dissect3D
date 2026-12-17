//! Native foreground polling test driver (feature `native-test-hooks`).
//! Usage: `polling_native_driver EMPTY_ABSOLUTE_ROOT`.
//!
//! It prepares an isolated `execution_test_host` (with the accepted HTTP
//! trace and the receipt and worker fences), enrolls two CLI profiles,
//! exports `provider/fixture.json`, and runs the witness CLI's foreground
//! `run` on a terminal it owns: a dedicated Windows Console or a Unix
//! controlling PTY. Requests and acknowledgments are newline-delimited JSON
//! on the driver's own stdin and stdout; the CLI's stdout and stderr and the
//! host trace are collected separately. Sequence numbers are assigned when
//! the driver performs or observes a boundary event. Control EOF releases
//! every fence and reaps the CLI and host within the protected cleanup bound.
//!
//! Binaries: `DISSECT3D_TEST_S17_WITNESS_CLI` (a `native-test-hooks` CLI),
//! `DISSECT3D_TEST_EXECUTION_HOST`, `DISSECT3D_TEST_EXECUTION_TOOL`,
//! `DISSECT3D_TEST_EXECUTION_WORKER` and, on Unix, `DISSECT3D_TEST_GUARDIAN`.

use dissect3d_platform::native_witness::{self, NativeWitness, driver::Terminal};
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::VecDeque;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const TETRAHEDRON: &[u8] =
    b"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1 3 2\nf 1 2 4\nf 1 4 3\nf 2 3 4\n";
/// Each acknowledgment must arrive inside the protected 12-second step.
const STEP_WAIT: Duration = Duration::from_secs(9);
const CONTROL_IDLE: Duration = Duration::from_secs(12);
/// All gate witnesses precede the host's earliest 30-second gate timeout.
const WITNESS_WAIT: Duration = Duration::from_secs(27);
/// Cleanup after control EOF stays inside the protected 8-second bound.
const CLEANUP_WAIT: Duration = Duration::from_secs(7);
const CLI_EXIT_WAIT: Duration = Duration::from_secs(2);
const CLI_OUTPUT_WAIT: Duration = Duration::from_millis(500);
const HOST_EXIT_WAIT: Duration = Duration::from_secs(1);
/// Windows termination is asynchronous. Leave time to observe the actual exit.
const FORCED_REAP_WAIT: Duration = Duration::from_millis(500);
const LINE_LIMIT: usize = 4096;
const OUTPUT_LIMIT: u64 = 262_144;
const TRACE_LIMIT: usize = 16_384;
const SETUP_JSON_LIMIT: usize = 32_768;
const MUTATION_TRACE: &str = "native-witness-mutations.json";
const POLL: Duration = Duration::from_millis(5);
const RECEIPT_GATE: &str = "native-witness-receipt.release";
const RECEIPT_HELD: &str = "native-witness-receipt.held";
const WORKER_GATE: &str = "native-witness-worker.release";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [root] = args.as_slice() else {
        eprintln!("usage: polling_native_driver EMPTY_ABSOLUTE_ROOT");
        return ExitCode::from(2);
    };
    let root = PathBuf::from(root);
    let empty = std::fs::read_dir(&root).is_ok_and(|mut entries| entries.next().is_none());
    if !root.is_absolute() || !empty {
        eprintln!("polling_native_driver requires an empty absolute root");
        return ExitCode::from(2);
    }
    let start_deadline = Instant::now() + STEP_WAIT;
    native_witness::driver::isolate_control_streams();
    let (steps, input) = mpsc::sync_channel(1);
    let input_closed = Arc::new(AtomicBool::new(false));
    let reader_closed = Arc::clone(&input_closed);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut lines = stdin.lock();
        loop {
            let mut line = String::new();
            match (&mut lines)
                .take(LINE_LIMIT as u64 + 1)
                .read_line(&mut line)
            {
                Ok(1..=LINE_LIMIT) => {}
                _ => break,
            }
            let Ok(StepRequest { step }) = serde_json::from_str(&line) else {
                break;
            };
            if steps.try_send(step).is_err() {
                break;
            }
        }
        reader_closed.store(true, Ordering::Relaxed);
    });
    let mut driver = match Driver::setup(&root, input_closed, start_deadline) {
        Ok(driver) => driver,
        Err(message) => {
            eprintln!("polling_native_driver setup failed: {message}");
            return ExitCode::FAILURE;
        }
    };
    let (replies, output) = mpsc::sync_channel::<String>(1);
    let (written, acknowledgment) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut stdout = std::io::stdout().lock();
        for reply in output {
            let ok = writeln!(stdout, "{reply}")
                .and_then(|()| stdout.flush())
                .is_ok();
            if written.send(ok).is_err() || !ok {
                break;
            }
        }
    });
    let mut failed = false;
    while let Ok(step) = input.recv_timeout(CONTROL_IDLE) {
        if driver.input_closed.load(Ordering::Relaxed) {
            break;
        }
        let reply = driver.step(step).and_then(|reply| {
            (reply.len() < OUTPUT_LIMIT as usize)
                .then_some(reply)
                .ok_or_else(|| "driver reply exceeds the byte limit".to_owned())
        });
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                failed = true;
                serde_json::json!({ "step": step, "error": error }).to_string()
            }
        };
        if replies.try_send(reply).is_err()
            || acknowledgment.recv_timeout(Duration::from_millis(500)) != Ok(true)
            || failed
        {
            failed = true;
            break;
        }
    }
    if driver.cleanup() && !failed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

struct Binaries {
    cli: PathBuf,
    host: PathBuf,
    tool: PathBuf,
    worker: PathBuf,
    guardian: Option<PathBuf>,
}

impl Binaries {
    fn from_env() -> Result<Self, String> {
        let get = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute() && path.is_file())
                .ok_or_else(|| format!("{name} must name an absolute executable"))
        };
        Ok(Self {
            cli: get("DISSECT3D_TEST_S17_WITNESS_CLI")?,
            host: get("DISSECT3D_TEST_EXECUTION_HOST")?,
            tool: get("DISSECT3D_TEST_EXECUTION_TOOL")?,
            worker: get("DISSECT3D_TEST_EXECUTION_WORKER")?,
            guardian: if cfg!(unix) {
                Some(get("DISSECT3D_TEST_GUARDIAN")?)
            } else {
                None
            },
        })
    }
}

struct Running {
    child: Child,
    stdout: JoinHandle<Option<Vec<u8>>>,
    stderr: JoinHandle<Option<Vec<u8>>>,
}

struct Driver {
    input_closed: Arc<AtomicBool>,
    step_deadline: Instant,
    witness_deadline: Instant,
    bins: Binaries,
    root: PathBuf,
    data: PathBuf,
    config_a: PathBuf,
    config_b: PathBuf,
    witness: NativeWitness,
    terminal: Terminal,
    host: Option<Child>,
    cli: Option<Running>,
    cli_result: Option<(i32, Vec<u8>, Vec<u8>)>,
    support_ref: String,
    runtime_ref: String,
    sequence: u64,
    /// Sequence numbers of injected `Esc` input not yet accounted for.
    injected: VecDeque<u64>,
    /// Injection sequences of `Esc` input the CLI delivered, in order.
    delivered: Vec<u64>,
    delivered_markers: usize,
    mode_before: String,
    queued_sequence: Option<u64>,
    armed_sequence: Option<u64>,
    watched: bool,
    job_id: Option<String>,
    worker_released: bool,
}

impl Driver {
    fn setup(
        root: &Path,
        input_closed: Arc<AtomicBool>,
        start_deadline: Instant,
    ) -> Result<Self, String> {
        let bins = Binaries::from_env()?;
        let terminal = Terminal::open().map_err(|e| format!("terminal: {e}"))?;
        let data = root.join("host-data");
        let witness_dir = root.join("witness");
        std::fs::create_dir(&witness_dir).map_err(|e| format!("witness dir: {e}"))?;
        std::fs::write(root.join("tetra.obj"), TETRAHEDRON).map_err(|e| format!("mesh: {e}"))?;
        let mut prepare = Command::new(&bins.tool);
        prepare.args(["prepare", "--data-root"]).arg(&data);
        prepare.arg("--worker").arg(&bins.worker);
        if let Some(guardian) = &bins.guardian {
            prepare.arg("--guardian").arg(guardian);
        }
        run_bounded(
            &mut prepare,
            start_deadline,
            Some(&input_closed),
            "execution_fixture_tool prepare",
        )?;
        let owned = OwnedRoot::open(&data, RootPurpose::EngineData)
            .map_err(|_| "prepared data root is not owner-checked".to_owned())?;
        let script = RelativePath::parse("polling-contract.json").map_err(|_| "path")?;
        owned
            .write_atomic(&script, b"{}")
            .map_err(|_| "could not write the pass-mode HTTP trace script".to_owned())?;
        let mut host = Command::new(&bins.host);
        host.arg("--data-root").arg(&data);
        host.args(["--polling-contract", "--native-witness-gates"]);
        host.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let witness_deadline = Instant::now() + WITNESS_WAIT;
        let host = host.spawn().map_err(|e| format!("host: {e}"))?;
        let mut driver = Self {
            input_closed,
            step_deadline: start_deadline,
            witness_deadline,
            bins,
            root: root.to_path_buf(),
            data,
            config_a: root.join("cli-a.json"),
            config_b: root.join("cli-b.json"),
            witness: NativeWitness::at(&witness_dir),
            terminal,
            host: Some(host),
            cli: None,
            cli_result: None,
            support_ref: String::new(),
            runtime_ref: String::new(),
            sequence: 0,
            injected: VecDeque::new(),
            delivered: Vec::new(),
            delivered_markers: 0,
            mode_before: String::new(),
            queued_sequence: None,
            armed_sequence: None,
            watched: false,
            job_id: None,
            worker_released: false,
        };
        if let Err(message) = driver.finish_setup() {
            driver.cleanup();
            return Err(message);
        }
        Ok(driver)
    }

    /// Enroll both profiles and export the provider fixture for the test.
    fn finish_setup(&mut self) -> Result<(), String> {
        self.wait_endpoint()?;
        for config in [&self.config_a, &self.config_b] {
            self.enroll(config)?;
        }
        let fixture = self.root.join("provider").join("fixture.json");
        let mut export = Command::new(&self.bins.tool);
        export
            .arg("write-provider-fixture")
            .arg("--data-root")
            .arg(&self.data);
        export.arg("--config-a").arg(&self.config_a);
        export.arg("--config-b").arg(&self.config_b);
        export.arg("--cli").arg(&self.bins.cli);
        export.arg("--output").arg(&fixture);
        run_bounded(
            &mut export,
            self.step_deadline,
            Some(&self.input_closed),
            "write-provider-fixture",
        )?;
        let ProviderRefs {
            support_ref,
            runtime_ref,
        } = read_json(&fixture, SETUP_JSON_LIMIT)?;
        self.support_ref = support_ref;
        self.runtime_ref = runtime_ref;
        Ok(())
    }

    fn wait_endpoint(&mut self) -> Result<(), String> {
        let endpoint = self.data.join("run").join("endpoint.json");
        while Instant::now() < self.step_deadline && !self.input_closed.load(Ordering::Relaxed) {
            if let Some(host) = &mut self.host
                && let Ok(Some(status)) = host.try_wait()
            {
                return Err(format!("host exited early: {status}"));
            }
            if read_json::<Endpoint>(&endpoint, SETUP_JSON_LIMIT)
                .is_ok_and(|p| !p.instance_id.is_empty() && p.base_url.starts_with("https://"))
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Err("host did not publish its endpoint".to_owned())
    }

    fn cli_command(&self, config: &Path) -> Command {
        let mut command = Command::new(&self.bins.cli);
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("DISSECT3D_") {
                command.env_remove(name);
            }
        }
        command.env("DISSECT3D_CONFIG_FILE", config);
        command
    }

    fn enroll(&self, config: &Path) -> Result<(), String> {
        let data = self.data.to_string_lossy().into_owned();
        for args in [
            vec!["config", "set", "connection.data_root", data.as_str()],
            vec!["auth", "setup", "--execution-access"],
        ] {
            let mut command = self.cli_command(config);
            command.args(&args);
            run_bounded(
                &mut command,
                self.step_deadline,
                Some(&self.input_closed),
                "CLI enrollment",
            )?;
        }
        Ok(())
    }

    fn next_sequence(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }

    fn release_gate(&self, name: &str) -> Result<(), String> {
        let owned = OwnedRoot::open(&self.data, RootPurpose::EngineData)
            .map_err(|_| "data root unavailable".to_owned())?;
        let gate = RelativePath::parse(name).map_err(|_| "gate path")?;
        owned
            .write_atomic(&gate, b"release\n")
            .map_err(|_| format!("could not release {name}"))
    }

    fn wait_until(&mut self, mut ready: impl FnMut(&mut Self) -> bool) -> bool {
        while Instant::now() < self.step_deadline && !self.input_closed.load(Ordering::Relaxed) {
            if ready(self) {
                return true;
            }
            std::thread::sleep(POLL);
        }
        false
    }

    fn cli_alive(&mut self) -> bool {
        self.reap_cli();
        self.cli.is_some()
    }

    /// Collect the CLI's exit and streams once it has exited.
    fn reap_cli(&mut self) {
        let exited = self
            .cli
            .as_mut()
            .is_some_and(|running| matches!(running.child.try_wait(), Ok(Some(_))));
        if exited && let Some(running) = self.cli.take() {
            self.finish_cli(running, self.step_deadline);
        }
    }

    fn finish_cli(&mut self, mut running: Running, deadline: Instant) -> bool {
        let Some(code) = running
            .child
            .try_wait()
            .ok()
            .flatten()
            .and_then(|exit| exit.code())
        else {
            return false;
        };
        let Some(stdout) = join_until(running.stdout, deadline).flatten() else {
            return false;
        };
        let Some(stderr) = join_until(running.stderr, deadline).flatten() else {
            return false;
        };
        self.cli_result = Some((code, stdout, stderr));
        true
    }

    /// Match newly delivered `Esc` markers to the oldest pending injection.
    fn account_deliveries(&mut self) -> Result<(), String> {
        while self.witness.exists(&format!(
            "{}{}",
            native_witness::ESC_DELIVERED,
            self.delivered_markers + 1
        )) {
            self.delivered_markers += 1;
            let sequence = self
                .injected
                .pop_front()
                .ok_or("unexpected native Esc delivery")?;
            self.delivered.push(sequence);
        }
        Ok(())
    }

    fn step(&mut self, step: Step) -> Result<String, String> {
        let now = Instant::now();
        if now >= self.witness_deadline {
            return Err("native witness gate deadline elapsed".to_owned());
        }
        if step != Step::Start {
            self.step_deadline = (now + STEP_WAIT).min(self.witness_deadline);
        }
        match step {
            Step::Start => self.start(),
            Step::EnqueueOldEscape => self.enqueue_old_escape(),
            Step::ReleaseReceipt => self.release_receipt(),
            Step::ReleaseDequeueOrArming => self.release_dequeue_or_arming(),
            Step::WatchAfterDisposition => self.watch_after_disposition(),
            Step::EnqueueFreshEscape => self.enqueue_fresh_escape(),
            Step::ReleaseWorker => self.release_worker(),
            Step::CliOutcome => self.cli_outcome(),
        }
    }

    fn start(&mut self) -> Result<String, String> {
        if self.cli.is_some() || self.cli_result.is_some() {
            return Err("already started".to_owned());
        }
        let pending = self
            .terminal
            .pending()
            .map_err(|e| format!("witness: {e}"))?;
        let mut command = self.cli_command(&self.config_a.clone());
        command.env(native_witness::WITNESS_DIR_ENV, self.witness_dir());
        let mesh = format!("mesh={}", self.root.join("tetra.obj").display());
        command.args(["--json", "run", "--model", &self.support_ref]);
        command.args(["--runtime", &self.runtime_ref, "--variant", "fixture"]);
        command.args([
            "--task",
            "dissect3d.test.mesh-copy",
            "--task-version",
            "1.0",
        ]);
        command.args(["--input", &mesh]);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        command.stdin(
            self.terminal
                .child_stdin()
                .map_err(|e| format!("stdin: {e}"))?,
        );
        #[cfg(unix)]
        self.terminal
            .attach_child(&mut command)
            .map_err(|e| format!("pty: {e}"))?;
        self.mode_before = self.terminal.mode().map_err(|e| format!("mode: {e}"))?;
        let mut child = command.spawn().map_err(|e| format!("CLI: {e}"))?;
        let stdout = collect_output(child.stdout.take());
        let stderr = collect_output(child.stderr.take());
        self.cli = Some(Running {
            child,
            stdout,
            stderr,
        });
        // The host emits this marker only after the real submission commits.
        let ready = self.wait_until(|driver| {
            driver.witness.exists(native_witness::DEQUEUE_FENCED)
                && driver.data.join(RECEIPT_HELD).is_file()
        });
        if !ready {
            return Err("CLI did not reach the held receipt with dequeue fenced".to_owned());
        }
        let backend = if cfg!(windows) {
            "win32_console"
        } else {
            "controlling_pty"
        };
        Ok(format!(
            "{{\"step\":\"start\",\"backend\":\"{backend}\",\"own_foreground_terminal\":true,\
             \"receipt_held\":{},\"ordinary_dequeue_fenced\":{},\"queue_empty\":{},\
             \"terminal_mode_before\":{}}}",
            !self.witness.exists(native_witness::RECEIPT),
            !self.witness.exists(native_witness::RELEASE_DEQUEUE),
            pending.count == 0,
            quote(&self.mode_before)
        ))
    }

    fn witness_dir(&self) -> PathBuf {
        self.root.join("witness")
    }

    fn witness_reply(&self, step: &str, sequence: u64, extra: &str) -> Result<String, String> {
        let pending = self
            .terminal
            .pending()
            .map_err(|e| format!("witness: {e}"))?;
        let witness = if cfg!(windows) {
            "PeekConsoleInputW"
        } else {
            "slave_readable"
        };
        let key = if pending.bare_escape {
            "bare_escape"
        } else {
            "other"
        };
        Ok(format!(
            "{{\"step\":{},\"sequence\":{sequence},\"witness\":\"{witness}\",\
             \"pending_count\":{},\"key\":\"{key}\"{extra}}}",
            quote(step),
            pending.count
        ))
    }

    fn enqueue_old_escape(&mut self) -> Result<String, String> {
        if self.queued_sequence.is_some() || !self.cli_alive() {
            return Err("old Esc needs a running CLI before receipt".to_owned());
        }
        self.terminal
            .inject_escape()
            .map_err(|e| format!("inject: {e}"))?;
        let sequence = self.next_sequence();
        self.injected.push_back(sequence);
        self.queued_sequence = Some(sequence);
        // A PTY hands master writes to the slave's line discipline
        // asynchronously; wait (bounded) until the slave reports the input.
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline
            && self
                .terminal
                .pending()
                .is_ok_and(|pending| pending.count == 0)
        {
            std::thread::sleep(POLL);
        }
        self.witness_reply("enqueue_old_escape", sequence, "")
    }

    fn release_receipt(&mut self) -> Result<String, String> {
        self.release_gate(RECEIPT_GATE)?;
        if !self.wait_until(|driver| driver.witness.exists(native_witness::RECEIPT)) {
            return Err("CLI did not validate the released receipt".to_owned());
        }
        let sequence = self.next_sequence();
        let receipt = self
            .witness
            .read(native_witness::RECEIPT)
            .unwrap_or_default();
        self.job_id = Some(receipt.trim().to_owned());
        // Wait for observation to begin or for the reader to pause before arming.
        if !self.wait_until(|driver| {
            driver.witness.exists(native_witness::OBSERVATION_STARTED)
                || driver.witness.exists(native_witness::ARM_FENCED)
        }) {
            return Err("CLI reached neither observation nor its arming fence".to_owned());
        }
        let extra = format!(
            ",\"validated\":true,\"ordinary_dequeue_fenced\":{},\"worker_held\":{},\
             \"observation_started\":{},\"arming_fenced\":{},\"job_id\":{}",
            !self.witness.exists(native_witness::RELEASE_DEQUEUE),
            !self.worker_released,
            self.witness.exists(native_witness::OBSERVATION_STARTED),
            self.witness.exists(native_witness::ARM_FENCED),
            quote(receipt.trim())
        );
        self.witness_reply("release_receipt", sequence, &extra)
    }

    fn release_dequeue_or_arming(&mut self) -> Result<String, String> {
        let queued = self.queued_sequence.ok_or("no old Esc was injected")?;
        let (disposition, sequence, from_old) = if self.witness.exists(native_witness::ARM_FENCED) {
            self.witness
                .mark(native_witness::RELEASE_ARMING, "release\n");
            if !self.wait_until(|driver| driver.witness.exists(native_witness::ARMED)) {
                return Err("arming did not complete".to_owned());
            }
            let sequence = self.next_sequence();
            self.armed_sequence = Some(sequence);
            let body = self.witness.read(native_witness::ARMED).unwrap_or_default();
            let discarded = body
                .trim()
                .strip_prefix("discarded=")
                .and_then(|count| count.parse::<usize>().ok());
            if discarded != Some(1) || self.injected.pop_front() != Some(queued) {
                return self.disposition(queued, "arming_failed", sequence, false);
            }
            ("arming_discarded", sequence, false)
        } else {
            self.witness
                .mark(native_witness::RELEASE_DEQUEUE, "release\n");
            let first = format!("{}1", native_witness::ESC_DELIVERED);
            if !self.wait_until(|driver| driver.witness.exists(&first)) {
                return Err("ordinary dequeue delivered no Esc".to_owned());
            }
            let sequence = self.next_sequence();
            self.account_deliveries()?;
            self.wait_until(|driver| !driver.cli_alive());
            let from_old = !self.cli_alive() && self.delivered.first() == Some(&queued);
            ("ordinary_dequeue_processed", sequence, from_old)
        };
        self.disposition(queued, disposition, sequence, from_old)
    }

    fn disposition(
        &mut self,
        queued: u64,
        disposition: &str,
        sequence: u64,
        from_old: bool,
    ) -> Result<String, String> {
        let pending = self
            .terminal
            .pending()
            .map_err(|e| format!("witness: {e}"))?;
        Ok(format!(
            "{{\"step\":\"release_dequeue_or_arming\",\"sequence\":{sequence},\
             \"old_input_sequence\":{queued},\"disposition\":\"{disposition}\",\
             \"outcome_from_old_input\":{from_old},\"queue_empty\":{}}}",
            pending.count == 0
        ))
    }

    fn watch_after_disposition(&mut self) -> Result<String, String> {
        let armed = self.armed_sequence.ok_or("not armed")?;
        let watched = self.wait_until(|driver| {
            observer_read_after_arm(
                driver.job_id.as_deref(),
                driver
                    .witness
                    .read(native_witness::OBSERVATION_STARTED)
                    .as_deref(),
                driver
                    .witness
                    .read(native_witness::OBSERVATION_READ)
                    .as_deref(),
            )
        });
        if !watched {
            return Err("the armed CLI did not validate a read for the accepted job".to_owned());
        }
        self.watched = true;
        let sequence = self.next_sequence();
        let alive = self.cli_alive();
        Ok(format!(
            "{{\"step\":\"watch_after_disposition\",\"sequence\":{sequence},\
             \"armed_sequence\":{armed},\"still_observing\":{alive},\"worker_held\":{},\
             \"job_id\":{}}}",
            !self.worker_released,
            quote(self.job_id.as_deref().unwrap_or_default())
        ))
    }

    fn enqueue_fresh_escape(&mut self) -> Result<String, String> {
        if !self.watched
            || self.witness.exists(native_witness::RELEASE_DEQUEUE)
            || !self.cli_alive()
        {
            return Err("fresh Esc needs a running CLI at its armed dequeue fence".to_owned());
        }
        self.witness
            .mark(native_witness::RELEASE_DEQUEUE, "release\n");
        self.terminal
            .inject_escape()
            .map_err(|e| format!("inject: {e}"))?;
        let sequence = self.next_sequence();
        self.injected.push_back(sequence);
        Ok(format!(
            "{{\"step\":\"enqueue_fresh_escape\",\"sequence\":{sequence},\"injected\":true}}"
        ))
    }

    fn release_worker(&mut self) -> Result<String, String> {
        if !self.watched || self.worker_released || !self.cli_alive() {
            return Err("worker release needs the live post-arm observer".to_owned());
        }
        self.release_gate(WORKER_GATE)?;
        self.worker_released = true;
        let sequence = self.next_sequence();
        Ok(format!(
            "{{\"step\":\"release_worker\",\"sequence\":{sequence},\"released\":true}}"
        ))
    }

    fn cli_outcome(&mut self) -> Result<String, String> {
        if !self.wait_until(|driver| !driver.cli_alive()) {
            return Err("CLI did not exit".to_owned());
        }
        self.account_deliveries()?;
        let (code, stdout, stderr) = self.cli_result.clone().ok_or("CLI result unavailable")?;
        let mode_after = self.terminal.mode().map_err(|e| format!("mode: {e}"))?;
        let mutations: Vec<Mutation> = read_json(&self.data.join(MUTATION_TRACE), TRACE_LIMIT)?;
        let input = self
            .delivered
            .last()
            .map_or_else(|| "null".to_owned(), u64::to_string);
        let sequence = self.next_sequence();
        Ok(format!(
            "{{\"step\":\"cli_outcome\",\"sequence\":{sequence},\"exit\":{code},\
             \"stdout\":{},\"stderr\":{},\"terminal_mode_after\":{},\
             \"observer_mutations\":{},\"input_sequence\":{input}}}",
            quote(&String::from_utf8_lossy(&stdout)),
            quote(&String::from_utf8_lossy(&stderr)),
            quote(&mode_after),
            serde_json::to_string(&mutations).map_err(|_| "invalid mutation trace")?
        ))
    }

    /// Release every fence, then reap the CLI and stop the host. True only
    /// when both ended by themselves inside their bounds.
    fn cleanup(&mut self) -> bool {
        let start = Instant::now();
        let deadline = start + CLEANUP_WAIT;
        self.witness
            .mark(native_witness::RELEASE_ARMING, "release\n");
        self.witness
            .mark(native_witness::RELEASE_DEQUEUE, "release\n");
        let _ = self.release_gate(RECEIPT_GATE);
        let _ = self.release_gate(WORKER_GATE);
        let mut clean = true;
        if let Some(mut running) = self.cli.take() {
            let exit_deadline = start + CLI_EXIT_WAIT;
            let reap_deadline = exit_deadline + FORCED_REAP_WAIT;
            let exited = if wait_child(&mut running.child, exit_deadline, None) {
                true
            } else {
                clean = false;
                kill_and_reap(&mut running.child, reap_deadline)
            };
            if exited {
                clean &= self.finish_cli(running, reap_deadline + CLI_OUTPUT_WAIT);
            } else {
                eprintln!("polling_native_driver cleanup: could not reap witness CLI");
            }
        }
        if let Some(mut host) = self.host.take() {
            let exit_deadline = deadline - FORCED_REAP_WAIT;
            let mut stop = self.cli_command(&self.config_b.clone());
            stop.args(["--json", "engine", "stop"]);
            let stopped = run_bounded(
                &mut stop,
                exit_deadline - HOST_EXIT_WAIT,
                None,
                "engine stop",
            )
            .inspect_err(|error| eprintln!("polling_native_driver cleanup: {error}"))
            .is_ok();
            if !stopped || !wait_child(&mut host, exit_deadline, None) {
                clean = false;
                if !kill_and_reap(&mut host, deadline) {
                    eprintln!("polling_native_driver cleanup: could not reap test host");
                }
            } else if !matches!(host.try_wait(), Ok(Some(status)) if status.success()) {
                clean = false;
            }
        }
        clean
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Step {
    Start,
    EnqueueOldEscape,
    ReleaseReceipt,
    ReleaseDequeueOrArming,
    WatchAfterDisposition,
    EnqueueFreshEscape,
    ReleaseWorker,
    CliOutcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepRequest {
    step: Step,
}

#[derive(Deserialize)]
struct ProviderRefs {
    support_ref: String,
    runtime_ref: String,
}

#[derive(Deserialize)]
struct Endpoint {
    instance_id: String,
    base_url: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    method: String,
    path: String,
}

fn read_json<T: DeserializeOwned>(path: &Path, limit: usize) -> Result<T, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > limit {
        return Err(format!("{} exceeds the byte limit", path.display()));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn collect_output(stream: Option<impl Read + Send + 'static>) -> JoinHandle<Option<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stream?
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        (bytes.len() as u64 <= OUTPUT_LIMIT).then_some(bytes)
    })
}

fn join_until<T>(thread: JoinHandle<T>, deadline: Instant) -> Option<T> {
    while !thread.is_finished() && Instant::now() < deadline {
        std::thread::sleep(POLL);
    }
    thread.is_finished().then(|| thread.join().ok()).flatten()
}

fn wait_child(child: &mut Child, deadline: Instant, input_closed: Option<&AtomicBool>) -> bool {
    while Instant::now() < deadline
        && !input_closed.is_some_and(|closed| closed.load(Ordering::Relaxed))
    {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        std::thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

fn kill_and_reap(child: &mut Child, deadline: Instant) -> bool {
    // A child can exit between the final check and the kill request.
    let _ = child.kill();
    wait_child(child, deadline, None)
}

fn run_bounded(
    command: &mut Command,
    deadline: Instant,
    input_closed: Option<&AtomicBool>,
    what: &str,
) -> Result<(), String> {
    let exit_deadline = deadline - FORCED_REAP_WAIT;
    if exit_deadline <= Instant::now()
        || input_closed.is_some_and(|closed| closed.load(Ordering::Relaxed))
    {
        return Err(format!("{what} deadline elapsed or input closed"));
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|e| format!("{what}: {e}"))?;
    if !wait_child(&mut child, exit_deadline, input_closed) {
        if !kill_and_reap(&mut child, deadline) {
            return Err(format!("{what} timed out and could not be reaped"));
        }
        return Err(format!("{what} timed out"));
    }
    match child.try_wait() {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(format!("{what} failed: {status}")),
        Ok(None) => Err(format!("{what} unexpectedly still running")),
        Err(error) => Err(format!("{what}: {error}")),
    }
}

fn quote(value: &str) -> String {
    serde_json::Value::String(value.to_owned()).to_string()
}

fn observer_read_after_arm(job: Option<&str>, started: Option<&str>, read: Option<&str>) -> bool {
    job.is_some_and(|job| !job.is_empty() && started == Some(job) && read == Some(job))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_cleanup_reaps_non_exiting_child() {
        const CHILD: &str = "DISSECT3D_TEST_WITNESS_REAP_CHILD";
        if std::env::var_os(CHILD).is_some() {
            std::thread::sleep(Duration::from_secs(10));
            return;
        }
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", "tests::forced_cleanup_reaps_non_exiting_child"])
            .env(CHILD, "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("non-exiting test child");
        assert!(!wait_child(&mut child, Instant::now() + POLL, None));
        assert!(kill_and_reap(&mut child, Instant::now() + FORCED_REAP_WAIT));
        assert!(matches!(child.try_wait(), Ok(Some(status)) if !status.success()));
    }

    #[test]
    fn delayed_provider_trace_does_not_prove_observer_read() {
        assert!(!observer_read_after_arm(Some("job_a"), Some("job_a"), None));
        assert!(!observer_read_after_arm(
            Some("job_a"),
            Some(""),
            Some("job_a")
        ));
        assert!(!observer_read_after_arm(
            Some("job_a"),
            Some("job_a"),
            Some("job_b")
        ));
        assert!(observer_read_after_arm(
            Some("job_a"),
            Some("job_a"),
            Some("job_a")
        ));
    }

    #[test]
    fn control_commands_have_a_closed_shape() {
        assert!(serde_json::from_str::<StepRequest>(r#"{"step":"start"}"#).is_ok());
        for command in [
            r#"{"nested":{"step":"start"}}"#,
            r#"{"step":"start","extra":true}"#,
            r#"{"step":"start","step":"release_worker"}"#,
        ] {
            assert!(serde_json::from_str::<StepRequest>(command).is_err());
        }
    }
}
