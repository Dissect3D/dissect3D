//! FEAT-06a S-17 native witness driver (feature `native-test-hooks`).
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
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const TETRAHEDRON: &[u8] =
    b"v 0 0 0\nv 1 0 0\nv 0 1 0\nv 0 0 1\nf 1 3 2\nf 1 2 4\nf 1 4 3\nf 2 3 4\n";
/// Each acknowledgment must arrive inside the protected 12-second step.
const STEP_WAIT: Duration = Duration::from_secs(9);
const CONTROL_IDLE: Duration = Duration::from_secs(12);
/// Cleanup after control EOF stays inside the protected 8-second bound.
const CLEANUP_WAIT: Duration = Duration::from_secs(7);
const CLI_EXIT_WAIT: Duration = Duration::from_secs(2);
const HOST_EXIT_WAIT: Duration = Duration::from_secs(1);
const LINE_LIMIT: usize = 4096;
const OUTPUT_LIMIT: u64 = 262_144;
const TRACE_LIMIT: usize = 512;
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
            let Some(step) = step_name(&line) else { break };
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
    let mut stdout = std::io::stdout();
    let mut failed = false;
    while let Ok(step) = input.recv_timeout(CONTROL_IDLE) {
        if driver.input_closed.load(Ordering::Relaxed) {
            break;
        }
        let reply = driver.step(&step).and_then(|reply| {
            (reply.len() < OUTPUT_LIMIT as usize)
                .then_some(reply)
                .ok_or_else(|| "driver reply exceeds the byte limit".to_owned())
        });
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                failed = true;
                format!("{{\"step\":{},\"error\":{}}}", quote(&step), quote(&error))
            }
        };
        if writeln!(stdout, "{reply}")
            .and_then(|()| stdout.flush())
            .is_err()
            || failed
        {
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

/// Lines appended by a collector thread.
type Lines = Arc<Mutex<Vec<String>>>;

struct Running {
    child: Child,
    stdout: JoinHandle<Vec<u8>>,
    stderr: JoinHandle<Vec<u8>>,
}

struct Driver {
    input_closed: Arc<AtomicBool>,
    step_deadline: Instant,
    bins: Binaries,
    root: PathBuf,
    data: PathBuf,
    config_a: PathBuf,
    config_b: PathBuf,
    witness: NativeWitness,
    terminal: Terminal,
    host: Option<Child>,
    trace: Lines,
    trace_thread: Option<JoinHandle<()>>,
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
    trace_start: usize,
    mode_before: String,
    queued_sequence: Option<u64>,
    armed_sequence: Option<u64>,
    armed_trace: usize,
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
            .stderr(Stdio::piped());
        let mut host = host.spawn().map_err(|e| format!("host: {e}"))?;
        let trace: Lines = Arc::default();
        let trace_thread = host.stderr.take().map(|stderr| {
            let lines = Arc::clone(&trace);
            std::thread::spawn(move || collect_trace(stderr, &lines))
        });
        let mut driver = Self {
            input_closed,
            step_deadline: start_deadline,
            bins,
            root: root.to_path_buf(),
            data,
            config_a: root.join("cli-a.json"),
            config_b: root.join("cli-b.json"),
            witness: NativeWitness::at(&witness_dir),
            terminal,
            host: Some(host),
            trace,
            trace_thread,
            cli: None,
            cli_result: None,
            support_ref: String::new(),
            runtime_ref: String::new(),
            sequence: 0,
            injected: VecDeque::new(),
            delivered: Vec::new(),
            delivered_markers: 0,
            trace_start: 0,
            mode_before: String::new(),
            queued_sequence: None,
            armed_sequence: None,
            armed_trace: 0,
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
        let text = std::fs::read_to_string(&fixture).map_err(|e| format!("fixture: {e}"))?;
        self.support_ref = json_string(&text, "support_ref").ok_or("fixture support_ref")?;
        self.runtime_ref = json_string(&text, "runtime_ref").ok_or("fixture runtime_ref")?;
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
            if std::fs::read_to_string(&endpoint)
                .is_ok_and(|text| text.contains("\"instance_id\"") && text.contains("base_url"))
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

    fn trace_lines(&self) -> Vec<String> {
        self.trace
            .lock()
            .map(|lines| lines.clone())
            .unwrap_or_default()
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
            self.finish_cli(running);
        }
    }

    fn finish_cli(&mut self, mut running: Running) {
        let code = running
            .child
            .wait()
            .ok()
            .and_then(|status| status.code())
            .unwrap_or(-1);
        let stdout = running.stdout.join().unwrap_or_default();
        let stderr = running.stderr.join().unwrap_or_default();
        self.cli_result = Some((code, stdout, stderr));
    }

    /// Match newly delivered `Esc` markers to the oldest pending injection.
    fn account_deliveries(&mut self) {
        while self.witness.exists(&format!(
            "{}{}",
            native_witness::ESC_DELIVERED,
            self.delivered_markers + 1
        )) {
            self.delivered_markers += 1;
            if let Some(sequence) = self.injected.pop_front() {
                self.delivered.push(sequence);
            }
        }
    }

    fn step(&mut self, step: &str) -> Result<String, String> {
        if step != "start" {
            self.step_deadline = Instant::now() + STEP_WAIT;
        }
        match step {
            "start" => self.start(),
            "enqueue_old_escape" => self.enqueue_old_escape(),
            "release_receipt" => self.release_receipt(),
            "release_dequeue_or_arming" => self.release_dequeue_or_arming(),
            "watch_after_disposition" => self.watch_after_disposition(),
            "enqueue_fresh_escape" => self.enqueue_fresh_escape(),
            "release_worker" => self.release_worker(),
            "cli_outcome" => self.cli_outcome(),
            _ => Err("unknown step".to_owned()),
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
        self.trace_start = self.trace_lines().len();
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
        // The baseline proceeds to observation; the repair holds its arming.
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
            self.armed_trace = self.trace_lines().len();
            let body = self.witness.read(native_witness::ARMED).unwrap_or_default();
            let discarded = body
                .trim()
                .strip_prefix("discarded=")
                .and_then(|count| count.parse::<usize>().ok());
            let Some(discarded) = discarded else {
                return self.disposition(queued, "arming_failed", sequence, false);
            };
            for _ in 0..discarded {
                self.injected.pop_front();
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
            self.account_deliveries();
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
        let since = self.armed_trace;
        let watched = self.wait_until(|driver| {
            driver
                .trace_lines()
                .get(since..)
                .is_some_and(|lines| lines.iter().any(|line| line == "GET job_show Pass"))
        });
        if !watched {
            return Err("no authenticated observer read after arming".to_owned());
        }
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
        if self.armed_sequence.is_none()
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
        self.account_deliveries();
        let (code, stdout, stderr) = self.cli_result.clone().ok_or("CLI result unavailable")?;
        let mode_after = self.terminal.mode().map_err(|e| format!("mode: {e}"))?;
        let mutations: Vec<String> = self.trace_lines()[self.trace_start..]
            .iter()
            .filter(|line| !line.starts_with("GET "))
            .map(|line| mutation(line))
            .collect();
        let input = self
            .delivered
            .last()
            .map_or_else(|| "null".to_owned(), u64::to_string);
        let sequence = self.next_sequence();
        Ok(format!(
            "{{\"step\":\"cli_outcome\",\"sequence\":{sequence},\"exit\":{code},\
             \"stdout\":{},\"stderr\":{},\"terminal_mode_after\":{},\
             \"observer_mutations\":[{}],\"input_sequence\":{input}}}",
            quote(&String::from_utf8_lossy(&stdout)),
            quote(&String::from_utf8_lossy(&stderr)),
            quote(&mode_after),
            mutations.join(",")
        ))
    }

    /// Release every fence, then reap the CLI and stop the host. True only
    /// when both ended by themselves inside their bounds.
    fn cleanup(&mut self) -> bool {
        let deadline = Instant::now() + CLEANUP_WAIT;
        self.witness
            .mark(native_witness::RELEASE_ARMING, "release\n");
        self.witness
            .mark(native_witness::RELEASE_DEQUEUE, "release\n");
        let _ = self.release_gate(RECEIPT_GATE);
        let _ = self.release_gate(WORKER_GATE);
        let mut clean = true;
        if let Some(mut running) = self.cli.take() {
            if !wait_child(
                &mut running.child,
                (Instant::now() + CLI_EXIT_WAIT).min(deadline),
                None,
            ) {
                clean = false;
                let _ = running.child.kill();
            }
            self.finish_cli(running);
        }
        if let Some(mut host) = self.host.take() {
            let mut stop = self.cli_command(&self.config_b.clone());
            stop.args(["--json", "engine", "stop"]);
            let stopped = run_bounded(&mut stop, deadline - HOST_EXIT_WAIT, None, "engine stop")
                .inspect_err(|error| eprintln!("polling_native_driver cleanup: {error}"))
                .is_ok();
            if !stopped || !wait_child(&mut host, deadline, None) {
                clean = false;
                let _ = host.kill();
                let _ = host.wait();
            } else if !host.wait().is_ok_and(|status| status.success()) {
                clean = false;
            }
        }
        if let Some(thread) = self.trace_thread.take() {
            let _ = thread.join();
        }
        clean
    }
}

/// `POST input_create Pass` → `{"method":"POST","path":"/v1/inputs"}`.
fn mutation(line: &str) -> String {
    let mut fields = line.split(' ');
    let method = fields.next().unwrap_or_default();
    let path = match fields.next().unwrap_or_default() {
        "input_create" => "/v1/inputs",
        "jobs" => "/v1/jobs",
        other => other,
    };
    format!("{{\"method\":{},\"path\":{}}}", quote(method), quote(path))
}

fn collect_trace(stderr: impl Read, lines: &Lines) {
    for line in BufReader::new(stderr).lines() {
        let Ok(line) = line else {
            return;
        };
        if let Some(record) = line.strip_prefix("polling-contract ")
            && let Ok(mut lines) = lines.lock()
            && lines.len() < TRACE_LIMIT
        {
            lines.push(record.trim_end().to_owned());
        }
    }
}

fn collect_output(stream: Option<impl Read + Send + 'static>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(stream) = stream {
            let _ = stream.take(OUTPUT_LIMIT).read_to_end(&mut bytes);
        }
        bytes
    })
}

fn wait_child(child: &mut Child, deadline: Instant, input_closed: Option<&AtomicBool>) -> bool {
    while Instant::now() < deadline
        && !input_closed.is_some_and(|closed| closed.load(Ordering::Relaxed))
    {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    matches!(child.try_wait(), Ok(Some(_)))
}

fn run_bounded(
    command: &mut Command,
    deadline: Instant,
    input_closed: Option<&AtomicBool>,
    what: &str,
) -> Result<(), String> {
    if deadline <= Instant::now()
        || input_closed.is_some_and(|closed| closed.load(Ordering::Relaxed))
    {
        return Err(format!("{what} deadline elapsed or input closed"));
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|e| format!("{what}: {e}"))?;
    if !wait_child(&mut child, deadline, input_closed) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("{what} timed out"));
    }
    match child.wait() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{what} failed: {status}")),
        Err(error) => Err(format!("{what}: {error}")),
    }
}

/// The value of `{"step": "<name>"}`.
fn step_name(line: &str) -> Option<String> {
    let value = json_string(line, "step")?;
    value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        .then_some(value)
}

/// A plain string member of a flat JSON object (no escapes needed by callers).
fn json_string(text: &str, key: &str) -> Option<String> {
    let start = text.find(&format!("\"{key}\""))? + key.len() + 2;
    let rest = text[start..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let value = &rest[..end];
    (!value.contains('\\')).then(|| value.to_owned())
}

fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if u32::from(ch) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(ch))),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}
