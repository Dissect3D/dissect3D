use super::*;
use std::io::Write;
use std::sync::atomic::Ordering;

const MODE: &str = "D3D_PROBE_TEST_INPUT";
const MARKER: &str = "D3D_PROBE_TEST_INPUT_READY";

fn probe(mode: &str) -> ProbeCommand {
    ProbeCommand {
        executable: std::env::current_exe().unwrap(),
        args: [
            "--exact",
            "probe::input_regressions::input_child",
            "--nocapture",
        ]
        .map(Into::into)
        .into(),
        env: vec![(MODE.into(), mode.into())],
        timeout: Duration::from_secs(10),
        max_stdout_bytes: MAX_PROBE_INPUT_BYTES + 1024,
        max_stderr_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
    }
}

#[test]
fn input_child() {
    let Ok(mode) = std::env::var(MODE) else {
        return;
    };
    match mode.as_str() {
        "echo" => {
            io::copy(&mut io::stdin().lock(), &mut io::stdout().lock()).unwrap();
            io::stdout().flush().unwrap();
        }
        "empty" => {
            #[cfg(unix)]
            assert_eq!(io::stdin().read(&mut [0]).unwrap(), 0);
            #[cfg(windows)]
            {
                use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
                use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};

                // Windows may supply a console handle for absent stdin.
                // SAFETY: these queries do not close or access memory through
                // the process's standard handle, which may be null.
                let kind = unsafe { GetFileType(GetStdHandle(STD_INPUT_HANDLE)) };
                assert_ne!(kind, FILE_TYPE_PIPE, "unexpected inherited stdin pipe");
            }
            println!("no-input-pipe");
        }
        "exit" => {}
        "stop" => {
            std::fs::File::create(PathBuf::from(std::env::var_os(MARKER).unwrap())).unwrap();
            loop {
                std::thread::park();
            }
        }
        other => panic!("unexpected input probe mode {other}"),
    }
    std::process::exit(0);
}

#[test]
fn exact_bytes_and_eof_reach_the_child_over_stdin() {
    let bytes = [0, 10, 13, 32, 240, 255].repeat(MAX_PROBE_INPUT_BYTES / 6);
    let output = probe("echo")
        .run_cancellable_with_input(bytes.clone(), &AtomicBool::new(false))
        .unwrap();
    assert_eq!(output.status, ProbeExitStatus::Exited(0));
    assert!(output.cleanup_confirmed);
    assert!(output.stdout.ends_with(&bytes));
    assert!(!output.stdout_truncated);
}

#[test]
fn probes_without_input_do_not_inherit_a_stdin_pipe() {
    let output = run_probe_process(&probe("empty")).unwrap();
    assert_eq!(
        output.status,
        ProbeExitStatus::Exited(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.cleanup_confirmed);
    assert!(!output.stdout_truncated);
    assert!(output.stdout.ends_with(b"no-input-pipe\n"));
}

#[test]
fn successful_exit_cannot_hide_an_incomplete_write() {
    let result = probe("exit")
        .run_cancellable_with_input(vec![b'x'; MAX_PROBE_INPUT_BYTES], &AtomicBool::new(false));
    assert!(
        matches!(result, Err(ProbeError::IoFailed(ref error)) if error.kind() == io::ErrorKind::BrokenPipe),
        "{result:?}"
    );
}

#[test]
fn oversized_input_is_refused_before_launch() {
    let result = probe("exit").run_cancellable_with_input(
        vec![b'x'; MAX_PROBE_INPUT_BYTES + 1],
        &AtomicBool::new(false),
    );
    assert!(matches!(result, Err(ProbeError::InvalidCommand(_))));
}

#[test]
fn cancellation_retires_an_unread_input_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("started");
    let mut command = probe("stop");
    command.env.push((MARKER.into(), marker.clone().into()));
    let canceled = AtomicBool::new(false);
    let result = std::thread::scope(|scope| {
        let run = scope.spawn(|| {
            command.run_cancellable_with_input(vec![b'x'; MAX_PROBE_INPUT_BYTES], &canceled)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        canceled.store(true, Ordering::Release);
        run.join().unwrap()
    });
    assert!(marker.exists(), "child never reached the input wait");
    let output = result.unwrap();
    assert_eq!(output.status, ProbeExitStatus::TimedOut);
    assert!(output.cleanup_confirmed);
}
