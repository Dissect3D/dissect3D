//! FEAT-07a T-01: bounded, contained device-probe subprocesses (AC-01, AC-02).
//!
//! The probe children are this test binary re-executed with a private marker,
//! so every case runs a real native child under the platform containment.
#![expect(
    clippy::unwrap_used,
    reason = "integration test helpers; engineering.md Rule 6 permits unwrap in test setup"
)]

use dissect3d_platform::{
    DEFAULT_PROBE_MAX_OUTPUT_BYTES, NativeProbeSnapshot, ProbeCommand, ProbeError, ProbeExitStatus,
    ProcessIdentity, current_process_identity, detect_native_accelerators, run_probe_process,
    wait_for_process_exit,
};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const MODE: &str = "D3D_PROBE_CHILD";
const IDENTITY_FILE: &str = "D3D_PROBE_IDENTITY_FILE";

fn probe(mode: &str, timeout: Duration) -> ProbeCommand {
    ProbeCommand {
        executable: std::env::current_exe().unwrap(),
        args: vec!["--exact".into(), "probe_child".into(), "--nocapture".into()],
        env: vec![(MODE.into(), mode.into())],
        timeout,
        max_stdout_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
        max_stderr_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Child-side behaviours; a no-op when run as an ordinary test.
#[test]
fn probe_child() {
    let Some(mode) = std::env::var_os(MODE) else {
        return;
    };
    match mode.to_str().unwrap() {
        "flood" => {
            std::io::stdout().write_all(&vec![b'o'; 70_000]).unwrap();
            std::io::stderr().write_all(&vec![b'e'; 70_000]).unwrap();
            std::process::exit(0);
        }
        "split" => {
            std::io::stdout().write_all(b"probe-stdout-marker").unwrap();
            std::io::stderr().write_all(b"probe-stderr-marker").unwrap();
            std::process::exit(3);
        }
        "hang" => {
            // A grandchild in the same containment, then both hang.
            let file = PathBuf::from(std::env::var_os(IDENTITY_FILE).unwrap());
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "probe_child", "--nocapture"])
                .env(MODE, "grandchild")
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(20);
            while !file.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(Duration::from_secs(30));
            std::process::exit(0);
        }
        "grandchild" => {
            let file = PathBuf::from(std::env::var_os(IDENTITY_FILE).unwrap());
            let identity = current_process_identity().unwrap();
            let partial = file.with_extension("partial");
            std::fs::write(
                &partial,
                format!("{}\n{}", identity.pid, identity.start_marker),
            )
            .unwrap();
            std::fs::rename(partial, file).unwrap();
            std::thread::sleep(Duration::from_secs(30));
            std::process::exit(0);
        }
        other => panic!("unknown probe child mode {other}"),
    }
}

#[test]
fn oversized_output_is_bounded_and_flagged_without_blocking_the_child() {
    let output = run_probe_process(&probe("flood", Duration::from_secs(20))).unwrap();
    assert_eq!(output.status, ProbeExitStatus::Exited(0));
    assert_eq!(output.stdout.len(), DEFAULT_PROBE_MAX_OUTPUT_BYTES);
    assert!(output.stdout_truncated);
    assert_eq!(output.stderr.len(), DEFAULT_PROBE_MAX_OUTPUT_BYTES);
    assert!(output.stderr_truncated);
    assert!(output.cleanup_confirmed);
}

#[test]
fn non_zero_exit_keeps_stdout_and_stderr_separate() {
    let output = run_probe_process(&probe("split", Duration::from_secs(20))).unwrap();
    assert_eq!(output.status, ProbeExitStatus::Exited(3));
    assert!(contains(&output.stdout, b"probe-stdout-marker"));
    assert!(!contains(&output.stdout, b"probe-stderr-marker"));
    assert!(contains(&output.stderr, b"probe-stderr-marker"));
    assert!(!contains(&output.stderr, b"probe-stdout-marker"));
    assert!(!output.stdout_truncated && !output.stderr_truncated);
    assert!(output.cleanup_confirmed);
}

#[test]
fn timeout_terminates_the_whole_probe_tree() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("grandchild.id");
    let mut command = probe("hang", Duration::from_millis(3_000));
    command
        .env
        .push((IDENTITY_FILE.into(), file.clone().into()));

    let started = Instant::now();
    let output = run_probe_process(&command).unwrap();
    let elapsed = started.elapsed();

    assert_eq!(output.status, ProbeExitStatus::TimedOut);
    assert!(output.cleanup_confirmed);
    assert!(
        elapsed >= Duration::from_millis(3_000),
        "returned before the deadline"
    );
    assert!(
        elapsed < Duration::from_secs(15),
        "termination took {elapsed:?}"
    );
    let text = std::fs::read_to_string(&file).expect("grandchild started before the deadline");
    let (pid, start_marker) = text.split_once('\n').unwrap();
    let grandchild = ProcessIdentity {
        pid: pid.parse().unwrap(),
        start_marker: start_marker.to_owned(),
    };
    assert!(
        wait_for_process_exit(&grandchild, Duration::from_secs(5)).unwrap(),
        "grandchild survived probe termination"
    );
}

#[test]
fn invalid_commands_are_refused_before_any_process_exists() {
    let mut relative = probe("split", Duration::from_secs(1));
    relative.executable = PathBuf::from("probe.exe");
    assert!(matches!(
        run_probe_process(&relative),
        Err(ProbeError::InvalidCommand(_))
    ));
    let mut missing = probe("split", Duration::from_secs(1));
    missing.executable = std::env::temp_dir().join("dissect3d-no-such-probe-binary.exe");
    assert!(matches!(
        run_probe_process(&missing),
        Err(ProbeError::SpawnFailed(_))
    ));
}

#[test]
fn native_detection_never_panics_and_reports_a_clean_shape() {
    match detect_native_accelerators() {
        NativeProbeSnapshot::NoSupportedAccelerator => {}
        NativeProbeSnapshot::Ok(devices) => {
            assert!(!devices.is_empty());
            for device in devices {
                match device.accelerator_kind {
                    "cuda" => {
                        assert!(device.device_id.starts_with("cuda:"));
                        assert_eq!(device.memory_model, "discrete_vram");
                        assert!(device.total_unified_bytes.is_none());
                        assert!(device.recommended_working_set_bytes.is_none());
                    }
                    "mps" => {
                        assert_eq!(device.device_id, "mps:0");
                        assert_eq!(device.memory_model, "unified_memory");
                        assert!(device.total_bytes.is_none());
                        assert!(device.driver_free_bytes.is_none());
                    }
                    other => panic!("unexpected accelerator kind {other}"),
                }
                assert!(!device.name.is_empty());
            }
        }
        NativeProbeSnapshot::Failed(code) => panic!("native detection failed: {code}"),
    }
}
