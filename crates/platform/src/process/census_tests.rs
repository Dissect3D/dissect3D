use super::*;
use std::io::Write;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;

#[path = "census_fixture_regressions.rs"]
mod fixture_regressions;

#[test]
fn worker_selector_requires_the_exact_managed_argument_prefix() {
    let interpreter = PathBuf::from("path with spaces").join("python");
    let selector = AdapterWorkerSelector {
        interpreter: interpreter.clone(),
        module: "example.adapter".into(),
        class: "Adapter".into(),
    };
    let mut argv = vec![interpreter.into_os_string()];
    argv.extend(
        [
            "-B",
            "-s",
            "-S",
            "-c",
            MANAGED_HOST_BOOTSTRAP,
            "--adapter-module",
            "example.adapter",
            "--adapter-class",
            "Adapter",
            "--adapter-file",
            "adapter.py",
        ]
        .into_iter()
        .map(OsString::from),
    );
    assert!(selector.matches(&argv));
    argv[5].push(" ");
    assert!(!selector.matches(&argv));
    assert!(
        !selector.matches(
            &[
                "python",
                "-m",
                "dissect3d_adapter_host",
                "--adapter-module",
                "example.adapter"
            ]
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
        )
    );
}

#[test]
fn census_keeps_a_worker_identity_after_the_owned_root_exits() {
    run_census_fixture(None);
}

fn run_census_fixture(sitecustomize: Option<&str>) {
    let python = std::env::var_os("DISSECT3D_CENSUS_PYTHON").unwrap_or_else(|| {
        if cfg!(windows) {
            "python".into()
        } else {
            "python3".into()
        }
    });
    let workspace = tempfile::Builder::new()
        .prefix("d3d census ")
        .tempdir()
        .unwrap();
    if let Some(sitecustomize) = sitecustomize {
        std::fs::write(workspace.path().join("sitecustomize.py"), sitecustomize).unwrap();
    }
    // Homebrew sitecustomize can replace the direct interpreter path with
    // a framework launcher path. Use isolated startup for both launches
    // that supply sys.executable to the fixture.
    let interpreter = Command::new(python)
        .args(["-B", "-s", "-S", "-c", "import sys; print(sys.executable)"])
        .env("PYTHONPATH", workspace.path())
        .output()
        .expect("Python is required to exercise native worker argument parsing");
    assert!(
        interpreter.status.success(),
        "{}",
        String::from_utf8_lossy(&interpreter.stderr)
    );
    let interpreter = PathBuf::from(String::from_utf8(interpreter.stdout).unwrap().trim());
    let module = workspace.path().join("dissect3d_adapter_host");
    std::fs::create_dir(&module).unwrap();
    let finish = workspace.path().join("finish");
    let managed_ready = workspace.path().join("ready-managed");
    let lookalike_ready = workspace.path().join("ready-lookalike");
    let foreign_ready = workspace.path().join("ready-foreign");
    std::fs::write(
        module.join("__main__.py"),
        r#"
import os
import pathlib
import subprocess
import sys
import time
stop = pathlib.Path(os.environ["D3D_CENSUS_FINISH"])
ready = pathlib.Path(os.environ["D3D_CENSUS_READY"])
deadline = time.monotonic() + 12
child = None
if "-c" in sys.orig_argv:
    script = """
import os
import pathlib
import time
stop = pathlib.Path(os.environ["D3D_CENSUS_FINISH"])
pathlib.Path(os.environ["D3D_CENSUS_READY"]).touch()
deadline = time.monotonic() + 12
while not stop.exists() and time.monotonic() < deadline:
    time.sleep(.01)
"""
    child = subprocess.Popen([sys.executable, "-B", "-s", "-S", "-c", script],
                             stdin=subprocess.DEVNULL)
else:
    ready.touch()
while not stop.exists() and time.monotonic() < deadline:
    time.sleep(0.01)
if child is not None:
    assert child.wait(timeout=2) == 0
"#,
    )
    .unwrap();
    let script = r#"
import os
import pathlib
import subprocess
import sys
argv = [sys.executable, "-B", "-s"]
tail = ["--adapter-module", "example.adapter", "--adapter-class", "Adapter", "--adapter-file", "adapter.py"]
managed = subprocess.Popen(argv + ["-S", "-c", sys.argv[1]] + tail, stdin=subprocess.DEVNULL)
lookalike_stop = pathlib.Path(os.environ["D3D_CENSUS_FINISH"]).with_name("finish-lookalike")
lookalike_ready = pathlib.Path(os.environ["D3D_CENSUS_READY"]).with_name("ready-lookalike")
lookalike = subprocess.Popen(argv + ["-m", "dissect3d_adapter_host"] + tail,
                             stdin=subprocess.DEVNULL,
                             env=dict(os.environ, D3D_CENSUS_FINISH=str(lookalike_stop),
                                      D3D_CENSUS_READY=str(lookalike_ready)))
detach = sys.stdin.readline() == "exit\n"
lookalike_stop.touch()
assert lookalike.wait(timeout=2) == 0
if not detach:
    assert managed.wait(timeout=2) == 0
"#;
    let mut owned = Command::new(&interpreter)
        .args(["-B", "-s", "-S", "-c", script, MANAGED_HOST_BOOTSTRAP])
        .current_dir(workspace.path())
        .env("PYTHONPATH", workspace.path())
        .env("D3D_CENSUS_FINISH", &finish)
        .env("D3D_CENSUS_READY", &managed_ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut foreign = Command::new(&interpreter)
        .args([
            "-B",
            "-s",
            "-S",
            "-c",
            MANAGED_HOST_BOOTSTRAP,
            "--adapter-module",
            "example.adapter",
            "--adapter-class",
            "Adapter",
            "--adapter-file",
            "adapter.py",
        ])
        .current_dir(workspace.path())
        .env("PYTHONPATH", workspace.path())
        .env("D3D_CENSUS_FINISH", &finish)
        .env("D3D_CENSUS_READY", &foreign_ready)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let root = identity(owned.id()).unwrap().unwrap();
        let mut census = AdapterWorkerCensus::new(
            root,
            AdapterWorkerSelector {
                interpreter,
                module: "example.adapter".into(),
                class: "Adapter".into(),
            },
        );
        let deadline = Instant::now() + Duration::from_secs(6);
        // Before exec, a forked child can expose its parent's argv and image.
        // Let each fixture report readiness from its final executable.
        while ![&managed_ready, &lookalike_ready, &foreign_ready]
            .iter()
            .all(|path| path.is_file())
        {
            assert!(Instant::now() < deadline, "census fixtures did not start");
            thread::sleep(Duration::from_millis(10));
        }
        loop {
            let sample = census.sample().unwrap();
            assert!(sample.matching_workers <= 1);
            if sample.matching_workers == 1 && sample.surviving_descendants == 2 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "owned worker and its descendant should be visible"
            );
            thread::sleep(Duration::from_millis(25));
        }
        owned.stdin.take().unwrap().write_all(b"exit\n").unwrap();
        let root = census.root.clone();
        assert!(super::super::wait_for_process_exit(&root, Duration::from_secs(2)).unwrap());
        assert!(owned.wait().unwrap().success());
        let surviving = census.sample().unwrap();
        assert_eq!(surviving.observed_workers, 1);
        assert_eq!(surviving.surviving_descendants, 2);
        std::fs::write(&finish, b"done").unwrap();
        loop {
            if census.sample().unwrap().surviving_descendants == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "tracked descendants did not exit"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }));
    // Keep the stop file alive until the fixture supervisors have joined
    // their children. The detached worker and its child are checked above.
    std::fs::write(&finish, b"done").unwrap();
    drop(owned.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(3);
    let owned_status = fixture_exit(&mut owned, deadline);
    let foreign_status = fixture_exit(&mut foreign, deadline);
    if let Err(panic) = run {
        eprintln!("fixture exit status: owned={owned_status:?}, foreign={foreign_status:?}");
        std::panic::resume_unwind(panic);
    }
    assert!(owned_status.is_some_and(|status| status.success()));
    assert!(foreign_status.is_some_and(|status| status.success()));
}

fn fixture_exit(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("read fixture exit status") {
            return Some(status);
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    child.wait().expect("reap timed-out fixture");
    None
}
