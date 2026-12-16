use super::*;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;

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
    let python = std::env::var_os("DISSECT3D_CENSUS_PYTHON").unwrap_or_else(|| {
        if cfg!(windows) {
            "python".into()
        } else {
            "python3".into()
        }
    });
    let interpreter = Command::new(python)
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .expect("Python is required to exercise native worker argument parsing");
    assert!(interpreter.status.success());
    let interpreter = PathBuf::from(String::from_utf8(interpreter.stdout).unwrap().trim());
    let workspace = tempfile::Builder::new()
        .prefix("d3d census ")
        .tempdir()
        .unwrap();
    let module = workspace.path().join("dissect3d_adapter_host");
    std::fs::create_dir(&module).unwrap();
    let finish = workspace.path().join("finish");
    std::fs::write(
        module.join("__main__.py"),
        r#"
import os
import pathlib
import subprocess
import sys
import time
stop = pathlib.Path(os.environ["D3D_CENSUS_FINISH"])
deadline = time.monotonic() + 12
if "-c" in sys.orig_argv:
    script = "import os,pathlib,time; p=pathlib.Path(os.environ['D3D_CENSUS_FINISH']); end=time.monotonic()+12\nwhile not p.exists() and time.monotonic()<end: time.sleep(.01)"
    subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
while not stop.exists() and time.monotonic() < deadline:
    time.sleep(0.01)
"#,
    )
    .unwrap();
    let script = r#"
import os
import subprocess
import sys
argv = [sys.executable, "-B", "-s"]
tail = ["--adapter-module", "example.adapter", "--adapter-class", "Adapter", "--adapter-file", "adapter.py"]
for mode in (["-S", "-c", sys.argv[1]], ["-m", "dissect3d_adapter_host"]):
    subprocess.Popen(argv + mode + tail, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
sys.stdin.readline()
"#;
    let mut owned = Command::new(&interpreter)
        .args(["-c", script, MANAGED_HOST_BOOTSTRAP])
        .env("PYTHONPATH", workspace.path())
        .env("D3D_CENSUS_FINISH", &finish)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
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
        .env("PYTHONPATH", workspace.path())
        .env("D3D_CENSUS_FINISH", &finish)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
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
    std::fs::write(&finish, b"done").unwrap();
    let _ = owned.kill();
    let _ = owned.wait();
    let _ = foreign.kill();
    let _ = foreign.wait();
    if let Err(panic) = run {
        std::panic::resume_unwind(panic);
    }
}
