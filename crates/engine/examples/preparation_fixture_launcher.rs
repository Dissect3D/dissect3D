//! Stand-in interpreter for the controlled preparation witnesses on Windows,
//! where a fixture component must be a native image rather than a script. The
//! test appends a newline and a mode name to this image, so each behavior has
//! its own bytes and digest.

fn main() {
    std::process::exit(run().unwrap_or(3));
}

fn run() -> Option<i32> {
    let image = std::env::current_exe().ok()?;
    let runtime = image.parent()?;
    let bytes = std::fs::read(&image).ok()?;
    match bytes.rsplit(|byte| *byte == b'\n').next()? {
        b"guarded" => Some(i32::from(!environment_is_guarded())),
        b"loop" => wait_for_termination(),
        b"started-loop" => {
            std::fs::write(runtime.join("probe_started"), b"").ok()?;
            wait_for_termination()
        }
        b"damage-asset" => {
            std::fs::write(runtime.join("../assets/shards/a.bin"), b"damage").ok()?;
            Some(0)
        }
        b"refuse" => Some(1),
        _ => None,
    }
}

/// The fallback guards are set, nothing ambient is inherited, and the system
/// directory is known. Winsock cannot load its provider without it, which is
/// how a real `import torch` failed.
fn environment_is_guarded() -> bool {
    let is = |key: &str, value: &str| std::env::var(key).is_ok_and(|found| found == value);
    is("PYTORCH_ENABLE_MPS_FALLBACK", "0")
        && is("DISSECT3D_DISALLOW_UNDECLARED_FALLBACK", "1")
        && ["PATH", "HTTPS_PROXY", "PYTHONPATH", "PYTHONHOME"]
            .iter()
            .all(|key| std::env::var_os(key).is_none())
        && std::net::UdpSocket::bind("127.0.0.1:0").is_ok()
}

fn wait_for_termination() -> ! {
    loop {
        std::thread::park();
    }
}
