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
    let mode = bytes.rsplit(|byte| *byte == b'\n').next()?;
    if let Some(expected) = mode.strip_prefix(b"fallback-policy:") {
        return check_fallback_policy(expected);
    }
    match mode {
        b"guarded" => {
            drain_probe_input()?;
            Some(i32::from(!environment_is_guarded()))
        }
        b"loop" => wait_for_termination(),
        b"started-loop" => {
            std::fs::write(runtime.join("probe_started"), b"").ok()?;
            wait_for_termination()
        }
        b"damage-asset" => {
            drain_probe_input()?;
            std::fs::write(runtime.join("../assets/shards/a.bin"), b"damage").ok()?;
            Some(0)
        }
        b"refuse" => Some(1),
        _ => None,
    }
}

fn drain_probe_input() -> Option<()> {
    use std::io::{self, Read};

    let mut args = std::env::args_os();
    if args.len() == 5
        && args
            .nth(4)?
            .to_string_lossy()
            .contains("UndeclaredFallbackError")
    {
        io::copy(&mut io::stdin().take(196_609), &mut io::sink()).ok()?;
    }
    Some(())
}

fn check_fallback_policy(expected: &[u8]) -> Option<i32> {
    use std::io::Read;

    let mut args = std::env::args().skip(1);
    if args.by_ref().take(3).ne(["-I", "-B", "-c"]) {
        return Some(2);
    }
    if !args.next()?.contains("UndeclaredFallbackError") {
        return Some(2);
    }
    let supplied = if let Some(argument) = args.next() {
        argument.into_bytes()
    } else {
        let mut input = Vec::new();
        std::io::stdin()
            .take(196_609)
            .read_to_end(&mut input)
            .ok()?;
        input
    };
    Some(i32::from(
        !environment_is_guarded()
            || std::env::var("HF_HUB_OFFLINE").as_deref() != Ok("1")
            || std::env::var("TRANSFORMERS_OFFLINE").as_deref() != Ok("1")
            || supplied != expected,
    ))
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
