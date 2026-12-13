//! Test-only refresh requester for a running polling-contract
//! `execution_test_host`. Usage: `polling_refresh ABSOLUTE_ENGINE_DATA_ROOT`.
//!
//! It opens the owner-checked engine data root, refuses a root without the
//! private polling-contract script or with a request already pending, writes
//! one refresh request, and waits for the host to consume it (refresh plus an
//! ordinary controller scan). The host serves one request per instance, so a
//! duplicate is never consumed and this tool exits non-zero at its deadline,
//! after withdrawing its own request. An authenticated job read remains the
//! acknowledgment that a new blocker was published.
use dissect3d_platform::{AuthorityLease, OwnedRoot, PlatformError, RelativePath, RootPurpose};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Leave one second of the driver's eight-second limit for process overhead.
const CONSUME_DEADLINE: Duration = Duration::from_millis(7_000);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [root] = args.as_slice() else {
        eprintln!("usage: polling_refresh ABSOLUTE_ENGINE_DATA_ROOT");
        return ExitCode::from(2);
    };
    let path = PathBuf::from(root);
    if !path.is_absolute() {
        eprintln!("polling_refresh requires an absolute engine data root");
        return ExitCode::from(2);
    }
    match request(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("polling_refresh: {message}");
            ExitCode::FAILURE
        }
    }
}

fn request(path: &std::path::Path) -> Result<(), &'static str> {
    let deadline = Instant::now() + CONSUME_DEADLINE;
    let root = OwnedRoot::open(path, RootPurpose::EngineData)
        .map_err(|_| "the engine data root is not an owner-checked private root")?;
    let script = RelativePath::parse("polling-contract.json").map_err(|_| "invalid path")?;
    root.file_metadata(&script)
        .map_err(|_| "the root has no polling-contract script")?;
    let lock = RelativePath::parse("polling-refresh.lock").map_err(|_| "invalid path")?;
    let _lease = AuthorityLease::acquire_at(&root, &lock)
        .map_err(|_| "another refresh requester owns the lock")?;
    let ack =
        RelativePath::parse(dissect3d_engine::POLLING_REFRESH_ACK).map_err(|_| "invalid path")?;
    let name = RelativePath::parse(dissect3d_engine::POLLING_REFRESH_REQUEST)
        .map_err(|_| "invalid path")?;
    match root.file_metadata(&name) {
        Err(PlatformError::NotFound) => {}
        Ok(_) => return Err("a refresh request is already pending"),
        Err(_) => return Err("the request path is unavailable"),
    }
    let mut nonce = [0; dissect3d_engine::POLLING_REFRESH_NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| "could not make a refresh nonce")?;
    root.write_atomic(&name, &nonce)
        .map_err(|_| "could not write the refresh request")?;
    while Instant::now() < deadline {
        if root
            .read_file(&ack, nonce.len())
            .is_ok_and(|body| body == nonce)
        {
            root.remove_file(&name)
                .map_err(|_| "could not clear the acknowledged request")?;
            return Ok(());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    let _ = root.remove_file(&name);
    Err("the host did not acknowledge the refresh request")
}
