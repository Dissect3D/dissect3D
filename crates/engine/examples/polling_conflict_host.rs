//! FEAT-06a S-16 comparison-control host. It takes the same launch as the
//! accepted runner's scripted execution host:
//! `polling_conflict_host --data-root ABSOLUTE_PATH --polling-contract
//! [--cancel-wait-hold-ms 1..=10000]`, then serves the prepared execution
//! fixture with the separate `polling_conflict_fixture` script from
//! `polling-contract.json` in that root.
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const CANCEL_WAIT_HOLD_MAX_MS: u64 = 10_000;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match parse(&args) {
        Ok((path, holds)) => serve(path, holds),
        Err(message) => {
            eprintln!("{message}");
            eprintln!(
                "Usage: polling_conflict_host --data-root ABSOLUTE_PATH --polling-contract \
                 [--cancel-wait-hold-ms 1..=10000]"
            );
            ExitCode::from(2)
        }
    }
}

fn parse(
    args: &[OsString],
) -> Result<(PathBuf, dissect3d_engine::ExecutionTestHolds), &'static str> {
    let mut data_root = None;
    let mut polling_contract = false;
    let mut cancel_wait_hold = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.to_str() {
            Some("--polling-contract") if !polling_contract => polling_contract = true,
            Some("--data-root") if data_root.is_none() => {
                let path = PathBuf::from(iter.next().ok_or("--data-root needs a value")?);
                if !path.is_absolute() {
                    return Err("--data-root must be absolute");
                }
                data_root = Some(path);
            }
            Some("--cancel-wait-hold-ms") if cancel_wait_hold.is_none() => {
                let ms = iter
                    .next()
                    .and_then(|value| value.to_str()?.parse::<u64>().ok())
                    .filter(|ms| (1..=CANCEL_WAIT_HOLD_MAX_MS).contains(ms))
                    .ok_or("--cancel-wait-hold-ms must be an integer in 1..=10000")?;
                cancel_wait_hold = Some(Duration::from_millis(ms));
            }
            _ => return Err("unknown or repeated argument"),
        }
    }
    if !polling_contract {
        return Err("--polling-contract is required");
    }
    let path = data_root.ok_or("--data-root is required")?;
    let holds = dissect3d_engine::ExecutionTestHolds {
        cancel_wait_hold,
        ..Default::default()
    };
    Ok((path, holds))
}

#[tokio::main]
async fn serve(path: PathBuf, holds: dissect3d_engine::ExecutionTestHolds) -> ExitCode {
    match dissect3d_engine::run_execution_test_engine_with_polling_conflict_fixture(&path, holds)
        .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "polling conflict host startup or service failure: {}",
                error.safe_code()
            );
            ExitCode::FAILURE
        }
    }
}
