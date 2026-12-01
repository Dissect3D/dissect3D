//! Isolated execution host for the explicitly prepared r2 package (WE-P06,
//! WE-P09, WE-P11.1). Prepare its data root first with `execution_fixture_tool`.
use std::path::PathBuf;
use std::time::Duration;

const PRE_RECEIPT_HOLD_MAX_MS: u64 = 4_500;
const CANCEL_WAIT_HOLD_MAX_MS: u64 = 10_000;
const DROP_AUTHORIZATION_ACKS_MAX: u64 = 4;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        usage();
        std::process::exit(2);
    }
    if args.len() == 1 && args[0] == "--help" {
        usage();
        return;
    }
    let mut data_root: Option<PathBuf> = None;
    let mut pre_receipt_hold_ms: Option<u64> = None;
    let mut cancel_wait_hold_ms: Option<u64> = None;
    let mut drop_authorization_acks: Option<u64> = None;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let (Some(flag), Some(value)) = (flag.to_str(), iter.next()) else {
            usage();
            std::process::exit(2);
        };
        match flag {
            "--data-root" => {
                let path = PathBuf::from(value);
                if !path.is_absolute() || data_root.replace(path).is_some() {
                    eprintln!("execution test host requires one absolute --data-root");
                    std::process::exit(2);
                }
            }
            "--pre-receipt-hold-ms" => {
                let Some(ms) = parse_bounded(value, 4_500) else {
                    eprintln!("--pre-receipt-hold-ms must be an integer in 1..=4500");
                    std::process::exit(2);
                };
                if pre_receipt_hold_ms.replace(ms).is_some() {
                    usage();
                    std::process::exit(2);
                }
            }
            "--cancel-wait-hold-ms" => {
                let Some(ms) = parse_bounded(value, 10_000) else {
                    eprintln!("--cancel-wait-hold-ms must be an integer in 1..=10000");
                    std::process::exit(2);
                };
                if cancel_wait_hold_ms.replace(ms).is_some() {
                    usage();
                    std::process::exit(2);
                }
            }
            "--drop-authorization-acks" => {
                let Some(count) = parse_bounded(value, DROP_AUTHORIZATION_ACKS_MAX) else {
                    eprintln!("--drop-authorization-acks must be an integer in 1..=4");
                    std::process::exit(2);
                };
                if drop_authorization_acks.replace(count).is_some() {
                    usage();
                    std::process::exit(2);
                }
            }
            _ => {
                usage();
                std::process::exit(2);
            }
        }
    }
    let Some(path) = data_root else {
        eprintln!("execution test host requires --data-root ABSOLUTE_PATH");
        std::process::exit(2);
    };
    let holds = dissect3d_engine::ExecutionTestHolds {
        pre_receipt_hold: pre_receipt_hold_ms
            .map(|ms| Duration::from_millis(ms.min(PRE_RECEIPT_HOLD_MAX_MS))),
        cancel_wait_hold: cancel_wait_hold_ms
            .map(|ms| Duration::from_millis(ms.min(CANCEL_WAIT_HOLD_MAX_MS))),
        drop_authorization_acks: drop_authorization_acks
            .and_then(|count| u32::try_from(count).ok())
            .unwrap_or(0),
    };
    run(path, holds).await;
}

/// Parse an integer in `1..=max` (hold milliseconds or a drop count).
fn parse_bounded(value: &std::ffi::OsStr, max: u64) -> Option<u64> {
    let n = value.to_str()?.parse::<u64>().ok()?;
    (1..=max).contains(&n).then_some(n)
}

async fn run(path: PathBuf, holds: dissect3d_engine::ExecutionTestHolds) {
    if let Err(error) = dissect3d_engine::run_execution_test_engine_with_holds(&path, holds).await {
        eprintln!(
            "execution test host startup or service failure: {}",
            error.safe_code()
        );
        std::process::exit(1);
    }
}

fn usage() {
    println!(
        "Usage: execution_test_host --data-root ABSOLUTE_PATH [--pre-receipt-hold-ms 1..=4500] [--cancel-wait-hold-ms 1..=10000] [--drop-authorization-acks 1..=4]"
    );
}
