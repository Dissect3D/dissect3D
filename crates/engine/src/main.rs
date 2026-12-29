use std::path::PathBuf;
use std::process::ExitCode;

use dissect3d_engine::EngineDeployment;

fn main() -> ExitCode {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == "--uninstall-data")
    {
        return dissect3d_engine::uninstall_data(false);
    }
    // Handle probe and offline identity/deployment flags before creating a Tokio runtime.
    let mut args = std::env::args_os().skip(1);
    if let Some(flag) = args.next()
        && args.next().is_none()
    {
        if flag == dissect3d_engine::INTERNAL_DEVICE_PROBE_FLAG {
            return dissect3d_engine::run_internal_device_probe();
        }
        if flag == "--version" {
            println!("dissect3d-engine {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        if flag == "--help" {
            println!(
                "Usage: dissect3d-engine [--version | --verify-deployment | --verify-packaged-deployment | --data-root ABSOLUTE_PATH]"
            );
            return ExitCode::SUCCESS;
        }
        let verification = if flag == "--verify-deployment" {
            Some(dissect3d_engine::verify_deployment())
        } else if flag == "--verify-packaged-deployment" {
            Some(dissect3d_engine::verify_current_packaged_deployment())
        } else {
            None
        };
        if let Some(verification) = verification {
            return match verification {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("deployment verification failed: {}", error.safe_code());
                    ExitCode::FAILURE
                }
            };
        }
    }
    let deployment = match EngineDeployment::acquire() {
        Ok(deployment) => deployment,
        Err(error) => {
            eprintln!("engine startup or service failure: {}", error.safe_code());
            return ExitCode::FAILURE;
        }
    };
    serve(&deployment)
}

#[tokio::main]
async fn serve(deployment: &EngineDeployment) -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(flag) = args.next() else {
        eprintln!("engine requires --data-root ABSOLUTE_PATH");
        return ExitCode::from(2);
    };
    if flag != "--data-root" {
        eprintln!("engine accepts only --data-root ABSOLUTE_PATH");
        return ExitCode::from(2);
    }
    let Some(path) = args.next() else {
        eprintln!("engine requires an absolute data root");
        return ExitCode::from(2);
    };
    if let Some(extra) = args.next() {
        if extra == "--maintenance" {
            let values: Vec<_> = args.collect();
            if let [kind, id, mode] = values.as_slice()
                && let (Some(kind), Some(id), Some(mode)) =
                    (kind.to_str(), id.to_str(), mode.to_str())
                && matches!(mode, "--preview" | "--yes")
            {
                return maintenance(std::path::Path::new(&path), kind, id, mode == "--yes");
            }
        }
        eprintln!("engine accepts only --data-root ABSOLUTE_PATH");
        return ExitCode::from(2);
    }
    let data_root = PathBuf::from(path);
    if let Err(error) = dissect3d_engine::run_engine_with_guard(&data_root, deployment).await {
        eprintln!("engine startup or service failure: {}", error.safe_code());
        // Return through the runtime so any remaining owned native cleanup
        // can finish even after the engine reported a failed shutdown.
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn maintenance(path: &std::path::Path, kind: &str, id: &str, apply: bool) -> ExitCode {
    use dissect3d_engine::{CoreError, InputRetention, Store};
    use dissect3d_platform::{OwnedRoot, PlatformError, RootPurpose};
    use serde_json::{Value, json};
    let blocker = |error| match error {
        CoreError::Platform(PlatformError::Busy) | CoreError::Busy => "exclusive_access_required",
        CoreError::StoreIncompatible => "store_incompatible",
        CoreError::NotFound => "unknown_target",
        CoreError::InvalidStore => "invalid_store",
        _ => "maintenance_failed",
    };
    let run = || -> Result<Value, &'static str> {
        let root = OwnedRoot::open(path, RootPurpose::EngineData).map_err(|_| "invalid_root")?;
        if kind == "retention" {
            let requested = match id {
                "show" if !apply => None,
                "keep" => Some(InputRetention::Keep),
                value => Some(InputRetention::Days(
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|n| (1..=InputRetention::MAX_DAYS).contains(n))
                        .ok_or("invalid_retention")?,
                )),
            };
            let (current, preview) = if apply {
                let requested = requested.ok_or("invalid_retention")?;
                Store::set_input_retention(&root, requested).map_err(blocker)?;
                (requested, None)
            } else {
                let preview = Store::preview_input_retention(root, requested).map_err(blocker)?;
                (preview.current, Some(preview))
            };
            let describe = |policy| match policy {
                InputRetention::Keep => json!("keep"),
                InputRetention::Days(days) => json!(days),
            };
            return Ok(json!({
                "current_days": describe(current),
                "preview": preview.map(|p| json!({
                    "eligible_captures": p.eligible_captures, "eligible_bytes": p.eligible_bytes,
                    "active_job_captures": p.active_job_captures,
                    "unconfirmed_cleanup_captures": p.unconfirmed_cleanup_captures,
                    "pending_deletion_captures": p.pending_deletion_captures,
                })),
                "requested_days": describe(requested.unwrap_or(current)), "applied": apply,
                "notice": "Expired captures cannot be reused for new submissions or linked retries. Receipts, results and exports are preserved."
            }));
        }
        if !matches!(kind, "model" | "runtime") || id.is_empty() {
            return Err("invalid_target");
        }
        dissect3d_engine::remove_installation(root, kind, id, apply).map_err(blocker)
    };
    match run() {
        Ok(report) => {
            println!("{report}");
            if apply && report["blocked"] == true {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(reason) => {
            println!("{}", json!({"blocked":true, "blockers":[reason]}));
            ExitCode::FAILURE
        }
    }
}
