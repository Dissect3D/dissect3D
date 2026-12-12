//! Isolated execution host for the explicitly prepared r2 package (WE-P06,
//! WE-P09, WE-P11.1, FEAT-07a). Prepare its data root first with
//! `execution_fixture_tool`. FEAT-15 adds the `C-06` flags: `--python-bin`,
//! `--catalog-package`, the fallback and network guards and the deterministic
//! fault and manifest-feature injections for the shared Python adapter host.
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const PRE_RECEIPT_HOLD_MAX_MS: u64 = 4_500;
const CANCEL_WAIT_HOLD_MAX_MS: u64 = 10_000;
const DROP_AUTHORIZATION_ACKS_MAX: u64 = 4;
const PROBE_TIMEOUT_MAX_MS: u64 = 60_000;
const RECLAMATION_TIMEOUT_MAX_MS: u64 = 60_000;
const PROBE_ARGS_MAX: usize = 16;
const FAIL_CODE_MAX_BYTES: usize = 64;
const CATALOG_PACKAGES_MAX: usize = 16;
const FEATURE_MAX_BYTES: usize = 128;
/// Deterministic reference-adapter faults (`C-06`).
const ADAPTER_FAULTS: &[&str] = &[
    "missing_part",
    "placeholder_single_vertex",
    "zero_area_triangle",
    "worker_failed_part",
    "segmentation_overlap",
    "segmentation_oob_face",
    "segmentation_omitted_face",
    "outbound_network_connect",
    "offline_dependency_missing",
    "undeclared_cpu_fallback",
    "cancel_wait",
];

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // A probe child queries the driver and exits before any runtime exists.
    if args.len() == 1 && args[0] == dissect3d_engine::INTERNAL_DEVICE_PROBE_FLAG {
        return dissect3d_engine::run_internal_device_probe();
    }
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    if args.len() == 1 && args[0] == "--help" {
        usage();
        return ExitCode::SUCCESS;
    }
    match parse(&args) {
        Ok((path, holds, resources, adapters, polling_contract, witness_gates)) => serve(
            path,
            holds,
            resources,
            adapters,
            polling_contract,
            witness_gates,
        ),
        Err(message) => {
            if let Some(message) = message {
                eprintln!("{message}");
            } else {
                usage();
            }
            ExitCode::from(2)
        }
    }
}

type Parsed = (
    PathBuf,
    dissect3d_engine::ExecutionTestHolds,
    dissect3d_engine::ExecutionResourceConfig,
    dissect3d_engine::TestAdapterHostConfig,
    bool,
    bool,
);

/// Parse the host flags; `Err(None)` asks for the usage text.
fn parse(args: &[OsString]) -> Result<Parsed, Option<&'static str>> {
    let mut data_root: Option<PathBuf> = None;
    let mut pre_receipt_hold_ms: Option<u64> = None;
    let mut cancel_wait_hold_ms: Option<u64> = None;
    let mut drop_authorization_acks: Option<u64> = None;
    let mut resources = dissect3d_engine::ExecutionResourceConfig::default();
    let mut adapters = dissect3d_engine::TestAdapterHostConfig::default();
    let mut polling_contract = false;
    let mut witness_gates = false;
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        let Some(flag) = flag.to_str() else {
            return Err(None);
        };
        if flag == "--polling-contract" {
            if std::mem::replace(&mut polling_contract, true) {
                return Err(None);
            }
            continue;
        }
        if flag == "--native-witness-gates" {
            if std::mem::replace(&mut witness_gates, true) {
                return Err(None);
            }
            continue;
        }
        if flag == "--conformance-evidence" {
            if std::mem::replace(&mut adapters.conformance_evidence, true) {
                return Err(None);
            }
            continue;
        }
        if flag == "--disallow-undeclared-cpu-fallback" || flag == "--network-denied" {
            let slot = if flag == "--network-denied" {
                &mut adapters.network_denied
            } else {
                &mut adapters.disallow_undeclared_cpu_fallback
            };
            if std::mem::replace(slot, true) {
                return Err(None);
            }
            continue;
        }
        if flag == "--device-probe-strict-identity" {
            if std::mem::replace(&mut resources.strict_probe_identity, true) {
                return Err(None);
            }
            continue;
        }
        if flag == "--fixture-python-cuda-mismatch" {
            if std::mem::replace(&mut adapters.fixture_cuda_mismatch, true) {
                return Err(None);
            }
            continue;
        }
        if flag == "--fixture-hold-idle-loaded" {
            if resources.hold_idle_loaded {
                return Err(None);
            }
            resources.hold_idle_loaded = true;
            continue;
        }
        if flag == "--fixture-live-idle" {
            if std::mem::replace(&mut resources.live_idle, true) {
                return Err(None);
            }
            continue;
        }
        let Some(value) = iter.next() else {
            return Err(None);
        };
        match flag {
            "--data-root" => {
                let path = PathBuf::from(value);
                if !path.is_absolute() || data_root.replace(path).is_some() {
                    return Err(Some(
                        "execution test host requires one absolute --data-root",
                    ));
                }
            }
            "--pre-receipt-hold-ms" => {
                let ms = parse_bounded(value, PRE_RECEIPT_HOLD_MAX_MS)
                    .ok_or(Some("--pre-receipt-hold-ms must be an integer in 1..=4500"))?;
                set_once(&mut pre_receipt_hold_ms, ms)?;
            }
            "--cancel-wait-hold-ms" => {
                let ms = parse_bounded(value, CANCEL_WAIT_HOLD_MAX_MS).ok_or(Some(
                    "--cancel-wait-hold-ms must be an integer in 1..=10000",
                ))?;
                set_once(&mut cancel_wait_hold_ms, ms)?;
            }
            "--drop-authorization-acks" => {
                let count = parse_bounded(value, DROP_AUTHORIZATION_ACKS_MAX).ok_or(Some(
                    "--drop-authorization-acks must be an integer in 1..=4",
                ))?;
                set_once(&mut drop_authorization_acks, count)?;
            }
            "--device-probe-cmd" => {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err(Some("--device-probe-cmd must be an absolute path"));
                }
                set_once(&mut resources.probe_cmd, path)?;
            }
            "--device-probe-arg" => {
                if resources.probe_args.len() == PROBE_ARGS_MAX {
                    return Err(Some("at most 16 --device-probe-arg values are accepted"));
                }
                resources.probe_args.push(value.clone());
            }
            "--device-probe-timeout-ms" => {
                let ms = parse_bounded(value, PROBE_TIMEOUT_MAX_MS).ok_or(Some(
                    "--device-probe-timeout-ms must be an integer in 1..=60000",
                ))?;
                set_once(&mut resources.probe_timeout_ms, ms)?;
            }
            "--reclamation-timeout-ms" => {
                let ms = parse_bounded(value, RECLAMATION_TIMEOUT_MAX_MS).ok_or(Some(
                    "--reclamation-timeout-ms must be an integer in 1..=60000",
                ))?;
                set_once(&mut resources.reclamation_timeout_ms, ms)?;
            }
            "--fixture-require-device" => {
                let device = value
                    .to_str()
                    .filter(|device| is_device_id(device))
                    .ok_or(Some("--fixture-require-device must be cuda:N or mps:N"))?;
                set_once(&mut resources.require_device, device.to_owned())?;
            }
            "--fixture-idle-peer-device" => {
                let device = value
                    .to_str()
                    .filter(|device| is_device_id(device))
                    .ok_or(Some("--fixture-idle-peer-device must be cuda:N or mps:N"))?;
                set_once(&mut resources.idle_peer_device, device.to_owned())?;
            }
            "--fixture-required-vram-bytes" => {
                let bytes = parse_bounded(value, i64::MAX as u64).ok_or(Some(
                    "--fixture-required-vram-bytes must be a positive integer",
                ))?;
                set_once(&mut resources.required_vram_bytes, bytes)?;
            }
            "--fixture-fail-worker-code-once" => {
                let code = value
                    .to_str()
                    .filter(|code| is_safe_code(code))
                    .ok_or(Some(
                        "--fixture-fail-worker-code-once must match [a-z0-9_]{1,64}",
                    ))?;
                set_once(&mut resources.fail_worker_code_once, code.to_owned())?;
            }
            "--python-bin" => {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err(Some("--python-bin must be an absolute path"));
                }
                set_once(&mut adapters.python_bin, path)?;
            }
            "--catalog-package" => {
                let path = PathBuf::from(value);
                if !path.is_absolute() || adapters.catalog_packages.len() == CATALOG_PACKAGES_MAX {
                    return Err(Some(
                        "--catalog-package takes at most 16 absolute directories",
                    ));
                }
                adapters.catalog_packages.push(path);
            }
            "--inject-adapter-fault" => {
                let fault = value
                    .to_str()
                    .filter(|fault| ADAPTER_FAULTS.contains(fault))
                    .ok_or(Some("--inject-adapter-fault names an unknown fault"))?;
                set_once(&mut adapters.inject_adapter_fault, fault.to_owned())?;
            }
            "--inject-manifest-required-feature" => {
                let feature = value
                    .to_str()
                    .filter(|feature| is_feature_id(feature))
                    .ok_or(Some(
                        "--inject-manifest-required-feature must match [a-z0-9_.-]{1,128}",
                    ))?;
                set_once(
                    &mut adapters.inject_manifest_required_feature,
                    feature.to_owned(),
                )?;
            }
            _ => return Err(None),
        }
    }
    let path = data_root.ok_or(Some(
        "execution test host requires --data-root ABSOLUTE_PATH",
    ))?;
    if !adapters.catalog_packages.is_empty() && adapters.python_bin.is_none() {
        return Err(Some("--catalog-package requires --python-bin"));
    }
    if resources.probe_cmd.is_none() && !resources.probe_args.is_empty() {
        return Err(Some("--device-probe-arg requires --device-probe-cmd"));
    }
    if resources.probe_cmd.is_none() && resources.strict_probe_identity {
        return Err(Some(
            "--device-probe-strict-identity requires --device-probe-cmd",
        ));
    }
    if adapters.fixture_cuda_mismatch
        && (!resources.strict_probe_identity
            || !resources
                .require_device
                .as_deref()
                .is_some_and(|id| id.starts_with("cuda:"))
            || adapters.catalog_packages.is_empty())
    {
        return Err(Some(
            "--fixture-python-cuda-mismatch requires a strict synthetic CUDA probe and a Python package",
        ));
    }
    let resource_fixture = resources.required_vram_bytes.is_some()
        || resources.fail_worker_code_once.is_some()
        || resources.hold_idle_loaded
        || resources.live_idle;
    if resources.live_idle && (!resources.strict_probe_identity || resources.hold_idle_loaded) {
        return Err(Some(
            "--fixture-live-idle requires a strict synthetic probe and its own idle allocation",
        ));
    }
    if resources.idle_peer_device.is_some()
        && (!resources.live_idle || resources.idle_peer_device == resources.require_device)
    {
        return Err(Some(
            "--fixture-idle-peer-device requires --fixture-live-idle and another device",
        ));
    }
    if resource_fixture && resources.require_device.is_none() {
        return Err(Some(
            "fixture resource flags require --fixture-require-device",
        ));
    }
    let holds = dissect3d_engine::ExecutionTestHolds {
        pre_receipt_hold: pre_receipt_hold_ms
            .map(|ms| Duration::from_millis(ms.min(PRE_RECEIPT_HOLD_MAX_MS))),
        cancel_wait_hold: cancel_wait_hold_ms
            .map(|ms| Duration::from_millis(ms.min(CANCEL_WAIT_HOLD_MAX_MS))),
        drop_authorization_acks: drop_authorization_acks
            .and_then(|count| u32::try_from(count).ok())
            .unwrap_or(0),
    };
    // The witness host composes the default resources and adapters only.
    let witness_flags = [
        "--data-root",
        "--polling-contract",
        "--native-witness-gates",
        "--pre-receipt-hold-ms",
        "--cancel-wait-hold-ms",
        "--drop-authorization-acks",
    ];
    if witness_gates
        && (!polling_contract
            || args
                .iter()
                .filter_map(|arg| arg.to_str())
                .any(|arg| arg.starts_with("--") && !witness_flags.contains(&arg)))
    {
        return Err(Some(
            "--native-witness-gates requires --polling-contract and no resource or adapter flags",
        ));
    }
    Ok((
        path,
        holds,
        resources,
        adapters,
        polling_contract,
        witness_gates,
    ))
}

/// Store a flag value given at most once.
fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), Option<&'static str>> {
    if slot.replace(value).is_some() {
        return Err(None);
    }
    Ok(())
}

/// Parse an integer in `1..=max`.
fn parse_bounded(value: &OsStr, max: u64) -> Option<u64> {
    let n = value.to_str()?.parse::<u64>().ok()?;
    (1..=max).contains(&n).then_some(n)
}

/// `cuda:N` or `mps:N` with one to three decimal digits.
fn is_device_id(value: &str) -> bool {
    let index = value
        .strip_prefix("cuda:")
        .or_else(|| value.strip_prefix("mps:"));
    index.is_some_and(|index| {
        (1..=3).contains(&index.len()) && index.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn is_feature_id(value: &str) -> bool {
    (1..=FEATURE_MAX_BYTES).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

fn is_safe_code(value: &str) -> bool {
    (1..=FAIL_CODE_MAX_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[tokio::main]
async fn serve(
    path: PathBuf,
    holds: dissect3d_engine::ExecutionTestHolds,
    resources: dissect3d_engine::ExecutionResourceConfig,
    adapters: dissect3d_engine::TestAdapterHostConfig,
    polling_contract: bool,
    witness_gates: bool,
) -> ExitCode {
    let served = if witness_gates {
        dissect3d_engine::run_execution_test_engine_with_native_witness_gates(&path, holds).await
    } else {
        dissect3d_engine::run_execution_test_engine_with_polling_fixture(
            &path,
            holds,
            resources,
            adapters,
            polling_contract,
        )
        .await
    };
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "execution test host startup or service failure: {}",
                error.safe_code()
            );
            ExitCode::FAILURE
        }
    }
}

fn usage() {
    println!(
        "Usage: execution_test_host --data-root ABSOLUTE_PATH [--polling-contract [--native-witness-gates]] [--pre-receipt-hold-ms 1..=4500] \
         [--cancel-wait-hold-ms 1..=10000] [--drop-authorization-acks 1..=4] \
         [--device-probe-cmd ABSOLUTE_PATH [--device-probe-arg ARG]... [--device-probe-strict-identity]] \
         [--device-probe-timeout-ms 1..=60000] [--reclamation-timeout-ms 1..=60000] \
         [--fixture-require-device cuda:N|mps:N [--fixture-required-vram-bytes BYTES] \
         [--fixture-fail-worker-code-once CODE] [--fixture-hold-idle-loaded | --fixture-live-idle [--fixture-idle-peer-device ID]]]          [--python-bin ABSOLUTE_PATH [--catalog-package ABSOLUTE_DIR]...]          [--disallow-undeclared-cpu-fallback] [--network-denied]          [--inject-adapter-fault NAME] [--inject-manifest-required-feature FEATURE]          [--fixture-python-cuda-mismatch]"
    );
}
