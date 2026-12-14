//! Typed input arguments and local request files across submission and execution commands.

#![expect(
    clippy::expect_used,
    reason = "Outside-in CLI boundary test requires fixture setup to succeed"
)]

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn run_cli(config: &Path, args: &[&str]) -> (Option<i32>, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
        .args(args)
        .arg("--json")
        .env("DISSECT3D_CONFIG_FILE", config)
        .output()
        .expect("spawn dissect3d");
    let envelope: Value =
        serde_json::from_slice(&output.stdout).expect("single CLI JSON envelope on stdout");
    (output.status.code(), envelope)
}

#[test]
#[ignore = "Requires typed input support in the CLI"]
fn typed_input_passes_local_validation_for_submit_and_run() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config = temp.path().join("profile.json");
    fs::write(&config, b"{}").expect("config");

    for base in [vec!["jobs", "submit"], vec!["run", "--detach"], vec!["run"]] {
        let mut args = base;
        args.extend([
            "--model",
            "ref.image-part-count@1.0",
            "--typed-input",
            "image=image/png=sample.png",
        ]);
        let (code, envelope) = run_cli(&config, &args);
        assert_eq!(
            code,
            Some(3),
            "--typed-input must pass local validation and reach engine connection (exit 3) for {args:?}; got {code:?} {envelope}"
        );
        assert_eq!(envelope["error"]["category"], "engine_unavailable");
        assert!(!temp.path().join("profile.json.state").exists());
    }
}

#[test]
#[ignore = "Requires typed input support in the CLI"]
fn mixed_input_arguments_with_equals_pass_local_validation() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config = temp.path().join("profile.json");
    fs::write(&config, b"{}").expect("config");

    // Interleave --typed-input BEFORE --input (and reverse) with '=' inside PATH.
    for args in [
        vec![
            "jobs",
            "submit",
            "--model",
            "ref.image-part-count@1.0",
            "--typed-input",
            "image=image/png=dir/a=b=c.png",
            "--input",
            "image=second=legacy.png",
        ],
        vec![
            "jobs",
            "submit",
            "--model",
            "ref.image-part-count@1.0",
            "--input",
            "image=first=legacy.png",
            "--typed-input",
            "image=image/png=dir/a=b=c.png",
        ],
    ] {
        let (code, envelope) = run_cli(&config, &args);
        assert_eq!(
            code,
            Some(3),
            "interleaved --typed-input and --input with '=' in path must pass local validation; got {code:?} {envelope}"
        );
        assert_eq!(envelope["error"]["category"], "engine_unavailable");
        assert!(!temp.path().join("profile.json.state").exists());
    }
}

#[test]
#[ignore = "Requires CLI request file version 1.2"]
fn request_v1_2_passes_local_validation_for_submit_and_run() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config = temp.path().join("profile.json");
    fs::write(&config, b"{}").expect("config");

    let req_without_exec = temp.path().join("request-v1.2-no-exec.json");
    fs::write(
        &req_without_exec,
        br#"{
            "cli_request_version": "1.2",
            "model": "ref.image-part-count@1.0",
            "task": {"id": "ref.image-to-parts-count", "version": "1.0"},
            "inputs": {
                "image": [
                    {"path": "a=b.png", "media_type": "image/png"},
                    {"path": "legacy.bin"}
                ]
            },
            "parameters": {"num_parts": 2, "image_preparation": "none"},
            "required_features": [],
            "evaluation_consent": false
        }"#,
    )
    .expect("write v1.2 request without execution");

    let req_with_exec = temp.path().join("request-v1.2-with-exec.json");
    fs::write(
        &req_with_exec,
        br#"{
            "cli_request_version": "1.2",
            "model": "ref.image-part-count@1.0",
            "task": {"id": "ref.image-to-parts-count", "version": "1.0"},
            "inputs": {
                "image": [
                    {"path": "a=b.png", "media_type": "image/png"}
                ]
            },
            "parameters": {"num_parts": 2, "image_preparation": "none"},
            "required_features": [],
            "evaluation_consent": false,
            "execution": {"timeout_ms": 60000}
        }"#,
    )
    .expect("write v1.2 request with execution");

    for req_path in [&req_without_exec, &req_with_exec] {
        let req_str = req_path.to_str().expect("utf8 path");
        for args in [
            vec!["jobs", "submit", "--request", req_str],
            vec!["run", "--detach", "--request", req_str],
            vec!["run", "--request", req_str],
        ] {
            let (code, envelope) = run_cli(&config, &args);
            assert_eq!(
                code,
                Some(3),
                "cli_request_version 1.2 must pass local validation on {args:?}; got {code:?} {envelope}"
            );
            assert_eq!(envelope["error"]["category"], "engine_unavailable");
            assert!(!temp.path().join("profile.json.state").exists());
        }
    }
}

#[test]
fn strict_v1_0_and_v1_1_readers_reject_media_type_before_upload() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config = temp.path().join("profile.json");
    fs::write(&config, b"{}").expect("config");

    // Each fixture is schema-valid for its version EXCEPT for the single forbidden field under test.
    let cases = [
        (
            "v1_0_with_media_type.json",
            br#"{
                "cli_request_version": "1.0",
                "model": "m",
                "inputs": {"image": [{"path": "a.png", "media_type": "image/png"}]},
                "parameters": {},
                "required_features": [],
                "evaluation_consent": false
            }"#
            .as_slice(),
        ),
        (
            "v1_1_with_media_type.json",
            br#"{
                "cli_request_version": "1.1",
                "model": "m",
                "inputs": {"image": [{"path": "a.png", "media_type": "image/png"}]},
                "parameters": {},
                "required_features": [],
                "evaluation_consent": false
            }"#
            .as_slice(),
        ),
        (
            "v1_0_with_execution.json",
            br#"{
                "cli_request_version": "1.0",
                "model": "m",
                "inputs": {"image": [{"path": "a.png"}]},
                "parameters": {},
                "required_features": [],
                "evaluation_consent": false,
                "execution": {"timeout_ms": 1000}
            }"#
            .as_slice(),
        ),
    ];

    for (name, body) in cases {
        let request = temp.path().join(name);
        fs::write(&request, body).expect("write request fixture");
        let req_str = request.to_str().expect("utf8 path");
        for args in [
            vec!["jobs", "submit", "--request", req_str],
            vec!["run", "--detach", "--request", req_str],
            vec!["run", "--request", req_str],
        ] {
            let (code, envelope) = run_cli(&config, &args);
            assert_eq!(
                code,
                Some(2),
                "strict reader must reject {name} on {args:?}"
            );
            assert_eq!(envelope["error"]["category"], "usage_error");
            assert!(!temp.path().join("profile.json.state").exists());
        }
    }
}

#[test]
fn malformed_definitions_and_null_media_type_reject_before_upload() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config = temp.path().join("profile.json");
    fs::write(&config, b"{}").expect("config");

    let valid_v1_0_req = temp.path().join("valid_v1_0.json");
    fs::write(
        &valid_v1_0_req,
        br#"{
            "cli_request_version": "1.0",
            "model": "m",
            "inputs": {"image": [{"path": "a.png"}]},
            "parameters": {},
            "required_features": [],
            "evaluation_consent": false
        }"#,
    )
    .expect("write valid v1.0 fixture");

    // Each negative v1.2 fixture is schema-valid EXCEPT for the single defect under test.
    let null_media_req = temp.path().join("v1_2_null_media.json");
    fs::write(
        &null_media_req,
        br#"{
            "cli_request_version": "1.2",
            "model": "m",
            "inputs": {"image": [{"path": "a.png", "media_type": null}]},
            "parameters": {},
            "required_features": [],
            "evaluation_consent": false
        }"#,
    )
    .expect("write null media fixture");

    let param_media_req = temp.path().join("v1_2_param_media.json");
    fs::write(
        &param_media_req,
        br#"{
            "cli_request_version": "1.2",
            "model": "m",
            "inputs": {"image": [{"path": "a.png", "media_type": "image/png; charset=utf-8"}]},
            "parameters": {},
            "required_features": [],
            "evaluation_consent": false
        }"#,
    )
    .expect("write param media fixture");

    let dup_key_req = temp.path().join("v1_2_dup_key.json");
    fs::write(
        &dup_key_req,
        br#"{
            "cli_request_version": "1.2",
            "model": "m",
            "inputs": {"image": [{"path": "a.png", "media_type": "image/png", "media_type": "image/jpeg"}]},
            "parameters": {},
            "required_features": [],
            "evaluation_consent": false
        }"#,
    )
    .expect("write dup key fixture");

    for args in [
        vec![
            "jobs",
            "submit",
            "--request",
            null_media_req.to_str().expect("utf8"),
        ],
        vec![
            "jobs",
            "submit",
            "--request",
            param_media_req.to_str().expect("utf8"),
        ],
        vec![
            "jobs",
            "submit",
            "--request",
            dup_key_req.to_str().expect("utf8"),
        ],
        vec![
            "jobs",
            "submit",
            "--model",
            "m",
            "--typed-input",
            "image=image/png",
        ],
        vec![
            "jobs",
            "submit",
            "--model",
            "m",
            "--typed-input",
            "=image/png=a.png",
        ],
        vec![
            "jobs",
            "submit",
            "--model",
            "m",
            "--typed-input",
            "image==a.png",
        ],
        vec![
            "jobs",
            "submit",
            "--model",
            "m",
            "--typed-input",
            "image=image/png;x=1=a.png",
        ],
        vec![
            "jobs",
            "submit",
            "--model",
            "m",
            "--typed-input",
            "image=image/png=",
        ],
        vec![
            "jobs",
            "submit",
            "--request",
            valid_v1_0_req.to_str().expect("utf8"),
            "--typed-input",
            "image=image/png=a.png",
        ],
    ] {
        let (code, envelope) = run_cli(&config, &args);
        assert_eq!(code, Some(2), "malformed definition must exit 2: {args:?}");
        assert_eq!(envelope["error"]["category"], "usage_error");
        assert!(!temp.path().join("profile.json.state").exists());
    }
}

#[test]
#[ignore = "Requires a connected engine fixture that accepts PNG inputs and reports resolved input order"]
fn connected_png_admission_order_gating_mislabeled_and_wrong_role() {}

#[test]
#[ignore = "Requires a connected typed-input fixture to check replay and conflicts after a media type change"]
fn connected_exact_replay_and_changed_media_conflict() {}

#[test]
#[ignore = "Requires a connected typed-input fixture to recover after deleting the source file"]
fn connected_recovery_replays_stored_bytes_after_source_deleted() {}
