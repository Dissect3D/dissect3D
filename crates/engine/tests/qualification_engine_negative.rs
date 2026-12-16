//! Worker failure settlement through the controlled execution host and authenticated API.
#![expect(
    clippy::unwrap_used,
    reason = "fixture setup failures fail the verifier"
)]

use dissect3d_api::{
    Client, ClientLimits, ConnectionMaterial, DiscoveryRecord, ExecutionJobState,
    ExecutionSubmissionBody, IdempotencyKey, ResultsQuery, SecretToken, decode_execution_request,
};
use dissect3d_platform::{
    OwnedRoot, ProbeCommand, ProbeExitStatus, RelativePath, RootPurpose, run_probe_process,
};
use serde_json::{Value, json};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn executable(directory: &Path, name: &str) -> PathBuf {
    directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn checked(binary: PathBuf, args: Vec<OsString>, env: &[(OsString, OsString)]) -> Vec<u8> {
    let output = run_probe_process(&ProbeCommand {
        executable: binary,
        args,
        env: env.to_vec(),
        timeout: Duration::from_secs(20),
        max_stdout_bytes: 262_144,
        max_stderr_bytes: 16_384,
    })
    .unwrap();
    assert_eq!(
        output.status,
        ProbeExitStatus::Exited(0),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.cleanup_confirmed && !output.stdout_truncated);
    output.stdout
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

fn fixture_client(profile: &Path, engine: &Path) -> Client {
    // The tool only opens the new test-owned CLI profile and the endpoint of
    // the exact fixture process above. Credentials never leave this process.
    let profile = OwnedRoot::open(profile, RootPurpose::ClientConfig).unwrap();
    let engine = OwnedRoot::open(engine, RootPurpose::EngineData).unwrap();
    let credential: Value = dissect3d_api::decode_json(
        &profile
            .read_file(&RelativePath::parse("credential.json").unwrap(), 16_384)
            .unwrap(),
    )
    .unwrap();
    let endpoint: DiscoveryRecord = dissect3d_api::decode_json(
        &engine
            .read_file(
                &RelativePath::parse("run/endpoint.json").unwrap(),
                dissect3d_api::MAX_DISCOVERY_BYTES,
            )
            .unwrap(),
    )
    .unwrap();
    Client::new(
        ConnectionMaterial::new(
            endpoint.base_url,
            endpoint.installation_id,
            endpoint.instance_id,
            serde_json::from_value(credential["client_id"].clone()).unwrap(),
            endpoint.trust_anchor_der,
            endpoint.trust_anchor_sha256.try_into().unwrap(),
            SecretToken::new(unhex(credential["secret_hex"].as_str().unwrap())).unwrap(),
        ),
        ClientLimits::default(),
    )
    .unwrap()
}

#[test]
#[ignore = "requires a dedicated evidence verifier target and configured Python"]
fn fallback_fails_without_retry_or_publication() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let target = PathBuf::from(
        std::env::var_os("DISSECT3D_D03_VERIFIER_TARGET").expect("evidence verifier target"),
    );
    let python = std::env::var_os("DISSECT3D_D03_PYTHON").expect("evidence verifier Python");
    let debug = target.join("debug");
    let examples = debug.join("examples");
    let workspace = tempfile::tempdir().unwrap();
    let data = workspace.path().join("engine");
    let profile = workspace.path().join("profile.json");
    let base_env: Vec<_> = std::env::vars_os()
        .filter(|(key, _)| {
            !key.to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("DISSECT3D_")
        })
        .collect();
    let cli_env = [
        base_env.clone(),
        vec![("DISSECT3D_CONFIG_FILE".into(), profile.as_os_str().into())],
    ]
    .concat();
    let fixture_worker = executable(&examples, "execution_fixture_worker");
    let mut prepare = vec![
        "prepare".into(),
        "--data-root".into(),
        data.as_os_str().into(),
        "--worker".into(),
        fixture_worker.into_os_string(),
    ];
    if cfg!(unix) {
        prepare.extend([
            "--guardian".into(),
            executable(&debug, "dissect3d-worker-guardian").into_os_string(),
        ]);
    }
    checked(
        executable(&examples, "execution_fixture_tool"),
        prepare,
        &base_env,
    );
    let package = repository.join("adapters/reference/image-part-count");
    let mut fixture = Running(
        Command::new(executable(&examples, "execution_test_host"))
            .current_dir(&repository)
            .env_clear()
            .envs(base_env.iter().cloned())
            .args([
                OsStr::new("--data-root"),
                data.as_os_str(),
                OsStr::new("--python-bin"),
                &python,
                OsStr::new("--catalog-package"),
                package.as_os_str(),
                OsStr::new("--inject-adapter-fault"),
                OsStr::new("undeclared_cpu_fallback"),
                OsStr::new("--disallow-undeclared-cpu-fallback"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let endpoint = data.join("run/endpoint.json");
    let startup = Instant::now() + Duration::from_secs(15);
    while !endpoint.is_file() {
        assert!(
            fixture.0.try_wait().unwrap().is_none(),
            "fixture exited before discovery"
        );
        assert!(Instant::now() < startup, "fixture did not become ready");
        std::thread::sleep(Duration::from_millis(40));
    }
    let cli = |args: &[&OsStr]| -> Value {
        let arguments = ["--json".into(), "--non-interactive".into()]
            .into_iter()
            .chain(args.iter().map(|arg| arg.to_os_string()))
            .collect();
        serde_json::from_slice(&checked(
            executable(&debug, "dissect3d"),
            arguments,
            &cli_env,
        ))
        .unwrap()
    };
    cli(&[
        OsStr::new("config"),
        OsStr::new("set"),
        OsStr::new("connection.data_root"),
        data.as_os_str(),
    ]);
    cli(&[
        "auth".as_ref(),
        "setup".as_ref(),
        "--execution-access".as_ref(),
    ]);
    // A deterministic 32 x 32 RGB PNG and the reference adapter's normal task.
    let png = "89504e470d0a1a0a0000000d4948445200000020000000200802000000fc18eda30000002a49444154789cedcd410900000804b08b6d30e318c6143e84c1fe4bf59c8a402010080402814020f8122c5f0d2079042ef9600000000049454e44ae426082";
    let bytes = unhex(png);
    let length = bytes.len() as u64;
    let client = fixture_client(&workspace.path().join("profile.json.state"), &data);
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let input = client
            .create_execution_input(std::io::Cursor::new(bytes), length, "image/png")
            .await
            .unwrap();
        let definition = serde_json::to_vec(&json!({
            "api_version": "1.0", "support_ref": "ref.image-part-count@1.0",
            "task": {"id": "ref.image-to-parts-count", "version": "1.0"},
            "runtime_ref": "test.python-cpu@1.0", "variant": "cpu-ref",
            "inputs": {"image": [{"input_id": input.identity.input_id}]},
            "parameters": {"num_parts": 3, "image_preparation": "none"},
            "required_features": ["job_execution.we-0.1"], "evaluation_consent": false,
            "execution": {"timeout_ms": 20_000},
        }))
        .unwrap();
        let request =
            ExecutionSubmissionBody::fresh(&decode_execution_request(&definition).unwrap())
                .unwrap();
        let key = IdempotencyKey::parse("d03-fallback-settlement").unwrap();
        let accepted = client.submit_execution_job(&key, &request).await.unwrap();
        let until = Instant::now() + Duration::from_secs(25);
        let summary = loop {
            let snapshot = client.execution_job(&accepted.job_id).await.unwrap();
            if !matches!(
                snapshot.summary.state,
                ExecutionJobState::Queued
                    | ExecutionJobState::Running
                    | ExecutionJobState::CancelRequested
            ) {
                break snapshot.summary;
            }
            assert!(Instant::now() < until, "fallback job did not settle");
            tokio::time::sleep(Duration::from_millis(35)).await;
        };
        assert_eq!(summary.state, ExecutionJobState::Failed);
        let outcome = summary.outcome.unwrap();
        assert_eq!(
            (outcome.code.as_str(), outcome.retryable),
            ("undeclared_cpu_fallback", false)
        );
        assert!(summary.result_ids.is_empty());
        assert_eq!(
            summary.cleanup.status,
            dissect3d_api::CleanupStatus::Confirmed
        );
        assert!(
            client
                .results(ResultsQuery::default())
                .await
                .unwrap()
                .items
                .is_empty()
        );
    });
    let stopped = cli(&["engine".as_ref(), "stop".as_ref()]);
    assert_eq!(stopped["data"]["process_exit_confirmed"], true);
    assert!(fixture.0.wait().unwrap().success());
}
