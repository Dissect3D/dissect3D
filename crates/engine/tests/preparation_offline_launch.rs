//! The normal binary rejects test-only launch arguments.
use dissect3d_api::{BootstrapAddress, DiscoveryRecord, EnrollmentReceipt, decode_json};
use dissect3d_platform::{BootstrapEndpoint, connect_bootstrap, current_owner_identity};
use serde_json::{Value, json};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn normal_binary_refuses_controlled_catalog_and_worker_flags() {
    let engine = env!("CARGO_BIN_EXE_dissect3d-engine");
    for flag in ["--catalog-package", "--python-bin", "--network-denied"] {
        let output = std::process::Command::new(engine)
            .arg(flag)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{flag}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("engine accepts only --data-root"),
            "{flag}"
        );
    }
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[tokio::test]
async fn normal_binary_has_authenticated_empty_catalog_and_refuses_jobs() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("engine");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_dissect3d-engine"))
            .arg("--data-root")
            .arg(&root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(12);
    let discovery = loop {
        if let Ok(bytes) = std::fs::read(root.join("run/endpoint.json"))
            && let Ok(record) = decode_json::<DiscoveryRecord>(&bytes)
            && record.process.pid == process.0.id()
        {
            break record;
        }
        assert!(process.0.try_wait().unwrap().is_none());
        assert!(
            Instant::now() < deadline,
            "normal binary did not publish readiness"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let endpoint = match &discovery.bootstrap_endpoint {
        BootstrapAddress::Unix { path } => BootstrapEndpoint::Unix { path: path.into() },
        BootstrapAddress::WindowsPipe { name } => {
            BootstrapEndpoint::WindowsPipe { name: name.clone() }
        }
    };
    let mut bootstrap = connect_bootstrap(
        &endpoint,
        &current_owner_identity().unwrap(),
        Duration::from_secs(3),
    )
    .unwrap();
    let secret = "42".repeat(32);
    let client_id = format!("cli_{}", "42".repeat(16));
    bootstrap
        .write_frame(
            &serde_json::to_vec(&json!({
                "kind": "enroll_submission", "bootstrap_version": "1.0",
                "installation_id": discovery.installation_id, "instance_id": discovery.instance_id,
                "enrollment_id": format!("enr_{}", "42".repeat(16)),
                "client_id": client_id, "client_kind": "cli", "secret_hex": secret,
            }))
            .unwrap(),
        )
        .unwrap();
    let _: EnrollmentReceipt = decode_json(&bootstrap.read_frame().unwrap()).unwrap();
    drop(bootstrap);
    let http = reqwest::Client::builder()
        .https_only(true)
        .tls_certs_only([reqwest::Certificate::from_der(&discovery.trust_anchor_der).unwrap()])
        .no_proxy()
        .build()
        .unwrap();
    let token = format!("{client_id}.{secret}");
    for path in ["/v1/info", "/v1/models", "/v1/runtimes"] {
        let response = http
            .get(format!("{}{path}", discovery.base_url))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let value: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
        if path == "/v1/info" {
            assert_eq!(value["preparation"].as_object().unwrap().len(), 3);
            assert_eq!(value["submission"]["dispatch_enabled"], false);
        } else {
            assert_eq!(value["items"], json!([]));
        }
    }
    let job = json!({
        "api_version": "1.0", "support_ref": "ref.image-part-count@1.0",
        "task": {"id":"ref.image-to-parts-count", "version":"1.0"},
        "inputs":{"image":[{"input_id":format!("inp_{}", "42".repeat(16))}]},
        "parameters":{"num_parts":2}, "required_features":[], "evaluation_consent":false,
    });
    let response = http
        .post(format!("{}/v1/jobs", discovery.base_url))
        .bearer_auth(&token)
        .header("Idempotency-Key", "normal-unprepared")
        .header("Content-Type", "application/json")
        .body(job.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 409);
    let error: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "not_prepared");
    let response = http
        .get(format!("{}/v1/jobs", discovery.base_url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let jobs: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(jobs["items"], json!([]));
    assert!(!root.join("execution").join("attempts").exists());

    let client = dissect3d_api::Client::new(
        dissect3d_api::ConnectionMaterial::new(
            discovery.base_url,
            discovery.installation_id,
            discovery.instance_id,
            dissect3d_api::ClientId::parse(client_id).unwrap(),
            discovery.trust_anchor_der,
            discovery.trust_anchor_sha256.try_into().unwrap(),
            dissect3d_api::SecretToken::new(vec![0x42; 32]).unwrap(),
        ),
        Default::default(),
    )
    .unwrap();
    client
        .shutdown(dissect3d_api::IdempotencyKey::parse("normal-offline-stop").unwrap())
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(exit) = process.0.try_wait().unwrap() {
            assert!(exit.success());
            break;
        }
        assert!(Instant::now() < deadline, "normal binary did not shut down");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
