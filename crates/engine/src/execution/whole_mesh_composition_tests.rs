use super::*;
use dissect3d_api::{
    GLB_MEDIA_TYPE, ParsedResultManifest, WHOLE_MESH_TASK_ID, decode_any_result_manifest,
    decode_result_manifest,
};

pub(super) const MESH: &[u8] = include_bytes!("../../tests/fixtures/whole-mesh/triangle.glb");
pub(super) const MODEL_REF: &str = "ref.whole-mesh-glb@1.0";
pub(super) const ADAPTER: &[u8] =
    include_bytes!("../../../../adapters/reference/whole-mesh-glb/ref_whole_mesh_glb.py");

#[test]
fn controlled_package_pins_the_managed_whole_mesh_binding() {
    let base = url::Url::parse("http://127.0.0.1:1/").unwrap();
    let catalog = controlled_catalog_for(
        &base,
        "3.11.9",
        b"interpreter",
        b"wheel",
        &hex(&Sha256::digest(ADAPTER)),
        ("whole-mesh-glb", MODEL_REF),
    );
    let model = catalog.model(MODEL_REF).unwrap();
    let [task] = model.tasks.as_slice() else {
        panic!("expected one task");
    };
    assert!(
        task.unresolved_paths.is_empty(),
        "{:?}",
        task.unresolved_paths
    );
    assert!(task.task_shape.is_none());
    assert_eq!(
        task.registered().unwrap().managed_alias(),
        Some("dissect3d.mesh.glb-copy@1")
    );
}

async fn start_mesh_provider(adapter: &[u8]) -> Booted {
    configured_mesh_provider(adapter, None, |store| (enroll(store), ()))
        .await
        .0
}

pub(super) async fn configured_mesh_provider<T>(
    adapter: &[u8],
    before_prepare: Option<regressions::PrepareHook>,
    enroll_clients: impl FnOnce(&Store) -> (String, T),
) -> (Booted, T) {
    let (wheel, adapter_digest) = build_adapter_wheel("ref_whole_mesh_glb", adapter, None);
    let origin = start_origin_with(
        fixture_interpreter(),
        wheel,
        |base, version, archive, wheel| {
            controlled_catalog_for(
                base,
                version,
                archive,
                wheel,
                &adapter_digest,
                ("whole-mesh-glb", MODEL_REF),
            )
        },
    )
    .await;
    let temp = tempfile::tempdir().unwrap();
    let data_root = temp.path().join("engine");
    let root = OwnedRoot::create_private(&data_root, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let (bearer, extra) = enroll_clients(&store);
    let held = before_prepare.map(|_| Arc::default());
    let service = start_provider(store, &origin, bearer, held, before_prepare).await;
    let mut request = model_operation("models.prepare");
    request["target"]["selector"] = json!(MODEL_REF);
    let receipt = service
        .client
        .post(
            "/v1/operations",
            "prepare-glb",
            request,
            StatusCode::CREATED,
        )
        .await;
    let prepared = settled_operation(&service.client, &receipt).await;
    assert_eq!(prepared["phase"], "activated", "{prepared}");
    origin.server.abort();
    (
        Booted {
            _temp: Some(temp),
            data_root,
            origin,
            service,
        },
        extra,
    )
}

pub(super) async fn close_mesh_provider(boot: Booted) {
    boot.service.finish().await;
    let model = boot.origin.catalog.model(MODEL_REF).unwrap();
    let runtime = boot.origin.catalog.runtime(RUNTIME).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    for (kind, id) in [("model", &model.id), ("runtime", &runtime.id)] {
        loop {
            let root = OwnedRoot::open(&boot.data_root, RootPurpose::EngineData).unwrap();
            match crate::remove_installation(root, kind, id, true) {
                Err(crate::CoreError::Platform(dissect3d_platform::PlatformError::Busy))
                    if Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                outcome => {
                    let removed = outcome.unwrap();
                    assert_eq!(removed["blocked"], false, "{removed}");
                    break;
                }
            }
        }
    }
    boot._temp.unwrap().close().unwrap();
    assert!(!boot.data_root.exists());
}

pub(super) async fn capture(client: &TestClient, bytes: &[u8]) -> Value {
    let response = client
        .request(Method::POST, "/v1/inputs")
        .header("Content-Type", GLB_MEDIA_TYPE)
        .body(bytes.to_vec())
        .send()
        .await
        .unwrap();
    json_response(response, StatusCode::CREATED).await
}

pub(super) fn request(input: &Value) -> Value {
    json!({
        "api_version":"1.0", "support_ref": MODEL_REF,
        "task":{"id": WHOLE_MESH_TASK_ID, "version":"1.0"},
        "inputs":{"mesh":[{"input_id": input["input_id"]}]}, "parameters":{},
        "required_features":["job_execution.we-0.1"], "evaluation_consent":false,
    })
}

pub(super) async fn run(client: &TestClient, key: &str, input: &Value) -> Value {
    let receipt = client
        .post("/v1/jobs", key, request(input), StatusCode::CREATED)
        .await;
    settled(
        client,
        &format!("/v1/jobs/{}", receipt["job_id"].as_str().unwrap()),
        &["queued", "running", "cancel_requested"],
    )
    .await
}

async fn verified_download(result: Response, media_type: &str) -> Vec<u8> {
    assert_eq!(result.status(), StatusCode::OK);
    let headers = result.headers().clone();
    assert_eq!(headers["content-type"], media_type);
    let bytes = result.bytes().await.unwrap();
    assert_eq!(
        headers["content-length"]
            .to_str()
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        bytes.len()
    );
    assert_eq!(
        headers["x-content-sha256"].to_str().unwrap(),
        hex(&Sha256::digest(&bytes))
    );
    bytes.to_vec()
}

pub(super) async fn read_export(
    client: &TestClient,
    job: &Value,
) -> Result<(dissect3d_api::ResultManifest, Vec<u8>, Vec<u8>), StatusCode> {
    assert_eq!(job["state"], "succeeded", "{job}");
    assert_eq!(job["cleanup"]["status"], "confirmed", "{job}");
    let result = job["result_ids"][0].as_str().unwrap();
    let response = client
        .request(Method::GET, &format!("/v1/results/{result}/manifest"))
        .send()
        .await
        .unwrap();
    if response.status() != StatusCode::OK {
        return Err(response.status());
    }
    let manifest = verified_download(response, "application/json").await;
    assert!(decode_result_manifest(&manifest).is_err());
    let ParsedResultManifest::WholeMesh10(parsed) = decode_any_result_manifest(&manifest).unwrap()
    else {
        panic!("expected whole-mesh manifest");
    };
    assert_eq!(parsed.result_id, result);
    assert_eq!(parsed.job_id.as_str(), job["job_id"]);
    let [file] = parsed.files.as_slice() else {
        panic!("expected one whole mesh");
    };
    let response = client
        .request(Method::GET, &format!("/v1/artifacts/{}", file.artifact_id))
        .send()
        .await
        .unwrap();
    if response.status() != StatusCode::OK {
        return Err(response.status());
    }
    let bytes = verified_download(response, GLB_MEDIA_TYPE).await;
    assert_eq!(file.filename, "mesh.glb");
    assert_eq!(file.sha256.as_str(), hex(&Sha256::digest(&bytes)));
    assert_eq!(file.byte_length, bytes.len() as u64);
    assert_eq!(bytes, MESH);
    Ok((*parsed, manifest, bytes))
}

pub(super) async fn export(
    client: &TestClient,
    job: &Value,
    folder: &Path,
) -> dissect3d_api::ResultManifest {
    let (parsed, manifest, bytes) = read_export(client, job).await.unwrap();
    std::fs::write(folder.join("manifest.json"), manifest).unwrap();
    std::fs::write(folder.join("mesh.glb"), bytes).unwrap();
    parsed
}

#[tokio::test]
#[ignore = "requires the native managed CPython fixture and Python on PATH for offline reopening"]
async fn verified_glb_is_reopened_offline_and_recaptured_for_a_separate_job() {
    let boot = start_mesh_provider(ADAPTER).await;
    let client = &boot.service.client;
    let invalid = capture(client, b"v 0 0 0\n").await;
    let refused = client
        .post(
            "/v1/jobs",
            "invalid-glb",
            request(&invalid),
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    assert_eq!(refused["error"]["code"], "invalid_input", "{refused}");

    let original = capture(client, MESH).await;
    let upstream = run(client, "glb-upstream", &original).await;
    let first = tempfile::tempdir().unwrap();
    let upstream_manifest = export(client, &upstream, first.path()).await;

    let recaptured = capture(
        client,
        &std::fs::read(first.path().join("mesh.glb")).unwrap(),
    )
    .await;
    assert_ne!(original["input_id"], recaptured["input_id"]);
    let downstream = run(client, "glb-downstream", &recaptured).await;
    let second = tempfile::tempdir().unwrap();
    let downstream_manifest = export(client, &downstream, second.path()).await;
    assert_ne!(upstream_manifest.result_id, downstream_manifest.result_id);
    assert_eq!(
        upstream_manifest.files[0].sha256,
        downstream_manifest.provenance.input_identities[0].sha256,
    );

    close_mesh_provider(boot).await;
    let python = std::env::var_os("DISSECT3D_TEST_PYTHON")
        .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into());
    let reopened = std::process::Command::new(python)
        .args(["-I", "-B"])
        .arg(source_root().join("scripts/reopen_portable_mesh.py"))
        .arg(first.path())
        .arg(second.path())
        .output()
        .unwrap();
    assert!(
        reopened.status.success(),
        "{}",
        String::from_utf8_lossy(&reopened.stderr)
    );
    let lineage: Value = serde_json::from_slice(&reopened.stdout).unwrap();
    assert_eq!(lineage["source"]["triangle_count"], 1);
    assert_eq!(lineage["recapture"]["triangle_count"], 1);
    assert_eq!(lineage["source"]["result_id"], upstream_manifest.result_id);
    assert_eq!(
        lineage["recapture"]["result_id"],
        downstream_manifest.result_id
    );
}

#[tokio::test]
#[ignore = "requires the native managed CPython fixture"]
async fn managed_worker_cannot_publish_changed_glb() {
    // Change the first X coordinate while preserving bounds and a nonzero area.
    let source = std::str::from_utf8(ADAPTER).unwrap().replace(
        "data = context.read_input(\"mesh\")",
        "data = context.read_input(\"mesh\")\n        data = data[:-36] + bytes.fromhex('0000803e') + data[-32:]",
    );
    let boot = start_mesh_provider(source.as_bytes()).await;
    let client = &boot.service.client;
    let input = capture(client, MESH).await;
    let terminal = run(client, "changed-glb", &input).await;
    assert_eq!(terminal["state"], "failed", "{terminal}");
    assert_eq!(
        terminal["outcome"]["code"], "result_validation_failed",
        "{terminal}"
    );
    assert_eq!(terminal["result_ids"], json!([]), "{terminal}");
    assert_eq!(terminal["cleanup"]["status"], "confirmed", "{terminal}");
    close_mesh_provider(boot).await;
}
