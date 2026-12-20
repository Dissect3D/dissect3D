//! Managed HTTPS checks for task compatibility and retained jobs. The older
//! engine seeds jobs through the same API in a separate process.
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
const SHORT: &str = "ref.image-to-parts-count";
const LONG: &str =
    "ref.image-to-parts-count-with-an-expanded-task-name-to-exceed-the-legacy-ceiling";
fn control() -> Value {
    json!({"api_version":"1.0","required_features":[]})
}

fn configure(catalog: &mut Catalog, root: &Path, policy: Vec<String>, large: bool) {
    let runtime = catalog.runtimes.get_mut(RUNTIME).unwrap();
    runtime.declaration["declared_cpu_fallbacks"] = json!(policy).into();
    runtime.declared_cpu_fallbacks = policy;
    if !large {
        return;
    }
    let model = catalog.models.get_mut(MODEL).unwrap();
    let mut task = model.tasks[0].clone();
    task.task = dissect3d_api::TaskKey::new(LONG, "1.0").unwrap();
    task.id = format!("tsk_{}", hex(&Sha256::digest(LONG)));
    task.binding["task"]["id"] = json!(LONG).into();
    let mut doc = serde_json::to_value(&model.declaration).unwrap();
    doc["tasks"]
        .as_array_mut()
        .unwrap()
        .push(json!(task.binding));
    doc["variants"][0]["task_keys"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":LONG,"version":"1.0"}));
    model.tasks.push(task);
    model.declaration = dissect3d_api::decode_json(&serde_json::to_vec(&doc).unwrap()).unwrap();
    // One relative path, exactly as passed to the native root. Multiple
    // PathBuf::join calls introduce extra escaped backslashes on Windows.
    let asset = |name: &str| {
        root.join(format!(
            "installations/models/{}/rel_op_{}/assets/{name}",
            model.id,
            "0".repeat(32)
        ))
    };
    let size = |task: &str, names: &[String]| {
        serde_json::to_vec(&json!({
        "resolution_version":"ap-prepared-1.0","support_ref":MODEL,"task":{"id":task,"version":"1.0"},
        "task_shape":"image_part_count","runtime_ref":RUNTIME,"variant":VARIANT,"declared_cpu_fallbacks":[],
        "asset_files":{"fixture-weights":names.iter().map(|name|asset(name)).collect::<Vec<_>>()}
    })).unwrap().len()
    };
    let mut names = vec!["weights.bin".to_string()];
    let stride = serde_json::to_vec(&asset("w0000.bin")).unwrap().len() + 1;
    let remaining = 65536 - size(SHORT, &names);
    let count = remaining / stride;
    for i in 0..count {
        names.push(format!(
            "w{i:04}{}.bin",
            if i < remaining % stride { "x" } else { "" }
        ));
    }
    assert_eq!(size(SHORT, &names), 65536);
    assert!(size(LONG, &names) > 65536);
    println!(
        "expected raw bytes short={} long={} expanded files={}",
        size(SHORT, &names),
        size(LONG, &names),
        names.len()
    );
    model.asset_closures[0].files = names
        .into_iter()
        .map(|name| AssetFileSpec {
            relative_path: RelativePath::parse(name).unwrap(),
            sha256: Some(hex(&Sha256::digest(WEIGHTS))),
            byte_length: WEIGHTS.len() as u64,
        })
        .collect();
}

async fn origin(root: &Path, policy: Vec<String>, large: bool) -> ControlledOrigin {
    let (version, archive) = fixture_interpreter();
    // A runnable but unlisted six-file closure, even on LF checkouts.
    let (wheel, adapter) = build_wheel(Case::Quiet, Some("fixture"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let mut catalog = controlled_catalog(&endpoint, &version, &archive, &wheel, &adapter);
    configure(&mut catalog, root, policy, large);
    let server = tokio::spawn(async move {
        let router = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let body = match uri.path().trim_start_matches('/') {
                INTERPRETER => archive.clone(),
                WHEEL => wheel.clone(),
                path if path.starts_with(&format!("controlled/assets/resolve/{PIN}/w")) => {
                    WEIGHTS.to_vec()
                }
                _ => panic!("unexpected fixture download {uri}"),
            };
            async move { body }
        });
        axum::serve(listener, router).await.unwrap();
    });
    ControlledOrigin {
        catalog: Arc::new(catalog),
        endpoint,
        server,
    }
}

async fn open(
    root: &Path,
    origin: &ControlledOrigin,
    held: Arc<AtomicBool>,
    bearer: Option<String>,
) -> RunningProvider {
    let owned = if bearer.is_none() {
        OwnedRoot::create_private(root, RootPurpose::EngineData)
    } else {
        OwnedRoot::open(root, RootPurpose::EngineData)
    }
    .unwrap();
    let lease = regressions::open_lease(&owned).await;
    let store = Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    let token = bearer.unwrap_or_else(|| enroll(&store));
    start_provider(store, origin, token, Some(held), None).await
}

#[expect(
    clippy::disallowed_methods,
    reason = "read-only durable witness on a disposable Store"
)]
fn counts(root: &Path) -> Vec<i64> {
    let db = rusqlite::Connection::open_with_flags(
        root.join("metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    [
        "jobs",
        "submission_bindings",
        "retry_bindings",
        "job_inputs",
        "job_attempts",
        "accelerator_allocations",
        "resource_reservations",
        "results",
    ]
    .iter()
    .map(|table| {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    })
    .collect()
}
async fn ready(c: &TestClient) -> Value {
    c.get(&format!("/v1/models/{MODEL}")).await["item"]["observations"][0]["readiness"].clone()
}
async fn prepare(c: &TestClient) {
    let op = prepare_model(c, "models.prepare", "prepare-model").await;
    assert_eq!(op["phase"], "activated", "{op}");
    let verify = prepare_model(c, "models.verify", "verify-model").await;
    assert_eq!(verify["phase"], "verified", "{verify}");
    assert_eq!(ready(c).await["status"], "ready");
}
async fn publication(c: &TestClient, key: &str) -> Value {
    let receipt = c
        .post("/v1/jobs", key, submit_body(c).await, StatusCode::CREATED)
        .await;
    let path = format!("/v1/jobs/{}", receipt["job_id"].as_str().unwrap());
    let job = settled(c, &path, &["queued", "running", "cancel_requested"]).await;
    assert_eq!(job["state"], "succeeded", "{job}");
    let result = job["result_ids"][0].as_str().unwrap();
    let manifest = c.get(&format!("/v1/results/{result}/manifest")).await;
    assert_eq!(manifest["job_id"], receipt["job_id"]);
    manifest
}
async fn refusal(
    root: &Path,
    c: &TestClient,
    path: &str,
    key: &str,
    body: Value,
    code: &str,
) -> bool {
    let before = counts(root);
    let response = c
        .request(Method::POST, path)
        .header("Idempotency-Key", key)
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    let after = counts(root);
    println!(
        "{path} expected {code}, observed {status} error={} counts={before:?}->{after:?}",
        value["error"]
    );
    if status == StatusCode::CREATED {
        cancel(c, &job_path(&value)).await;
    }
    status == StatusCode::CONFLICT
        && value["error"]["code"] == code
        && value["error"]["retryable"] == false
        && before == after
}
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "controlled CPython"]
async fn effective_fallback_129_scalar_admission_refusal_and_publication() {
    let mut refused = true;
    for scalar in ["a", "\u{1f642}"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("engine");
        let entry = scalar.repeat(128);
        let policy = vec!["used".to_string(), entry.clone(), "used".to_string()];
        let valid = origin(&root, policy.clone(), false).await;
        let held = Arc::new(AtomicBool::new(false));
        let service = open(&root, &valid, held.clone(), None).await;
        let c = &service.client;
        prepare(c).await;
        let manifest = publication(c, "valid-fallback").await;
        assert_eq!(
            manifest["provenance"]["declared_cpu_fallbacks"],
            json!(policy)
        );
        let bearer = c.bearer.clone();
        service.finish().await;
        let bad = origin(&root, vec!["used".into(), scalar.repeat(129)], false).await;
        held.store(true, Ordering::Release);
        let service = open(&root, &bad, held, Some(bearer)).await;
        let c = &service.client;
        refused &= refusal(
            &root,
            c,
            "/v1/jobs",
            "bad-fallback",
            submit_body(c).await,
            "incompatible_profile",
        )
        .await;
        let retry_path = format!("/v1/jobs/{}/retry", manifest["job_id"].as_str().unwrap());
        refused &= refusal(
            &root,
            c,
            &retry_path,
            "bad-policy-retry",
            control(),
            "retry_prerequisite_unavailable",
        )
        .await;
        service.finish().await;
    }
    assert!(
        refused,
        "129-scalar admission must refuse both ASCII and astral"
    );
}

async fn large_body(c: &TestClient) -> Value {
    let mut body = submit_body(c).await;
    body["task"]["id"] = json!(LONG);
    body
}
fn job_path(receipt: &Value) -> String {
    format!("/v1/jobs/{}", receipt["job_id"].as_str().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires the engine before task resolution limits were enforced"]
async fn seed_legacy() {
    let root = PathBuf::from(std::env::var_os("G07_SEED_ROOT").unwrap());
    let endpoint = url::Url::parse(&std::env::var("G07_ENDPOINT").unwrap()).unwrap();
    let (version, archive) = fixture_interpreter();
    let (wheel, adapter) = build_wheel(Case::Quiet, Some("fixture"));
    let mut catalog = controlled_catalog(&endpoint, &version, &archive, &wheel, &adapter);
    configure(&mut catalog, &root, vec![], true);
    let origin = ControlledOrigin {
        catalog: Arc::new(catalog),
        endpoint,
        server: tokio::spawn(async {}),
    };
    let held = Arc::new(AtomicBool::new(false));
    let service = open(&root, &origin, held.clone(), None).await;
    let c = &service.client;
    prepare(c).await;
    let manifest = publication(c, "historical-short").await;
    held.store(true, Ordering::Release);
    let parent = c
        .post(
            "/v1/jobs",
            "legacy-parent",
            large_body(c).await,
            StatusCode::CREATED,
        )
        .await;
    cancel(c, &job_path(&parent)).await;
    let retry_path = format!("{}/retry", job_path(&parent));
    let retry = c
        .post(
            &retry_path,
            "historic-retry",
            control(),
            StatusCode::CREATED,
        )
        .await;
    cancel(c, &job_path(&retry)).await;
    let body = large_body(c).await;
    let receipt = c
        .post("/v1/jobs", "legacy", body.clone(), StatusCode::CREATED)
        .await;
    let queued = c.get(&job_path(&receipt)).await;
    assert_eq!(queued["state"], "queued");
    assert!(queued["attempt_id"].is_null());
    let mut eligible = Vec::new();
    if std::env::var("G07_QUEUE").unwrap() == "true" {
        for key in ["eligible-one", "eligible-two"] {
            eligible.push(
                c.post("/v1/jobs", key, submit_body(c).await, StatusCode::CREATED)
                    .await,
            );
        }
    }
    let history = resolution_digest(&root, &receipt);
    let record = json!({"eligible":eligible,"history":history,"manifest":manifest,"retry":retry,"retry_path":retry_path,"body":body,"receipt":receipt,"queued":queued,"bearer":c.bearer,"ready":ready(c).await});
    service.finish().await;
    println!("G07_RECORD={record}");
}

fn seed(root: &Path, origin: &ControlledOrigin, queue: bool) -> Value {
    // The retained engine binary uses its original test selector and environment.
    let host = std::env::var_os("DISSECT3D_RESOLUTION_LEGACY_HOST")
        .or_else(|| std::env::var_os("DISSECT3D_G07_LEGACY_HOST"))
        .expect("set DISSECT3D_RESOLUTION_LEGACY_HOST to the retained engine test binary");
    let (version, archive) = fixture_interpreter_config();
    let result = std::process::Command::new(host)
        .args([
            "--ignored",
            "--exact",
            "execution::production_source::tests::g07_admission::seed_legacy",
            "--nocapture",
        ])
        .env("G07_QUEUE", queue.to_string())
        .env("G07_SEED_ROOT", root)
        .env("G07_ENDPOINT", origin.endpoint.as_str())
        .env("DISSECT3D_S09_PYTHON_ARCHIVE", archive)
        .env("DISSECT3D_S09_PYTHON_VERSION", version)
        .output()
        .unwrap();
    let out = String::from_utf8(result.stdout).unwrap();
    assert!(
        result.status.success(),
        "legacy seed failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    println!(
        "{}",
        out.lines()
            .find(|s| s.contains("expected raw bytes"))
            .unwrap()
    );
    serde_json::from_str(
        out.lines()
            .find_map(|s| s.strip_prefix("G07_RECORD="))
            .unwrap(),
    )
    .unwrap()
}
async fn cancel(c: &TestClient, path: &str) {
    let response = c
        .post(
            &format!("{path}/cancel"),
            "cancel",
            control(),
            StatusCode::OK,
        )
        .await;
    let job = c.get(path).await;
    assert_eq!(job["state"], "canceled");
    assert_eq!(response["cancel_effect"], "canceled_before_dispatch");
    assert!(job["attempt_id"].is_null());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "controlled CPython and retained Store"]
async fn task_scoped_resolution_refusal_preserves_task_free_readiness() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("engine");
    let origin = origin(&root, vec![], true).await;
    let legacy = seed(&root, &origin, false);
    let held = Arc::new(AtomicBool::new(true));
    let service = open(
        &root,
        &origin,
        held.clone(),
        Some(legacy["bearer"].as_str().unwrap().into()),
    )
    .await;
    let c = &service.client;
    let path = job_path(&legacy["receipt"]);
    cancel(c, &path).await;
    // A new verification rotates the exact check ID. Exercise both linked
    // retries first so stale readiness cannot explain the error.
    assert_eq!(ready(c).await["check_id"], legacy["ready"]["check_id"]);
    let check = ready(c).await;
    assert_eq!(check["status"], "ready");
    assert_eq!(check["freshness"], "fresh");
    assert_eq!(check["fingerprint"], legacy["ready"]["fingerprint"]);
    let fresh = refusal(
        &root,
        c,
        "/v1/jobs",
        "large",
        large_body(c).await,
        "incompatible_profile",
    )
    .await;
    let current = ready(c).await;
    for field in ["status", "freshness", "fingerprint", "check_id"] {
        assert_eq!(current[field], check[field]);
    }
    let retry = refusal(
        &root,
        c,
        &format!("{path}/retry"),
        "large-retry",
        control(),
        "retry_prerequisite_unavailable",
    )
    .await;
    let current = ready(c).await;
    for field in ["status", "freshness", "fingerprint", "check_id"] {
        assert_eq!(current[field], check[field]);
    }
    if retry {
        let short = format!(
            "/v1/jobs/{}/retry",
            legacy["manifest"]["job_id"].as_str().unwrap()
        );
        let reused = c
            .post(&short, "large-retry", control(), StatusCode::CREATED)
            .await;
        cancel(c, &job_path(&reused)).await;
    }
    let verified = prepare_model(c, "models.verify", "current-verify").await;
    assert_eq!(verified["phase"], "verified");
    assert_eq!(ready(c).await["status"], "ready");
    held.store(false, Ordering::Release);
    service.handle.wake();
    publication(c, if fresh { "large" } else { "short-control" }).await;
    retained_replay(c, &root, &legacy).await;
    println!("retained replay, conflicts, artifact bytes and revocation checked");
    service.finish().await;
    assert!(
        fresh && retry,
        "fresh refusal={fresh}, retry refusal={retry}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "controlled CPython and retained Store"]
async fn legacy_queued_incompatible_job_restart_cancel_replay_and_launch_race() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("engine");
    let origin = origin(&root, vec![], true).await;
    let legacy = seed(&root, &origin, true);
    let bearer = || Some(legacy["bearer"].as_str().unwrap().to_owned());
    let path = job_path(&legacy["receipt"]);
    let held = Arc::new(AtomicBool::new(true));
    let service = open(&root, &origin, held.clone(), bearer()).await;
    let c = &service.client;
    let eligible = legacy["eligible"].as_array().unwrap();
    assert_eq!(eligible.len(), 2);
    held.store(false, Ordering::Release);
    service.handle.wake();
    let blocked = tokio::time::timeout(Duration::from_secs(20), async {
        let mut job = first_job_after_restart(c, &path).await;
        loop {
            assert_eq!(
                job["state"], "queued",
                "legacy job dispatched: attempt={} outcome={}",
                job["attempt_id"], job["outcome"]
            );
            if job["blockers"] == json!(["incompatible_profile"]) {
                break job;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            job = c.get(&path).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(dispatch_time(&root, &legacy["receipt"]), None);
    assert!(blocked["attempt_id"].is_null());
    assert_eq!(
        blocked["snapshot_revision"],
        legacy["queued"]["snapshot_revision"]
    );
    let list = c.get("/v1/jobs").await;
    let listed = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["job_id"] == blocked["job_id"])
        .unwrap();
    assert_eq!(listed["blockers"], blocked["blockers"]);
    for receipt in eligible {
        let done = settled(c, &job_path(receipt), &["queued", "running"]).await;
        assert_eq!(done["state"], "succeeded");
    }
    assert!(
        dispatch_time(&root, &eligible[0]).unwrap() < dispatch_time(&root, &eligible[1]).unwrap()
    );
    assert_eq!(dispatch_time(&root, &legacy["receipt"]), None);
    let still_blocked = c.get(&path).await;
    for field in ["state", "snapshot_revision", "blockers", "attempt_id"] {
        assert_eq!(still_blocked[field], blocked[field]);
    }
    cancel(c, &path).await;
    service.finish().await;
    let service = open(&root, &origin, held, bearer()).await;
    let c = &service.client;
    retained_replay(c, &root, &legacy).await;
    service.finish().await;
}
async fn first_job_after_restart(c: &TestClient, path: &str) -> Value {
    // On restart, verified jobs remain unavailable until the job audit
    // completes. Only poll the read of the first retained job.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let response = c.request(Method::GET, path).send().await.unwrap();
            if response.status() != StatusCode::SERVICE_UNAVAILABLE {
                break json_response(response, StatusCode::OK).await;
            }
            let body = json_response(response, StatusCode::SERVICE_UNAVAILABLE).await;
            assert_eq!(body["error"]["code"], "storage_unavailable", "{body}");
            eprintln!("retained job storage unavailable during restart, retrying GET");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("retained job storage unavailable after restart deadline")
}

async fn retained_replay(c: &TestClient, root: &Path, legacy: &Value) {
    let path = job_path(&legacy["receipt"]);
    let canceled = first_job_after_restart(c, &path).await;
    assert_eq!(canceled["state"], "canceled");
    assert!(canceled["attempt_id"].is_null());
    assert_eq!(
        legacy["history"],
        resolution_digest(root, &legacy["receipt"])
    );
    let replay = c
        .post("/v1/jobs", "legacy", legacy["body"].clone(), StatusCode::OK)
        .await;
    assert_eq!(replay["replayed"], true);
    for field in ["job_id", "acceptance_sequence", "resolved"] {
        assert_eq!(replay[field], legacy["receipt"][field]);
    }
    let history = c.get(&job_path(&legacy["manifest"])).await;
    let result = history["result_ids"][0].as_str().unwrap();
    assert_eq!(
        c.get(&format!("/v1/results/{result}/manifest")).await,
        legacy["manifest"]
    );
    for file in legacy["manifest"]["files"].as_array().unwrap() {
        let url = format!("/v1/artifacts/{}", file["artifact_id"].as_str().unwrap());
        let bytes = c
            .request(Method::GET, &url)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(file["sha256"], hex(&Sha256::digest(&bytes)));
    }
    let retry = c
        .post(
            legacy["retry_path"].as_str().unwrap(),
            "historic-retry",
            control(),
            StatusCode::OK,
        )
        .await;
    assert_eq!(retry["replayed"], true);
    for field in ["job_id", "resolved", "retry_of"] {
        assert_eq!(retry[field], legacy["retry"][field]);
    }
    let prepare = c
        .post(
            "/v1/operations",
            "prepare-model",
            model_operation("models.prepare"),
            StatusCode::OK,
        )
        .await;
    assert_eq!(prepare["replayed"], true);
    let mut changed = legacy["body"].clone();
    changed["parameters"]["num_parts"] = json!(3);
    let conflict = c
        .post("/v1/jobs", "legacy", changed, StatusCode::CONFLICT)
        .await;
    assert_eq!(conflict["error"]["code"], "idempotency_conflict");
    let retry_conflict = c
        .post(
            &format!("{path}/retry"),
            "historic-retry",
            control(),
            StatusCode::CONFLICT,
        )
        .await;
    assert_eq!(retry_conflict["error"]["code"], "idempotency_conflict");
    let mut different = model_operation("models.prepare");
    different["options"]["evaluation_consent"] = json!(true);
    let prepare_conflict = c
        .post(
            "/v1/operations",
            "prepare-model",
            different,
            StatusCode::CONFLICT,
        )
        .await;
    assert_eq!(prepare_conflict["error"]["code"], "idempotency_conflict");
    c.post("/v1/auth/revoke", "revoke", control(), StatusCode::OK)
        .await;
    c.post(
        "/v1/operations",
        "prepare-model",
        model_operation("models.prepare"),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    c.post(
        legacy["retry_path"].as_str().unwrap(),
        "historic-retry",
        control(),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    c.post(
        "/v1/jobs",
        "legacy",
        legacy["body"].clone(),
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

#[expect(
    clippy::disallowed_methods,
    reason = "read-only witness for dispatch order and retained resolution"
)]
fn witness(root: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(
        root.join("metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
}
fn dispatch_time(root: &Path, receipt: &Value) -> Option<(i64, i64)> {
    use rusqlite::OptionalExtension;
    witness(root)
        .query_row(
            "SELECT dispatched_at_ms,rowid FROM job_attempts WHERE job_id=?1",
            [receipt["job_id"].as_str().unwrap()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .unwrap()
}
fn resolution_digest(root: &Path, receipt: &Value) -> String {
    let raw: Vec<u8> = witness(root)
        .query_row(
            "SELECT CAST(resolved_json AS BLOB) FROM jobs WHERE job_id=?1",
            [receipt["job_id"].as_str().unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    hex(&Sha256::digest(raw))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "controlled race after sealing, before native launch"]
async fn managed_prelaunch_race() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().join("engine");
    let origin = origin(&data, vec![], false).await;
    let owned = OwnedRoot::create_private(&data, RootPurpose::EngineData).unwrap();
    let lease = regressions::open_lease(&owned).await;
    let store = Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    let bearer = enroll(&store);
    let catalog = origin.catalog.clone();
    let resources = ResourceMonitor::disabled();
    let (host, profile) = test_host();
    let preparation = Arc::new(
        PreparationService::new(store.clone(), catalog.clone(), HostSource::Fixed(host))
            .with_profile_override(profile)
            .with_fixture_realizer(origin.endpoint.clone()),
    );
    let loaded = Arc::new(LoadedWorkers::default());
    let root = store.preparation_root();
    let mut source = ProductionAttemptSource::new(
        store.clone(),
        catalog.clone(),
        preparation.clone(),
        resources.clone(),
        loaded.clone(),
    );
    source.controlled_cpu = true;
    #[cfg(unix)]
    {
        source.guardian = Some(
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("dissect3d-worker-guardian"),
        );
    }

    let changed = Arc::new(AtomicBool::new(false));
    let flag = changed.clone();
    let installed = data.join("installations");
    source.before_bind = Some(Arc::new(move || {
        fn find(dir: &Path) -> Option<PathBuf> {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    if let Some(path) = find(&entry.path()) {
                        return Some(path);
                    }
                } else if entry.file_name() == "protocol.py"
                    && dir.ends_with("dissect3d_adapter_host")
                {
                    return Some(entry.path());
                }
            }
            None
        }
        let path = find(&installed).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        regressions::write_asset_bytes(&path, &bytes);
        flag.store(true, Ordering::Release);
    }));
    let handle = Arc::new(start_prepared(
        ExecutionDependencies {
            store: store.clone(),
            root,
            source: Arc::new(source),
            limits: ExecutionLimits::CONTROLLED,
        },
        loaded,
        resources.clone(),
    ));
    let service = running_provider(store, catalog, resources, preparation, handle, bearer).await;
    let c = &service.client;
    prepare(c).await;
    let receipt = c
        .post(
            "/v1/jobs",
            "race",
            submit_body(c).await,
            StatusCode::CREATED,
        )
        .await;
    let job = settled(c, &job_path(&receipt), &["queued", "running"]).await;
    assert!(changed.load(Ordering::Acquire));
    assert_eq!(job["state"], "failed");
    assert_eq!(job["outcome"]["code"], "worker_launch_failed");
    assert_eq!(job["cleanup"]["status"], "confirmed");
    assert_eq!(job["result_ids"], json!([]));
    let db = witness(&data);
    let attempt:String=db.query_row("SELECT attempt_id FROM job_attempts WHERE native_identity_json IS NULL AND cleanup_status='confirmed'",[],|r|r.get(0)).unwrap();
    assert_eq!(job["attempt_id"], attempt);
    assert_eq!(counts(&data)[4], 1);
    let held: i64 = db
        .query_row(
            "SELECT count(*) FROM resource_reservations WHERE released=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(held, 0);
    drop(db);
    let readiness = ready(c).await;
    assert_eq!(readiness["status"], "invalid", "{readiness}");
    assert_eq!(
        readiness["invalidation_reasons"][0]["code"],
        "runtime_integrity_failed"
    );
    service.finish().await;
}
