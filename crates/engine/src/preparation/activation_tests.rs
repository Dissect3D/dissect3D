use super::*;
use crate::support::declarations::{AssetClosure, RealizationComponent, RealizationDescriptor};
use dissect3d_platform::RelativePath;
use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;
use url::Url;

const PIN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LAUNCHER: &str = "#!/bin/sh\n[ \"$PYTORCH_ENABLE_MPS_FALLBACK\" = 0 ] && [ \"$DISSECT3D_DISALLOW_UNDECLARED_FALLBACK\" = 1 ] && [ -z \"$HTTPS_PROXY\" ]\n";
const SHARD: &str = "declared fixture shard";
const SECOND_SHARD: &str = "another fixture shard!";

fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn upstream() -> (
    Url,
    Arc<Mutex<Vec<(String, bool)>>>,
    tokio::task::JoinHandle<()>,
) {
    upstream_launcher(LAUNCHER).await
}

async fn upstream_launcher(
    launcher: &'static str,
) -> (
    Url,
    Arc<Mutex<Vec<(String, bool)>>>,
    tokio::task::JoinHandle<()>,
) {
    upstream_with_gate(launcher, None).await
}

async fn upstream_with_gate(
    launcher: &'static str,
    gate: Option<Arc<tokio::sync::Semaphore>>,
) -> (
    Url,
    Arc<Mutex<Vec<(String, bool)>>>,
    tokio::task::JoinHandle<()>,
) {
    use axum::http::{HeaderMap, StatusCode, Uri};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = requests.clone();
    let router = axum::Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
        let captured = captured.clone();
        let gate = gate.clone();
        async move {
            let path = uri.path();
            let authorized = headers
                .get("authorization")
                .is_some_and(|value| value.to_str().unwrap() == format!("Bearer {CANARY}"));
            captured.lock().unwrap().push((path.to_owned(), authorized));
            if path == "/api/models/repo/fixture/revision/main" {
                return (StatusCode::OK, json!({"sha": PIN}).to_string());
            }
            if path == "/fixture.zip" {
                if let Some(gate) = gate {
                    gate.acquire().await.unwrap().forget();
                }
                return (StatusCode::OK, launcher.to_owned());
            }
            if path == format!("/repo/fixture/resolve/{PIN}/shards/a.bin")
                || path == format!("/repo/fixture/resolve/{PIN}/shards/a.bin.partial")
            {
                return (StatusCode::OK, SHARD.to_owned());
            }
            if path == format!("/repo/fixture/resolve/{PIN}/shards/b.bin") {
                return (StatusCode::OK, SECOND_SHARD.to_owned());
            }
            (StatusCode::NOT_FOUND, String::new())
        }
    });
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, requests, task)
}

fn composed_catalog(base: &Url, asset_digest: String) -> Catalog {
    composed_catalog_launcher(base, asset_digest, LAUNCHER)
}

fn composed_catalog_launcher(base: &Url, asset_digest: String, launcher: &str) -> Catalog {
    let mut catalog = crate::support::fixture_catalog();
    let launcher_digest = digest(launcher);
    let runtime: RealizationDescriptor = serde_json::from_value(json!({
        "kind": "curated_bundle",
        "python_spec": {"version":"3.11.9", "abi":"cp311",
            "architecture":"aarch64-apple-darwin", "sha256":launcher_digest},
        "components": [],
        "accelerator_target":{"kind":"apple_mps","os":"macos","arch":"aarch64"},
        "verify_probes":[{"kind":"fallback_guard_check"}]
    }))
    .unwrap();
    let component = RealizationComponent {
        role: "bundle".into(),
        name: "fixture".into(),
        provider_id: "fixture".into(),
        filename: "fixture.zip".into(),
        source_uri: base.join("fixture.zip").unwrap().to_string(),
        version: "1.0".into(),
        sha256: launcher_digest,
        byte_length: launcher.len() as u64,
        license_id: "MIT".into(),
        provenance: "controlled preparation witness".into(),
    };
    catalog.runtimes.get_mut(RUNTIME).unwrap().realization = Some(RealizationDescriptor {
        components: vec![component],
        ..runtime
    });
    let files = [
        ("shards/a.bin", &asset_digest, SHARD),
        ("shards/b.bin", &digest(SECOND_SHARD), SECOND_SHARD),
        ("shards/reused.bin", &asset_digest, SHARD),
    ]
    .into_iter()
    .map(
        |(path, hash, contents)| crate::support::declarations::AssetFileSpec {
            relative_path: RelativePath::parse(path).unwrap(),
            sha256: Some(hash.clone()),
            byte_length: contents.len() as u64,
        },
    )
    .collect();
    catalog.models.get_mut(MODEL).unwrap().asset_closures = vec![AssetClosure {
        asset_id: "fixture".into(),
        role: "weights".into(),
        provider_id: "huggingface".into(),
        source_repo: "repo/fixture".into(),
        immutable_revision: None,
        mutable_ref: Some("main".into()),
        files,
        license_id: "MIT".into(),
        access_prerequisite: crate::support::declarations::AccessPrerequisite::TokenRequired,
    }];
    catalog
}

async fn settled(host: &Host, receipt: &Value) -> Value {
    let id = receipt["operation_id"].as_str().unwrap();
    let path = format!("/v1/operations/{id}");
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let (status, snapshot) = host.get(0x41, &path).await;
            assert_eq!(status, 200);
            if snapshot["state"] != "queued" && snapshot["state"] != "running" {
                break snapshot;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("accepted preparation never settled")
}

async fn start(base: Url, asset_digest: String) -> Host {
    let catalog = composed_catalog(&base, asset_digest);
    start_catalog(base, catalog).await
}

async fn start_catalog(base: Url, catalog: Catalog) -> Host {
    Host::start_composed(
        HostFacts {
            os: HostOs::Macos,
            arch: HostArch::Aarch64,
            accelerator: HostAccelerator::AppleMps,
            offline_isolation: OfflineIsolationStatus::Ready,
        },
        Some(ProfileFacts {
            target: Some(ProfileTarget {
                accelerator: TargetAccelerator::AppleMps,
                os: HostOs::Macos,
                arch: HostArch::Aarch64,
                min_driver_version: None,
            }),
            mps_assessment_permits: true,
            ..cuda_profile(
                true,
                AccessPrerequisite::TokenRequired {
                    provider_id: "huggingface".into(),
                },
            )
        }),
        catalog,
        Some(base),
    )
    .await
}

#[tokio::test]
async fn connected_prepare_acquisition() {
    let (base, requests, server) = upstream().await;
    let host = start(base, digest(SHARD)).await;
    let (status, receipt) = host
        .prepare(
            0x41,
            "connected-acquisition",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let result = settled(&host, &receipt).await;
    assert_eq!(result["phase"], "activated", "{result}");
    let (status, replay) = host
        .prepare(
            0x41,
            "connected-acquisition",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(receipt["operation_id"], replay["operation_id"]);
    let observed = requests.lock().unwrap().clone();
    assert_eq!(
        observed,
        vec![
            ("/api/models/repo/fixture/revision/main".into(), true),
            ("/fixture.zip".into(), false),
            (format!("/repo/fixture/resolve/{PIN}/shards/a.bin"), true),
            (format!("/repo/fixture/resolve/{PIN}/shards/b.bin"), true),
        ]
    );
    let model_id = result["target"]["selector"].as_str().unwrap();
    let realization = result["active_realization_id"].as_str().unwrap();
    let root = host.store.preparation_root();
    for (shard, expected) in [
        ("a.bin", SHARD),
        ("b.bin", SECOND_SHARD),
        ("reused.bin", SHARD),
    ] {
        let path = RelativePath::parse(format!(
            "installations/models/{model_id}/{realization}/assets/shards/{shard}"
        ))
        .unwrap();
        let mut bytes = Vec::new();
        root.open_read_only(&path)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, expected.as_bytes());
    }
    let (bad_source, _, bad_server) = upstream().await;
    let bad = start(bad_source, digest("bad")).await;
    let (status, receipt) = bad
        .prepare(
            0x41,
            "connected-integrity",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let result = settled(&bad, &receipt).await;
    assert_eq!(result["error"], "integrity_check_failed", "{result}");
    assert!(result["active_realization_id"].is_null());
    bad_server.abort();
    server.abort();
}

#[tokio::test]
async fn controlled_prebuilt_realization() {
    let (base, _, server) = upstream().await;
    let host = start(base, digest(SHARD)).await;
    let target = json!({"kind":"runtime","selector":RUNTIME});
    let (status, receipt) = host
        .prepare(
            0x41,
            "controlled-realization",
            "runtimes.prepare",
            target.clone(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let first = settled(&host, &receipt).await;
    assert_eq!(first["phase"], "activated", "{first}");
    let (status, receipt) = host
        .prepare(
            0x41,
            "controlled-already",
            "runtimes.prepare",
            target,
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let repeat = settled(&host, &receipt).await;
    assert_eq!(repeat["phase"], "already_prepared", "{repeat}");
    assert_eq!(
        first["active_realization_id"],
        repeat["active_realization_id"]
    );
    server.abort();
}

#[tokio::test]
async fn prepare_rejects_active_stale_or_invalid_realization() {
    use crate::domain::preparation::{ReadinessFreshness, ResolvedPreparationTarget};

    let (base, _, server) = upstream().await;
    let mut catalog = composed_catalog(&base, digest(SHARD));
    let asset = &mut catalog.models.get_mut(MODEL).unwrap().asset_closures[0];
    asset.immutable_revision = Some(PIN.into());
    asset.mutable_ref = None;
    let host = start_catalog(base, catalog).await;
    let (status, receipt) = host
        .prepare(
            0x41,
            "prepare-ready",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201);
    let snapshot = settled(&host, &receipt).await;
    assert_eq!(snapshot["phase"], "activated");
    let target = ResolvedPreparationTarget::Model {
        model_id: snapshot["target"]["selector"].as_str().unwrap().to_owned(),
        runtime_id: snapshot["target"]["runtime_selector"]
            .as_str()
            .unwrap()
            .to_owned(),
        variant: snapshot["target"]["variant"].as_str().map(str::to_owned),
    };
    let configuration = target.readiness_configuration(
        snapshot["active_realization_id"].as_str().unwrap(),
        &crate::support::fixture_catalog().revision,
    );
    let mut record = host
        .store
        .query_latest_readiness(configuration)
        .unwrap()
        .unwrap();
    record.check_id = "fixture_stale_readiness".into();
    record.freshness = ReadinessFreshness::Stale;
    host.store.record_preparation_readiness(record).unwrap();
    let (status, refused) = host
        .prepare(
            0x41,
            "prepare-stale",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 409);
    assert_eq!(refused["error"]["code"], "already_prepared");
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn shutdown_clock_drains_accepted_permits() {
    use crate::preparation::{acquisition::AcquisitionConfig, coordinator::Coordinator};

    let dir = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let coordinator = Coordinator::new(
        store,
        None,
        Url::parse("https://huggingface.co/").unwrap(),
        AcquisitionConfig::default(),
    )
    .unwrap();
    let accepted = coordinator.reserve().unwrap();
    let deadline = tokio::time::Instant::now().into_std() + Duration::from_secs(5);
    coordinator.begin_shutdown(deadline);
    assert!(coordinator.reserve().is_err());
    let drain = coordinator.drain(deadline);
    tokio::pin!(drain);
    tokio::select! {
        biased;
        result = &mut drain => panic!("drained with a held operation: {result}"),
        () = async {} => {}
    }
    drop(accepted);
    assert!(drain.await);
}

#[test]
fn verify_probe_timeout_kills_process_tree_and_aborts_activation() {
    use crate::preparation::realizer::{StagedRuntime, StagingDir, run_verify_probes};
    use crate::support::declarations::VerifyProbe;
    let dir = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData).unwrap();
    let cancelled = std::sync::atomic::AtomicBool::new(false);
    let script = b"#!/bin/sh\nwhile :; do :; done\n";
    let digest = digest(std::str::from_utf8(script).unwrap());
    let mut blob = root.begin_blob(&digest, script.len() as u64).unwrap();
    blob.write_chunk(script).unwrap();
    let blob = blob.finish().unwrap();
    let stage = RelativePath::parse("staging/prep/op_fixture").unwrap();
    let interpreter = RelativePath::parse("staging/prep/op_fixture/runtime/loop").unwrap();
    dissect3d_platform::preparation_files::stage_preparation_blob(
        &root,
        &blob,
        &interpreter,
        true,
        &cancelled,
    )
    .unwrap();
    let staging = StagingDir {
        root: &root,
        path: &stage,
        cancelled: &cancelled,
    };
    let runtime = StagedRuntime {
        interpreter,
        libraries: stage.clone(),
        files: vec![],
    };
    assert_eq!(
        run_verify_probes(
            &staging,
            &runtime,
            &[VerifyProbe::FallbackGuardCheck {}],
            &[],
            Duration::from_millis(30)
        ),
        Err(ErrorCode::IntegrityCheckFailed),
    );
}

#[tokio::test]
async fn connected_prepare_acquisition_refuses_truncated_and_unconfined_shards() {
    for confinement in [false, true] {
        let (base, requests, server) = upstream().await;
        let mut catalog = composed_catalog(&base, digest(SHARD));
        let model_record = catalog.models.get_mut(MODEL).unwrap();
        let file = &mut model_record.asset_closures[0].files[0];
        if confinement {
            // The general RelativePath accepts this name. The catalog
            // manifest rules must reject it on either native platform.
            file.relative_path = RelativePath::parse("shards/<invalid>").unwrap();
        } else {
            file.byte_length += 1;
        }
        let host = start_catalog(base, catalog).await;
        let (status, receipt) = host
            .prepare(
                0x41,
                "prepared-invalid-shard",
                "models.prepare",
                model(),
                json!({}),
                Some(credential("huggingface", CANARY)),
            )
            .await;
        assert_eq!(status, 201, "{receipt}");
        let snapshot = settled(&host, &receipt).await;
        assert_eq!(snapshot["error"], "integrity_check_failed");
        assert!(snapshot["active_realization_id"].is_null());
        if confinement {
            assert!(requests.lock().unwrap().is_empty());
        }
        server.abort();
    }
}

#[tokio::test]
async fn shutdown_clock_drains_inflight_prep_without_activating_partial_staging() {
    const BLOCKED_PROBE: &str =
        "#!/bin/sh\numask 077\n: > \"${0%/*}/probe_started\"\nwhile :; do :; done\n";
    let (base, _, upstream) = upstream_launcher(BLOCKED_PROBE).await;
    let catalog = composed_catalog_launcher(&base, digest(SHARD), BLOCKED_PROBE);
    let mut host = start_catalog(base, catalog).await;
    let (status, receipt) = host
        .prepare(
            0x41,
            "prepare-inflight",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201);
    let operation = OperationId::parse(receipt["operation_id"].as_str().unwrap()).unwrap();
    let root = host.store.preparation_root();
    let staged = RelativePath::parse(format!(
        "staging/prep/{}/runtime/probe_started",
        operation.as_str()
    ))
    .unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if root.open_read_only(&staged).is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("staged probe did not start");
    let identity = host.store.identity().unwrap();
    let client = ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap();
    let context = host
        .store
        .authenticate(client, TokenDigest::new(Sha256::digest([0x41; 32]).into()))
        .unwrap();
    host.store
        .signal_shutdown(identity.instance_id, 5000)
        .unwrap();
    host.stop.take().unwrap().send(()).unwrap();
    host.task.take().unwrap().await.unwrap().unwrap();
    let snapshot = host
        .store
        .show_preparation_operation(context, operation)
        .unwrap();
    assert_eq!(
        snapshot.phase,
        dissect3d_api::PreparationOperationPhase::Interrupted
    );
    assert!(snapshot.active_realization_id.is_none());
    let catalog = crate::support::fixture_catalog();
    let target = crate::domain::preparation::ResolvedPreparationTarget::Model {
        model_id: catalog.model(MODEL).unwrap().id.clone(),
        runtime_id: catalog.runtime(RUNTIME).unwrap().id.clone(),
        variant: None,
    };
    assert!(
        host.store
            .query_active_installation(target)
            .unwrap()
            .is_none()
    );
    upstream.abort();
}

#[tokio::test]
async fn changed_staged_file_after_probe_refuses_activation() {
    const MUTATING_PROBE: &str = "#!/bin/sh\nprintf damage > \"${0%/*}/../assets/shards/a.bin\"\n";
    const MODE_PROBE: &str = "#!/bin/sh\n/bin/chmod 600 \"$0\"\n";
    for launcher in [MUTATING_PROBE, MODE_PROBE] {
        let (base, _, upstream) = upstream_launcher(launcher).await;
        let catalog = composed_catalog_launcher(&base, digest(SHARD), launcher);
        let host = start_catalog(base, catalog).await;
        let (status, receipt) = host
            .prepare(
                0x41,
                "prepare-mutated",
                "models.prepare",
                model(),
                json!({}),
                Some(credential("huggingface", CANARY)),
            )
            .await;
        assert_eq!(status, 201);
        let snapshot = settled(&host, &receipt).await;
        assert_eq!(snapshot["error"], "integrity_check_failed");
        assert!(snapshot["active_realization_id"].is_null());
        upstream.abort();
    }
}

#[tokio::test]
async fn declared_component_names_cannot_collide_with_staging_scratch() {
    let (base, _, upstream) = upstream().await;
    let mut catalog = composed_catalog(&base, digest(SHARD));
    let files = &mut catalog.models.get_mut(MODEL).unwrap().asset_closures[0].files;
    let mut adjacent = files[0].clone();
    adjacent.relative_path = RelativePath::parse("shards/a.bin.partial").unwrap();
    files.insert(0, adjacent);
    let host = start_catalog(base, catalog).await;
    let (status, receipt) = host
        .prepare(
            0x41,
            "prepare-scratch",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201);
    assert_eq!(settled(&host, &receipt).await["phase"], "activated");
    let (status, refused) = host
        .prepare(
            0x41,
            "prepare-mutable-active",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 409);
    assert_eq!(refused["error"]["code"], "already_prepared");
    upstream.abort();
}
#[tokio::test]
async fn unprepared_verification_settles_with_durable_findings_and_zero_fetches() {
    let (base, requests, upstream) = upstream().await;
    let host = start(base, digest(SHARD)).await;
    let (status, receipt) = host
        .prepare(
            0x41,
            "verify-unprepared",
            "models.verify",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let snapshot = settled(&host, &receipt).await;
    assert_eq!(snapshot["phase"], "failed");
    assert_eq!(snapshot["error"], "not_prepared");
    assert!(snapshot["active_realization_id"].is_null());
    assert_eq!(snapshot["findings"][0]["code"], "not_prepared");
    assert!(requests.lock().unwrap().is_empty());
    let (status, replay) = host
        .prepare(
            0x41,
            "verify-unprepared",
            "models.verify",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(receipt["operation_id"], replay["operation_id"]);
    upstream.abort();
}

#[tokio::test]
async fn explicit_verify_checks_installed_runtime_without_fetching() {
    let (base, requests, upstream) = upstream().await;
    let host = start(base, digest(SHARD)).await;
    let target = json!({"kind":"runtime","selector": RUNTIME});
    let (status, prep) = host
        .prepare(
            0x41,
            "prepare-verify-fixture",
            "runtimes.prepare",
            target.clone(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201);
    let activated = settled(&host, &prep).await;
    let (status, verify) = host
        .prepare(
            0x41,
            "verify-fixture",
            "runtimes.verify",
            target.clone(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201);
    let verified = settled(&host, &verify).await;
    assert_eq!(verified["phase"], "verified", "{verified}");
    assert_eq!(
        verified["active_realization_id"],
        activated["active_realization_id"]
    );
    let discovery_path = format!("/v1/runtimes/{RUNTIME}");
    let (status, first_view) = host.get(0x41, &discovery_path).await;
    assert_eq!(status, 200);
    let (status, second_view) = host.get(0x44, &discovery_path).await;
    assert_eq!(status, 200);
    let observed = &first_view["item"]["observations"][0];
    assert_eq!(observed, &second_view["item"]["observations"][0]);
    assert_eq!(
        observed["installation"]["status"], "installed",
        "{observed}"
    );
    assert_eq!(observed["readiness"]["status"], "ready");
    assert_eq!(requests.lock().unwrap().len(), 1);

    let id = activated["target"]["selector"].as_str().unwrap();
    let realization = activated["active_realization_id"].as_str().unwrap();
    let path = RelativePath::parse(format!(
        "installations/runtimes/{id}/{realization}/runtime/fixture.zip"
    ))
    .unwrap();
    let path = host.store.preparation_root().path_for_native_vfs(&path);
    use std::os::unix::fs::PermissionsExt;
    let runtime = path.parent().unwrap();
    let extra = runtime.join("unapproved");
    std::fs::set_permissions(runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&extra, b"unapproved library").unwrap();
    std::fs::set_permissions(runtime, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (_, added) = host.get(0x44, &discovery_path).await;
    let added = &added["item"]["observations"][0]["readiness"];
    assert_eq!(
        added["invalidation_reasons"][0]["code"],
        "runtime_integrity_failed"
    );
    std::fs::set_permissions(runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_file(&extra).unwrap();
    std::fs::set_permissions(runtime, std::fs::Permissions::from_mode(0o500)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&path, b"changed content").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (_, changed) = host.get(0x44, &discovery_path).await;
    let changed = &changed["item"]["observations"][0]["readiness"];
    assert_eq!(changed["status"], "invalid", "{changed}");
    assert_eq!(
        changed["invalidation_reasons"][0]["code"],
        "runtime_integrity_failed"
    );
    let (status, repeat) = host
        .prepare(
            0x41,
            "prepare-tampered",
            "runtimes.prepare",
            target.clone(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 409);
    assert_eq!(repeat["error"]["code"], "already_prepared");
    let (status, verify) = host
        .prepare(
            0x41,
            "verify-tampered",
            "runtimes.verify",
            target,
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201);
    let rejected = settled(&host, &verify).await;
    assert_eq!(rejected["phase"], "failed");
    assert_eq!(rejected["findings"][0]["code"], "runtime_integrity_failed");
    assert_eq!(
        rejected["active_realization_id"],
        activated["active_realization_id"]
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
    upstream.abort();
}

#[tokio::test]
async fn verification_checks_fallback_policy_even_without_declared_probes() {
    const REFUSES_PROBE: &str = "#!/bin/sh\nexit 1\n";
    let (base, _, upstream) = upstream_launcher(REFUSES_PROBE).await;
    let mut catalog = composed_catalog_launcher(&base, digest(SHARD), REFUSES_PROBE);
    catalog
        .runtimes
        .get_mut(RUNTIME)
        .unwrap()
        .realization
        .as_mut()
        .unwrap()
        .verify_probes
        .clear();
    let host = start_catalog(base, catalog).await;
    let target = json!({"kind":"runtime","selector":RUNTIME});
    let (status, receipt) = host
        .prepare(
            0x41,
            "prepare-no-probes",
            "runtimes.prepare",
            target.clone(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201);
    assert_eq!(settled(&host, &receipt).await["phase"], "activated");
    let (status, receipt) = host
        .prepare(
            0x41,
            "verify-policy",
            "runtimes.verify",
            target,
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201);
    let evidence = settled(&host, &receipt).await;
    assert_eq!(evidence["phase"], "failed");
    assert_eq!(evidence["findings"][0]["code"], "runtime_integrity_failed");
    upstream.abort();
}

#[tokio::test]
async fn restarted_engine_interrupts_preparation_retains_activation_and_sweeps_staging() {
    use crate::domain::preparation::{
        PreparedRealizationRecord, ReadinessFreshness, ReadinessRecord, ReadinessStatus,
        ResolvedPreparationTarget,
    };
    use crate::store::preparation::OperationUpdate;
    use dissect3d_api::{ContentDigest, DiscoveryRecord, PreparationOperationPhase as Phase};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("engine");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let identity = store.identity().unwrap();
    enroll(&store, &identity, 0x41, &[ScopeBundle::Preparation]);
    let client = ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap();
    let token = TokenDigest::new(Sha256::digest([0x41; 32]).into());
    let context = store.authenticate(client.clone(), token.clone()).unwrap();
    let target = ResolvedPreparationTarget::Runtime {
        runtime_id: "rtp_fixture".into(),
    };
    let accept = |key: &str| {
        store
            .accept_preparation_operation(
                context.clone(),
                IdempotencyKey::parse(key).unwrap(),
                PreparationOperationKind::RuntimesPrepare,
                target.clone(),
                None,
            )
            .unwrap()
            .operation_id
    };
    let done = accept("restart-activated");
    let unfinished = accept("restart-unfinished");
    let advance = |id: &OperationId, phase| {
        store
            .update_preparation_phase(
                id.clone(),
                OperationUpdate {
                    phase,
                    findings: vec![],
                    progress: None,
                    error: None,
                },
            )
            .unwrap();
    };
    for phase in [
        Phase::Resolving,
        Phase::Staging,
        Phase::Verifying,
        Phase::Activating,
    ] {
        advance(&done, phase);
    }
    advance(&unfinished, Phase::Resolving);
    advance(&unfinished, Phase::Staging);
    let root = store.preparation_root();
    let staged = RelativePath::parse(format!("staging/prep/{}", done.as_str())).unwrap();
    let active = RelativePath::parse(format!(
        "installations/runtimes/rtp_fixture/rel_{}",
        done.as_str()
    ))
    .unwrap();
    root.write_atomic(
        &RelativePath::parse(format!("{}/component", staged.as_str())).unwrap(),
        b"kept",
    )
    .unwrap();
    dissect3d_platform::preparation_files::publish_immutable_dir(&root, &staged, &active).unwrap();
    for index in 0..70 {
        let partial = RelativePath::parse(format!(
            "staging/prep/{}/partial-{index}",
            unfinished.as_str()
        ))
        .unwrap();
        root.write_atomic(&partial, b"partial").unwrap();
    }
    let realization = PreparedRealizationRecord {
        realization_id: format!("rel_{}", done.as_str()),
        target: target.clone(),
        digest: ContentDigest::parse(digest("realized")).unwrap(),
        blobs: vec![],
    };
    let configuration = target.readiness_configuration(&realization.realization_id, "fixture");
    let evidence = ReadinessRecord {
        check_id: "check_restart_fixture".into(),
        configuration_id: configuration.clone(),
        realization_id: realization.realization_id.clone(),
        fingerprint: ContentDigest::parse(digest("fixture-scope")).unwrap(),
        scope: None,
        checked_at_ms: 1,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: vec![],
        invalidation_reasons: vec![],
    };
    store
        .activate_preparation(done.clone(), realization.clone(), evidence)
        .unwrap();
    drop(store);

    let started_path = path.clone();
    let engine = tokio::spawn(async move { crate::run_engine(&started_path).await });
    let discovery_path = RelativePath::parse("run/endpoint.json").unwrap();
    let discovery = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Ok(bytes) = root.read_file(&discovery_path, 65_536) {
                break dissect3d_api::decode_json::<DiscoveryRecord>(&bytes).unwrap();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let http = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_der(&discovery.trust_anchor_der).unwrap()])
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let bearer = format!("{}.{}", client.as_str(), "41".repeat(32));
    let get = |id: &OperationId| {
        http.get(format!(
            "{}/v1/operations/{}",
            discovery.base_url,
            id.as_str()
        ))
        .bearer_auth(&bearer)
        .send()
    };
    let interrupted = get(&unfinished)
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let retained = get(&done).await.unwrap().json::<Value>().await.unwrap();
    let orphan =
        RelativePath::parse(format!("staging/prep/{}/partial-69", unfinished.as_str())).unwrap();
    let orphan_gone = matches!(
        root.open_read_only(&orphan),
        Err(dissect3d_platform::PlatformError::NotFound)
    );
    let stopped = http
        .post(format!("{}/v1/operations", discovery.base_url))
        .bearer_auth(&bearer)
        .header("Idempotency-Key", "restart-witness-stop")
        .json(&json!({
            "api_version":"1.0","kind":"engine.shutdown","options":{},"required_features":[],
            "target":{"kind":"engine","instance_id":discovery.instance_id},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stopped.status(), 201);
    tokio::time::timeout(Duration::from_secs(8), engine)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(interrupted["phase"], "interrupted");
    assert!(interrupted["active_realization_id"].is_null());
    assert_eq!(retained["phase"], "activated");
    assert_eq!(
        retained["active_realization_id"],
        realization.realization_id
    );
    assert!(orphan_gone, "orphan was still present at readiness");
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(
        OwnedRoot::open(&path, RootPurpose::EngineData).unwrap(),
        lease,
        &CorePolicy::default(),
    )
    .unwrap();
    assert_eq!(
        store.query_active_installation(target).unwrap(),
        Some(realization)
    );
    assert_eq!(
        store
            .query_latest_readiness(configuration)
            .unwrap()
            .unwrap()
            .check_id,
        "check_restart_fixture"
    );
    drop(store);
    make_fixture_installations_removable(&path.join("installations"));
}

#[tokio::test]
async fn connected_cli_ctrl_c_detaches_while_engine_activates() {
    use dissect3d_api::{BootstrapAddress, DiscoveryRecord, ProcessReference};
    use dissect3d_platform::{BootstrapEndpoint, BootstrapListener, current_process_identity};
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    struct Observer(Child);
    impl Drop for Observer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    async fn interrupt_observer(
        cli: &std::path::Path,
        profile: &std::path::Path,
        args: &[&str],
    ) -> Value {
        let mut child = Observer(
            Command::new(cli)
                .args(args)
                .args(["--json", "--non-interactive"])
                .env("DISSECT3D_CONFIG_FILE", profile)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stderr = child.0.stderr.take().unwrap();
        let notice = tokio::task::spawn_blocking(move || {
            let mut message = String::new();
            BufReader::new(stderr).read_line(&mut message).unwrap();
            message
        });
        let notice = tokio::time::timeout(Duration::from_secs(8), notice)
            .await
            .expect("CLI did not announce active observation")
            .unwrap();
        if !notice.contains("Ctrl+C detaches") {
            let mut stdout = String::new();
            child
                .0
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut stdout)
                .unwrap();
            panic!("expected observation announcement, got {notice:?}; stdout: {stdout}");
        }
        assert!(
            Command::new("/bin/kill")
                .args(["-INT", &child.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        tokio::time::timeout(Duration::from_secs(8), async {
            while child.0.try_wait().unwrap().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("CLI did not detach");
        assert_eq!(child.0.wait().unwrap().code(), Some(18));
        let mut stdout = String::new();
        child
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        let envelope: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(envelope["error"]["category"], "observation_interrupted");
        assert_eq!(envelope["observation"]["end_reason"], "interrupted");
        let id = envelope["operation_id"].as_str().unwrap();
        assert_eq!(
            envelope["data"]["watch_command"],
            format!("dissect3d operations watch {id}")
        );
        envelope
    }

    let cli = std::env::var_os("DISSECT3D_TEST_CLI")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let binary = std::env::current_exe().unwrap();
            binary.parent().unwrap().parent().unwrap().join("dissect3d")
        });
    assert!(
        cli.is_file(),
        "build dissect3d-cli or set DISSECT3D_TEST_CLI"
    );
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let (base, _, upstream) = upstream_with_gate(LAUNCHER, Some(gate.clone())).await;
    let mut catalog = composed_catalog(&base, digest(SHARD));
    let model = catalog.models.get_mut(MODEL).unwrap();
    model.declaration["assets"] = serde_json::from_str(
        &json!([{
            "id": "fixture",
            "kind": "weights",
            "source": "repo/fixture",
            "revision": PIN,
            "sha256": digest(SHARD),
            "byte_length": SHARD.len(),
            "provider_id": "huggingface",
            "access_prerequisite": "token_required"
        }])
        .to_string(),
    )
    .unwrap();
    let host = start_catalog(base, catalog).await;
    let engine = host.store.preparation_root();
    let identity = host.store.identity().unwrap();
    let listener = BootstrapListener::bind(&engine, identity.instance_id.as_str()).unwrap();
    let BootstrapEndpoint::Unix { path } = listener.endpoint() else {
        panic!("expected native Unix bootstrap");
    };
    let process = current_process_identity().unwrap();
    let discovery = DiscoveryRecord {
        discovery_version: "1.0".into(),
        installation_id: identity.installation_id.clone(),
        instance_id: identity.instance_id,
        base_url: host.base_url.clone(),
        bootstrap_endpoint: BootstrapAddress::Unix {
            path: path.to_str().unwrap().into(),
        },
        process: ProcessReference {
            pid: process.pid,
            start_marker: process.start_marker,
        },
        trust_anchor_der: host.ca_der.clone(),
        trust_anchor_sha256: Sha256::digest(&host.ca_der).to_vec(),
    };
    engine
        .write_atomic(
            &RelativePath::parse("run/endpoint.json").unwrap(),
            &serde_json::to_vec(&discovery).unwrap(),
        )
        .unwrap();
    let store = host.store.clone();
    let bootstrap = tokio::task::spawn_blocking(move || {
        for _ in 0..2 {
            crate::bootstrap::serve_bootstrap_once(&listener, &store, Duration::from_secs(8))
                .unwrap();
        }
    });

    let profile_path = host.dir.path().join("client");
    let profile_root = OwnedRoot::create_private(&profile_path, RootPurpose::ClientConfig).unwrap();
    let credential_file = profile_path.join("cli.token");
    let acquisition_file = profile_path.join("acquisition.token");
    let profile = profile_path.join("profile.json");
    for (name, bytes) in [
        (
            "cli.token",
            format!("cli_{}.{}", "41".repeat(16), "41".repeat(32)).into_bytes(),
        ),
        ("acquisition.token", CANARY.as_bytes().to_vec()),
        (
            "profile.json",
            serde_json::to_vec(&json!({
                "connection": {
                    "data_root": host.dir.path().join("engine"),
                    "installation_id": identity.installation_id,
                    "credential_file": credential_file,
                }
            }))
            .unwrap(),
        ),
    ] {
        profile_root
            .write_atomic(&RelativePath::parse(name).unwrap(), &bytes)
            .unwrap();
    }
    let first = interrupt_observer(
        &cli,
        &profile,
        &[
            "models",
            "prepare",
            MODEL,
            "--acquisition-credentials-file",
            acquisition_file.to_str().unwrap(),
        ],
    )
    .await;
    let operation = first["operation_id"].as_str().unwrap();
    let second = interrupt_observer(&cli, &profile, &["operations", "watch", operation]).await;
    assert_eq!(first["operation_id"], second["operation_id"]);
    bootstrap.await.unwrap();

    gate.add_permits(1);
    let snapshot = settled(&host, &first).await;
    assert_eq!(snapshot["state"], "succeeded");
    assert_eq!(snapshot["phase"], "activated");
    upstream.abort();
}
