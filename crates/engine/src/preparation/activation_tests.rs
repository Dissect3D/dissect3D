use super::*;
use crate::support::declarations::{AssetClosure, RealizationComponent, RealizationDescriptor};
use dissect3d_platform::RelativePath;
use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;
use url::Url;

#[path = "bounded_readiness_regressions.rs"]
mod bounded_readiness_regressions;
#[path = "fallback_policy_regressions.rs"]
mod fallback_policy_regressions;
#[path = "outside_in_provider.rs"]
mod outside_in_provider;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[path = "physical_verify_regressions.rs"]
mod physical_verify_regressions;
#[path = "profile_compatibility_scenarios.rs"]
mod profile_compatibility_scenarios;
#[path = "retry_readiness_regressions.rs"]
mod retry_readiness_regressions;

const PIN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHARD: &str = "declared fixture shard";
const SECOND_SHARD: &str = "another fixture shard!";

/// What the stand-in interpreter does when a probe runs it.
#[derive(Clone, Copy)]
enum Launcher {
    Guarded,
    Loop,
    StartedLoop,
    DamageAsset,
    #[cfg(unix)]
    DropExecute,
    Refuse,
}

impl Launcher {
    #[cfg(unix)]
    fn image(self) -> Vec<u8> {
        match self {
            Self::Guarded => "#!/bin/sh\nIFS= read -r _\n[ \"$PYTORCH_ENABLE_MPS_FALLBACK\" = 0 ] && [ \"$DISSECT3D_DISALLOW_UNDECLARED_FALLBACK\" = 1 ] && [ -z \"$HTTPS_PROXY\" ]\n",
            Self::Loop => "#!/bin/sh\nwhile :; do :; done\n",
            Self::StartedLoop => {
                "#!/bin/sh\numask 077\n: > \"${0%/*}/probe_started\"\nwhile :; do :; done\n"
            }
            Self::DamageAsset => {
                "#!/bin/sh\nIFS= read -r _\nprintf damage > \"${0%/*}/../assets/shards/a.bin\"\n"
            }
            Self::DropExecute => "#!/bin/sh\nIFS= read -r _\n/bin/chmod 600 \"$0\"\n",
            Self::Refuse => "#!/bin/sh\nexit 1\n",
        }
        .into()
    }

    /// Windows starts only native images, so each behavior is one prebuilt
    /// image followed by its mode.
    #[cfg(windows)]
    fn image(self) -> Vec<u8> {
        let test = std::env::current_exe().unwrap();
        let built = test.parent().unwrap().parent().unwrap();
        let launcher = built.join("examples/preparation_fixture_launcher.exe");
        let mut image = std::fs::read(&launcher).expect(
            "build the preparation_fixture_launcher example first (`cargo build -p dissect3d-engine --examples`)",
        );
        let mode: &[u8] = match self {
            Self::Guarded => b"\nguarded",
            Self::Loop => b"\nloop",
            Self::StartedLoop => b"\nstarted-loop",
            Self::DamageAsset => b"\ndamage-asset",
            Self::Refuse => b"\nrefuse",
        };
        image.extend_from_slice(mode);
        image
    }
}

fn digest(content: impl AsRef<[u8]>) -> String {
    Sha256::digest(content.as_ref())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn upstream() -> (
    Url,
    Arc<Mutex<Vec<(String, bool)>>>,
    tokio::task::JoinHandle<()>,
) {
    upstream_launcher(Launcher::Guarded).await
}

async fn upstream_launcher(
    launcher: Launcher,
) -> (
    Url,
    Arc<Mutex<Vec<(String, bool)>>>,
    tokio::task::JoinHandle<()>,
) {
    upstream_with_gate(launcher, None).await
}

async fn upstream_with_gate(
    launcher: Launcher,
    gate: Option<Arc<tokio::sync::Semaphore>>,
) -> (
    Url,
    Arc<Mutex<Vec<(String, bool)>>>,
    tokio::task::JoinHandle<()>,
) {
    upstream_with_gate_path(launcher, gate, "/fixture.zip".to_owned()).await
}

async fn upstream_with_gate_path(
    launcher: Launcher,
    gate: Option<Arc<tokio::sync::Semaphore>>,
    gate_path: String,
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
    let launcher = launcher.image();
    let router = axum::Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
        let captured = captured.clone();
        let gate = gate.clone();
        let gate_path = gate_path.clone();
        let launcher = launcher.clone();
        async move {
            let path = uri.path();
            let authorized = headers
                .get("authorization")
                .is_some_and(|value| value.to_str().unwrap() == format!("Bearer {CANARY}"));
            captured.lock().unwrap().push((path.to_owned(), authorized));
            if path == gate_path
                && let Some(gate) = gate
            {
                gate.acquire().await.unwrap().forget();
            }
            if path == "/api/models/repo/fixture/revision/main" {
                return (StatusCode::OK, json!({"sha": PIN}).to_string().into_bytes());
            }
            if path == "/fixture.zip" {
                return (StatusCode::OK, launcher);
            }
            if path == format!("/repo/fixture/resolve/{PIN}/shards/a.bin")
                || path == format!("/repo/fixture/resolve/{PIN}/shards/a.bin.partial")
            {
                return (StatusCode::OK, SHARD.into());
            }
            if path == format!("/repo/fixture/resolve/{PIN}/shards/b.bin") {
                return (StatusCode::OK, SECOND_SHARD.into());
            }
            (StatusCode::NOT_FOUND, Vec::new())
        }
    });
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, requests, task)
}

fn composed_catalog(base: &Url, asset_digest: String) -> Catalog {
    composed_catalog_launcher(base, asset_digest, Launcher::Guarded)
}

fn composed_catalog_launcher(base: &Url, asset_digest: String, launcher: Launcher) -> Catalog {
    let mut catalog = crate::support::fixture_catalog();
    let launcher = launcher.image();
    let launcher_digest = digest(&launcher);
    let (architecture, accelerator) = if cfg!(windows) {
        (
            "x86_64-pc-windows-msvc",
            json!({"kind":"nvidia_cuda","os":"windows","arch":"x86_64"}),
        )
    } else {
        (
            "aarch64-apple-darwin",
            json!({"kind":"apple_mps","os":"macos","arch":"aarch64"}),
        )
    };
    let runtime: RealizationDescriptor = serde_json::from_value(json!({
        "kind": "curated_bundle",
        "python_spec": {"version":"3.11.9", "abi":"cp311",
            "architecture":architecture, "sha256":launcher_digest},
        "components": [],
        "accelerator_target":accelerator,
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
    let (host, profile) = controlled_host();
    Host::start_composed(host, Some(profile), catalog, Some(base)).await
}

async fn hybrid_origin(
    serve_wheel: bool,
) -> (
    Url,
    Catalog,
    Arc<Mutex<Vec<(String, bool)>>>,
    tokio::task::JoinHandle<()>,
) {
    use crate::support::declarations::RealizationKind;
    use std::io::{Cursor, Write};

    let executable = Launcher::Guarded.image();
    let interpreter_path = if cfg!(windows) {
        "python/python.exe"
    } else {
        "python/bin/python3"
    };
    let mut archive = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o755);
    header.set_size(executable.len() as u64);
    archive
        .append_data(&mut header, interpreter_path, executable.as_slice())
        .unwrap();
    let interpreter = archive.into_inner().unwrap().finish().unwrap();
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    archive
        .start_file("tool.py", zip::write::SimpleFileOptions::default())
        .unwrap();
    archive.write_all(b"compiled runtime fixture").unwrap();
    let wheel = archive.finish().unwrap().into_inner();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let mut catalog = composed_catalog(&base, digest(SHARD));
    let runtime = catalog
        .runtimes
        .get_mut(RUNTIME)
        .unwrap()
        .realization
        .as_mut()
        .unwrap();
    runtime.kind = RealizationKind::Hybrid;
    runtime.python_spec.sha256 = digest(&interpreter);
    let origin = runtime.components[0].clone();
    let components = [
        ("interpreter_archive", "python.tar.gz", interpreter),
        ("wheel", "tool-1.0-py3-none-any.whl", wheel),
    ];
    runtime.components = components
        .iter()
        .map(|(role, filename, bytes)| RealizationComponent {
            role: (*role).into(),
            name: (*role).into(),
            filename: (*filename).into(),
            source_uri: base.join(filename).unwrap().to_string(),
            sha256: digest(bytes),
            byte_length: bytes.len() as u64,
            ..origin.clone()
        })
        .collect();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let observed = requests.clone();
    let upstream = tokio::spawn(async move {
        let router = axum::Router::new().fallback(
            move |uri: axum::http::Uri, headers: axum::http::HeaderMap| {
                observed.lock().unwrap().push((
                    uri.path().to_owned(),
                    headers.contains_key(axum::http::header::AUTHORIZATION),
                ));
                let payload = components
                    .iter()
                    .find(|(role, filename, _)| {
                        (serve_wheel || *role != "wheel")
                            && uri.path().strip_prefix('/') == Some(*filename)
                    })
                    .map(|(_, _, body)| body.clone());
                async move {
                    payload.map_or_else(
                        || (axum::http::StatusCode::NOT_FOUND, Vec::new()),
                        |payload| (axum::http::StatusCode::OK, payload),
                    )
                }
            },
        );
        axum::serve(listener, router).await.unwrap();
    });
    (base, catalog, requests, upstream)
}

#[tokio::test]
async fn connected_hybrid_activation_and_verify_retain_the_exact_inventory() {
    let (base, catalog, _, upstream) = hybrid_origin(true).await;
    let host = start_catalog(base.clone(), catalog.clone()).await;
    let target = json!({"kind":"runtime","selector":RUNTIME});
    let (status, receipt) = host
        .prepare(
            0x41,
            "prepare-hybrid",
            "runtimes.prepare",
            target.clone(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let active = settled(&host, &receipt).await;
    assert_eq!(active["phase"], "activated", "{active}");
    let id = active["active_realization_id"].as_str().unwrap();
    let runtime_id = active["target"]["selector"].as_str().unwrap();
    let short = dissect3d_platform::preparation_files::runtime_short_id(runtime_id, id);
    let root = host.store.preparation_root();
    let inventory =
        RelativePath::parse(format!("installations/r/{short}/hybrid-manifest.json")).unwrap();
    assert!(root.open_read_only(&inventory).is_ok());
    drop(root);
    upstream.abort();

    let (facts, profile) = controlled_host();
    let host = host
        .reopen(facts, Some(profile), catalog, Some(base), |_| {})
        .await;
    let (status, receipt) = host
        .prepare(
            0x41,
            "verify-hybrid",
            "runtimes.verify",
            target,
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    let verified = settled(&host, &receipt).await;
    assert_eq!(verified["phase"], "verified", "{verified}");
    assert_eq!(verified["active_realization_id"], id);
}

fn controlled_host() -> (HostFacts, ProfileFacts) {
    let cuda = cuda_profile(
        true,
        AccessPrerequisite::TokenRequired {
            provider_id: "huggingface".into(),
        },
    );
    if cfg!(windows) {
        (windows_host(), cuda)
    } else {
        (
            HostFacts {
                hardware_class: None,
                os: HostOs::Macos,
                arch: HostArch::Aarch64,
                accelerator: HostAccelerator::AppleMps,
            },
            ProfileFacts {
                target: Some(ProfileTarget {
                    accelerator: TargetAccelerator::AppleMps,
                    os: HostOs::Macos,
                    arch: HostArch::Aarch64,
                    min_driver_version: None,
                }),
                mps_assessment_permits: true,
                ..cuda
            },
        )
    }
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
    let image = Launcher::Loop.image();
    let digest = digest(&image);
    let mut blob = root.begin_blob(&digest, image.len() as u64).unwrap();
    blob.write_chunk(&image).unwrap();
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
    let (base, _, upstream) = upstream_launcher(Launcher::StartedLoop).await;
    let catalog = composed_catalog_launcher(&base, digest(SHARD), Launcher::StartedLoop);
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
    for launcher in [
        Launcher::DamageAsset,
        #[cfg(unix)]
        Launcher::DropExecute,
    ] {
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

/// Open one sealed installation entry for tampering, then restore the seal so
/// only the tampered content is wrong.
fn set_sealed(path: &std::path::Path, sealed: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if sealed { 0o500 } else { 0o700 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        let owner = std::env::var("USERNAME").unwrap();
        let rights = if sealed { "(RX,D)" } else { "(F)" };
        let status = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant:r", &format!("{owner}:{rights}")])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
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
    let short = dissect3d_platform::preparation_files::runtime_short_id(id, realization);
    let path = RelativePath::parse(format!("installations/r/{short}/runtime/fixture.zip")).unwrap();
    let path = host.store.preparation_root().path_for_native_vfs(&path);
    let runtime = path.parent().unwrap();
    let extra = runtime.join("unapproved");
    set_sealed(runtime, false);
    std::fs::write(&extra, b"unapproved library").unwrap();
    set_sealed(runtime, true);
    let (_, added) = host.get(0x44, &discovery_path).await;
    let added = &added["item"]["observations"][0]["readiness"];
    assert_eq!(added, &observed["readiness"]);
    let (status, verify) = host
        .prepare(
            0x41,
            "verify-extra-member",
            "runtimes.verify",
            target.clone(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201);
    let rejected = settled(&host, &verify).await;
    assert_eq!(rejected["findings"][0]["code"], "runtime_integrity_failed");
    set_sealed(runtime, false);
    std::fs::remove_file(&extra).unwrap();
    set_sealed(runtime, true);
    set_sealed(&path, false);
    std::fs::write(&path, b"changed content").unwrap();
    set_sealed(&path, true);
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
    let (_, changed) = host.get(0x44, &discovery_path).await;
    let changed = &changed["item"]["observations"][0]["readiness"];
    assert_eq!(changed["status"], "invalid", "{changed}");
    assert_eq!(
        changed["invalidation_reasons"][0]["code"],
        "runtime_integrity_failed"
    );
    assert_eq!(
        rejected["active_realization_id"],
        activated["active_realization_id"]
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
    upstream.abort();
}

/// Earlier engines wrote the two retired offline revisions into every v2
/// readiness scope and could store the retired invalidation reasons. Those
/// records stay readable after reopening, and a new verify supersedes them.
#[tokio::test]
async fn prior_v2_readiness_survives_reopen_discovery_and_verify() {
    for line in super::PRIOR_V2_READINESS.lines() {
        let mut record: Value = serde_json::from_str(line).unwrap();
        let name = record["check_id"].as_str().unwrap().to_owned();
        let (base, requests, upstream) = upstream().await;
        let host = start(base.clone(), digest(SHARD)).await;
        let target = json!({"kind":"runtime","selector":RUNTIME});
        let (status, prepared) = host
            .prepare(
                0x41,
                "prepare-prior",
                "runtimes.prepare",
                target.clone(),
                json!({}),
                Some(credential("huggingface", CANARY)),
            )
            .await;
        assert_eq!(status, 201);
        let activated = settled(&host, &prepared).await;
        assert_eq!(activated["phase"], "activated", "{activated}");
        let realization = activated["active_realization_id"].as_str().unwrap();
        let id = activated["target"]["selector"].as_str().unwrap();
        let root = host.store.preparation_root();
        let short = dissect3d_platform::preparation_files::runtime_short_id(id, realization);
        let shortened = RelativePath::parse(format!("installations/r/{short}")).unwrap();
        let legacy =
            RelativePath::parse(format!("installations/runtimes/{id}/{realization}")).unwrap();
        let op = realization.strip_prefix("rel_").unwrap();
        let staged = RelativePath::parse(format!("staging/prep/{op}")).unwrap();
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        use dissect3d_platform::preparation_files::{
            discard_preparation_candidate, publish_immutable_dir, return_short_runtime_candidate,
            stage_preparation_entry,
        };
        return_short_runtime_candidate(&root, &shortened, &staged, id).unwrap();
        discard_preparation_candidate(&root, &staged).unwrap();
        let fixture = Launcher::Guarded.image();
        let staged_file =
            RelativePath::parse(format!("{}/runtime/fixture.zip", staged.as_str())).unwrap();
        stage_preparation_entry(
            &root,
            &staged_file,
            fixture.as_slice(),
            fixture.len() as u64,
            true,
            &cancelled,
        )
        .unwrap();
        publish_immutable_dir(&root, &staged, &legacy).unwrap();
        std::fs::remove_dir(root.path().join("installations").join("r")).unwrap();

        // Keep the prior scope's shape and retired values. Only the facts that
        // bind the record to this disposable installation and host change.
        let catalog = composed_catalog(&base, digest(SHARD));
        let (facts, profile) = controlled_host();
        let planted = std::cell::RefCell::new(&mut record);
        let host = host
            .reopen(facts, Some(profile), catalog, Some(base), |database| {
                plant_prior_readiness(database, realization, &mut planted.borrow_mut());
            })
            .await;

        let path = format!("/v1/runtimes/{RUNTIME}");
        let readiness = |view: &Value| view["item"]["observations"][0]["readiness"].clone();
        let (status, view) = host.get(0x41, &path).await;
        assert_eq!(status, 200);
        let prior = readiness(&view);
        assert_eq!(prior["check_id"], name.as_str(), "{name}: {prior}");
        assert_eq!(prior["fingerprint"], record["fingerprint"], "{name}");
        assert_eq!(prior["status"], record["status"], "{name}: {prior}");
        assert_eq!(prior["freshness"], "fresh", "{name}: {prior}");
        let codes = prior["invalidation_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|reason| reason["code"].clone())
            .collect::<Vec<_>>();
        assert_eq!(json!(codes), record["invalidation_reasons"], "{name}");

        let null_scope = record["scope"]["offline_policy_revision"].is_null();
        if null_scope && record["status"] == "ready" {
            // The prior fingerprint still matches, so nothing is fetched again.
            let (_, repeat) = host
                .prepare(
                    0x41,
                    "prepare-again",
                    "runtimes.prepare",
                    target.clone(),
                    json!({}),
                    Some(credential("huggingface", CANARY)),
                )
                .await;
            let repeat = settled(&host, &repeat).await;
            assert_eq!(repeat["phase"], "already_prepared", "{name}: {repeat}");
        }

        let (status, verify) = host
            .prepare(
                0x41,
                "verify-prior",
                "runtimes.verify",
                target,
                json!({}),
                None,
            )
            .await;
        assert_eq!(status, 201);
        let verified = settled(&host, &verify).await;
        assert_eq!(verified["phase"], "verified", "{name}: {verified}");
        let (_, view) = host.get(0x44, &path).await;
        let current = readiness(&view);
        assert_eq!(current["status"], "ready", "{name}: {current}");
        assert_eq!(current["invalidation_reasons"], json!([]), "{name}");
        assert_ne!(current["check_id"], prior["check_id"], "{name}");
        assert_eq!(requests.lock().unwrap().len(), 1, "{name}");
        upstream.abort();
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "Plants a record exactly as an earlier engine stored it; the Store no longer writes it"
)]
fn plant_prior_readiness(database: &std::path::Path, realization: &str, record: &mut Value) {
    let db = rusqlite::Connection::open(database).unwrap();
    let (current, sha256): (String, String) = db
        .query_row(
            "SELECT e.record_json,r.sha256 FROM readiness_records e
             JOIN prepared_realizations r USING(realization_id) WHERE realization_id=?1",
            [realization],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let current: Value = serde_json::from_str(&current).unwrap();
    record["configuration_id"] = current["configuration_id"].clone();
    record["realization_id"] = json!(realization);
    for field in [
        "host_os_build",
        "accelerator_identity",
        "driver_version",
        "conformance_kit_version",
    ] {
        record["scope"][field] = current["scope"][field].clone();
    }
    record["fingerprint"] = json!(prior_v2_fingerprint(&sha256, &record["scope"]));
    db.execute(
        "UPDATE readiness_records SET check_id=?1,checked_at_ms=?2,record_json=?3
         WHERE realization_id=?4",
        rusqlite::params![
            record["check_id"].as_str(),
            record["checked_at_ms"].as_i64(),
            record.to_string(),
            realization
        ],
    )
    .unwrap();
}

/// The fingerprint an earlier engine computed, independent of current code.
fn prior_v2_fingerprint(realization: &str, scope: &Value) -> String {
    let mut hash = Sha256::new();
    hash.update(b"preparation-readiness-fingerprint-v1\n");
    for field in [
        Some(realization),
        scope["host_os_build"].as_str(),
        scope["accelerator_identity"].as_str(),
        scope["driver_version"].as_str(),
        scope["offline_policy_revision"].as_str(),
        scope["offline_coverage_revision"].as_str(),
        scope["conformance_kit_version"].as_str(),
    ] {
        match field {
            Some(value) => {
                hash.update([1]);
                hash.update((value.len() as u64).to_be_bytes());
                hash.update(value);
            }
            None => hash.update([0]),
        }
    }
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn prior_v2_fingerprints_keep_their_meaning() {
    use crate::domain::preparation::ReadinessRecord;
    let realization = dissect3d_api::ContentDigest::parse("2".repeat(64)).unwrap();
    for line in super::PRIOR_V2_READINESS.lines() {
        let stored: Value = serde_json::from_str(line).unwrap();
        let expected = stored["fingerprint"].as_str().unwrap();
        assert_eq!(
            prior_v2_fingerprint(realization.as_str(), &stored["scope"]),
            expected
        );
        let record: ReadinessRecord = serde_json::from_str(line).unwrap();
        let scope = record.scope.unwrap();
        assert_eq!(
            scope
                .as_legacy()
                .unwrap()
                .fingerprint(&realization)
                .unwrap()
                .as_str(),
            expected
        );
    }
}

#[tokio::test]
async fn verification_checks_fallback_policy_even_without_declared_probes() {
    let (base, _, upstream) = upstream_launcher(Launcher::Refuse).await;
    let mut catalog = composed_catalog_launcher(&base, digest(SHARD), Launcher::Refuse);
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
    #[cfg(unix)]
    make_fixture_installations_removable(&path.join("installations"));
}

/// Native Windows console interrupts need their own process-group witness.
#[cfg(unix)]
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
    let (base, _, upstream) = upstream_with_gate(Launcher::Guarded, Some(gate.clone())).await;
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
        for _ in 0..3 {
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
    let verification_cli = cli.clone();
    let verification_profile = profile.clone();
    let verified = tokio::task::spawn_blocking(move || {
        Command::new(verification_cli)
            .args([
                "--json",
                "--non-interactive",
                "auth",
                "verify-trust",
                "--yes",
            ])
            .env("DISSECT3D_CONFIG_FILE", verification_profile)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(verified.status.success(), "trust fixture: {verified:?}");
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

#[tokio::test]
async fn live_discovery_marks_legacy_readiness_invalid_without_replacing_evidence() {
    let (base, _, server) = upstream().await;
    let catalog = Arc::new(composed_catalog(&base, digest(SHARD)));
    let host = start_catalog(base, (*catalog).clone()).await;
    let (status, receipt) = host
        .prepare(
            0x41,
            "legacy-current-projection",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    assert_eq!(settled(&host, &receipt).await["phase"], "activated");

    let model = catalog.model(MODEL).unwrap();
    let (scope, _, _) =
        crate::support::for_model_binding(&catalog, model, &model.tasks[0], None).unwrap();
    let (controlled, profile) = controlled_host();
    let controlled = Arc::new(
        PreparationService::new(
            host.store.clone(),
            catalog.clone(),
            HostSource::Fixed(controlled),
        )
        .with_profile_override(profile),
    );
    let live = Arc::new(PreparationService::new(
        host.store.clone(),
        catalog.clone(),
        HostSource::Live(crate::resources::ResourceMonitor::disabled()),
    ));
    let prior = controlled
        .observations(Arc::new(crate::support::PhaseTwoFacts))
        .facts(&scope);
    let current = live
        .observations(Arc::new(crate::support::PhaseTwoFacts))
        .facts(&scope);
    assert_eq!(prior.readiness_status, "ready");
    assert_eq!(current.readiness_status, "invalid");
    assert_eq!(current.freshness, "invalidated");
    assert_eq!(current.fingerprint, prior.fingerprint);
    assert_eq!(current.check_id, prior.check_id);
    assert_eq!(
        serde_json::to_value(&current.findings).unwrap(),
        serde_json::to_value(&prior.findings).unwrap()
    );
    assert_eq!(current.invalidation_reasons.len(), 1);
    assert_eq!(
        current.invalidation_reasons[0].code,
        "host_environment_changed"
    );
    use crate::domain::preparation::ResolvedPreparationTarget;
    use crate::store::preparation::{
        ActivationOutcome, ManagedPreparationGuard, OperationUpdate, PreparationAcceptance,
    };
    use dissect3d_api::PreparationOperationPhase as Phase;
    let target = ResolvedPreparationTarget::Model {
        model_id: model.id.clone(),
        runtime_id: catalog.runtime(RUNTIME).unwrap().id.clone(),
        variant: Some("fixture".to_owned()),
    };
    let active = host
        .store
        .query_active_readiness(target.clone(), catalog.revision.clone())
        .unwrap()
        .unwrap();
    let readiness = active.readiness.unwrap();
    let context = host
        .store
        .authenticate(
            ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap(),
            TokenDigest::new(Sha256::digest([0x41; 32]).into()),
        )
        .unwrap();
    let kind = PreparationOperationKind::ModelsPrepare;
    let repeated = host
        .store
        .accept_managed_preparation_operation(
            context.clone(),
            IdempotencyKey::parse("repeat-legacy-live").unwrap(),
            kind,
            target.clone(),
            None,
            ManagedPreparationGuard {
                catalog_revision: catalog.revision.clone(),
                expected: Some((
                    active.installation.digest.clone(),
                    readiness.fingerprint.clone(),
                )),
                requires_current_physical_scope: true,
            },
        )
        .unwrap();
    assert!(matches!(repeated, PreparationAcceptance::AlreadyPrepared));

    // An operation accepted before a competitor activated must still check
    // the active readiness transactionally when it reaches activation.
    let racing = host
        .store
        .accept_preparation_operation(
            context,
            IdempotencyKey::parse("race-legacy-live").unwrap(),
            kind,
            target,
            None,
        )
        .unwrap();
    for phase in [
        Phase::Resolving,
        Phase::Staging,
        Phase::Verifying,
        Phase::Activating,
    ] {
        host.store
            .update_preparation_phase(
                racing.operation_id.clone(),
                OperationUpdate {
                    phase,
                    findings: vec![],
                    progress: None,
                    error: None,
                },
            )
            .unwrap();
    }
    assert_eq!(
        host.store
            .activate_managed_preparation(
                racing.operation_id,
                active.installation,
                readiness,
                catalog.revision.clone(),
                true,
            )
            .unwrap(),
        ActivationOutcome::AlreadyPreparedConflict
    );
    server.abort();
}
