//! Explicit disposable preparation provider for the protected HTTP consumer.
use super::*;
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::support::{ControlledPackage, DiscoveryLimits};
use dissect3d_api::{
    BootstrapAddress, DiscoveryRecord, JobId, PreparationOperationKind, ProcessReference,
    ResolvedJob,
};
use dissect3d_platform::{BootstrapEndpoint, BootstrapListener, current_process_identity};
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};

const REFERENCE_MODEL: &str = "ref.image-part-count@1.0";
const REFERENCE_RUNTIME: &str = "test.python-cpu@1.0";

fn reference_restart_catalog(fixture: &Catalog) -> Catalog {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../adapters/reference/image-part-count");
    let read = |path: &str| std::fs::read(source.join(path)).unwrap();
    let mut catalog = Catalog::load_controlled_packages(
        vec![ControlledPackage {
            index_bytes: read("index.json"),
            document_bytes: [
                "schemas/input.json",
                "schemas/parameters.json",
                "schemas/output.json",
                "runtime.json",
                "support.json",
            ]
            .into_iter()
            .map(read)
            .collect(),
        }],
        DiscoveryLimits::default(),
    )
    .unwrap();
    let model = catalog.models.get_mut(REFERENCE_MODEL).unwrap();
    model.test_only = false;
    model.declaration["test_only"] = serde_json::from_str("false").unwrap();
    model.asset_closures = fixture.models[MODEL].asset_closures.clone();
    model.declaration["assets"] = fixture.models[MODEL].declaration["assets"].clone();
    let runtime = catalog.runtimes.get_mut(REFERENCE_RUNTIME).unwrap();
    runtime.test_only = false;
    let realization = fixture.runtimes[RUNTIME].realization.clone().unwrap();
    runtime.declaration["interpreter"]["version"] =
        dissect3d_api::DeclarationValue::String(realization.python_spec.version.clone());
    runtime.declaration["interpreter"]["sha256"] =
        dissect3d_api::DeclarationValue::String(realization.python_spec.sha256.clone());
    runtime.realization = Some(realization);
    catalog
}

fn damage_runtime(root: &std::path::Path) {
    let mut files = std::fs::read_dir(root.join("installations/r"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("runtime/fixture.zip"))
        .filter(|path| path.is_file());
    let path = files.next().unwrap();
    assert!(
        files.next().is_none(),
        "expected one disposable fixture runtime"
    );
    damage_fixture_file(&path);
}

fn damage_fixture_file(path: &std::path::Path) {
    set_sealed(path, false);
    std::fs::write(path, b"changed fixture bytes").unwrap();
    set_sealed(path, true);
}

fn queue_reconciliation_witness(store: &Store, runtime_id: &str) -> OperationId {
    let owner = store
        .authenticate(
            ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap(),
            TokenDigest::new(Sha256::digest([0x41; 32]).into()),
        )
        .unwrap();
    // This is the durable acceptance path. Leaving the accepted verification
    // unscheduled keeps it queued without racing the asynchronous coordinator.
    store
        .accept_preparation_operation(
            owner,
            IdempotencyKey::parse("restart-queued-verification").unwrap(),
            PreparationOperationKind::RuntimesVerify,
            ResolvedPreparationTarget::Runtime {
                runtime_id: runtime_id.to_owned(),
            },
            None,
        )
        .unwrap()
        .operation_id
}

fn dispatch_reconciliation_witness(store: &Store, job: &str, revision: &str) -> String {
    let job_id = JobId::parse(job.to_owned()).unwrap();
    let queued = store
        .queued_candidates(0, 32)
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.job_id == job_id)
        .unwrap();
    let resolved: ResolvedJob = serde_json::from_str(&queued.resolved_json).unwrap();
    let dispatch = store
        .dispatch_attempt(crate::store::execution::DispatchRequest {
            job_id: job_id.clone(),
            expected_revision: queued.snapshot_revision,
            resolved_json: queued.resolved_json,
            resources: vec!["cpu:preparation-restart".into()],
        })
        .unwrap();
    // Preserve the real dispatch and pin, then stop at the pre-launch fence.
    let target = ResolvedPreparationTarget::Model {
        model_id: resolved.selection.support_id,
        runtime_id: resolved.selection.runtime_id,
        variant: Some(resolved.selection.variant),
    };
    let realization = resolved.readiness.runtime_realization.clone();
    store
        .bind_job_preparation_refs(
            job_id,
            dispatch.attempt_id.clone(),
            target,
            revision.to_owned(),
            resolved.readiness,
            None,
        )
        .unwrap();
    assert!(store.has_nonterminal_preparation_ref(realization).unwrap());
    dispatch.attempt_id
}

fn publish_cli_profiles(
    store: &Store,
    server: &HttpServer,
    data_root: &std::path::Path,
    session: &std::path::Path,
) -> (BootstrapListener, Vec<std::path::PathBuf>) {
    let root = store.preparation_root();
    let identity = store.identity().unwrap();
    let listener = BootstrapListener::bind(&root, identity.instance_id.as_str()).unwrap();
    let address = match listener.endpoint() {
        BootstrapEndpoint::Unix { path } => BootstrapAddress::Unix {
            path: path.to_str().unwrap().into(),
        },
        BootstrapEndpoint::WindowsPipe { name } => {
            BootstrapAddress::WindowsPipe { name: name.clone() }
        }
    };
    let process = current_process_identity().unwrap();
    let discovery = DiscoveryRecord {
        discovery_version: "1.0".into(),
        installation_id: identity.installation_id.clone(),
        instance_id: identity.instance_id,
        base_url: server.base_url(),
        bootstrap_endpoint: address,
        process: ProcessReference {
            pid: process.pid,
            start_marker: process.start_marker,
        },
        trust_anchor_der: server.trust_anchor().0.to_vec(),
        trust_anchor_sha256: server.trust_anchor().1.to_vec(),
    };
    root.write_atomic(
        &RelativePath::parse("run/endpoint.json").unwrap(),
        &serde_json::to_vec(&discovery).unwrap(),
    )
    .unwrap();
    let profiles = ["41", "44"]
        .into_iter()
        .map(|client| {
            let folder = session.join(format!("client-{client}"));
            let private = OwnedRoot::create_private(&folder, RootPurpose::ClientConfig).unwrap();
            let credential = folder.join("cli.token");
            let config = json!({
                "connection": {
                    "data_root": data_root,
                    "installation_id": identity.installation_id,
                    "credential_file": credential,
                }
            });
            for (name, bytes) in [
                (
                    "cli.token",
                    format!("cli_{}.{}", client.repeat(16), client.repeat(32)).into_bytes(),
                ),
                ("acquisition.token", CANARY.as_bytes().to_vec()),
                ("profile.json", serde_json::to_vec(&config).unwrap()),
            ] {
                private
                    .write_atomic(&RelativePath::parse(name).unwrap(), &bytes)
                    .unwrap();
            }
            folder.join("profile.json")
        })
        .collect();
    (listener, profiles)
}

async fn verify_cli_profiles(profiles: Vec<std::path::PathBuf>) {
    let cli = std::env::var_os("DISSECT3D_TEST_CLI")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/debug")
                .join(format!("dissect3d{}", std::env::consts::EXE_SUFFIX))
        });
    // Wire-only consumers can still run the fixture without a built CLI.
    if !cli.is_file() {
        return;
    }
    tokio::task::spawn_blocking(move || {
        for profile in profiles {
            let mut command = std::process::Command::new(&cli);
            for (key, _) in std::env::vars_os() {
                if key.to_string_lossy().starts_with("DISSECT3D_") {
                    command.env_remove(key);
                }
            }
            let verified = command
                .args([
                    "--json",
                    "--non-interactive",
                    "auth",
                    "verify-trust",
                    "--yes",
                ])
                .env("DISSECT3D_CONFIG_FILE", profile)
                .output()
                .unwrap();
            assert!(verified.status.success(), "trust fixture: {verified:?}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a fixture mode and handoff from the managed preparation harness"]
async fn managed_preparation_provider() {
    let mode = std::env::var("D3D_PREPARATION_FIXTURE_MODE").unwrap();
    let handoff =
        std::path::PathBuf::from(std::env::var_os("D3D_PREPARATION_FIXTURE_HANDOFF").unwrap());
    let launcher = if mode == "probe-refusal" {
        Launcher::Refuse
    } else {
        Launcher::Guarded
    };
    let gate = matches!(mode.as_str(), "gated" | "restart-setup")
        .then(|| Arc::new(tokio::sync::Semaphore::new(0)));
    let gate_path = if mode == "restart-setup" {
        format!("/repo/fixture/resolve/{PIN}/shards/a.bin")
    } else {
        "/fixture.zip".to_string()
    };
    let (base, mut catalog, requests, upstream) =
        if matches!(mode.as_str(), "hybrid" | "hybrid-missing") {
            hybrid_origin(mode == "hybrid").await
        } else {
            let (base, requests, upstream) =
                upstream_with_gate_path(launcher, gate.clone(), gate_path).await;
            let hash = if matches!(mode.as_str(), "digest-mismatch" | "qualification-integrity") {
                digest("different expected asset")
            } else {
                digest(SHARD)
            };
            let catalog = composed_catalog_launcher(&base, hash, launcher);
            (base, catalog, requests, upstream)
        };
    catalog.models.get_mut(MODEL).unwrap().declaration["assets"] = serde_json::from_str(
        &json!([{
            "id": "fixture",
            "kind": "weights",
            "source": "repo/fixture",
            "revision": PIN,
            "sha256": digest(SHARD),
            "byte_length": SHARD.len(),
            "prerequisites": [],
            "rights_id": "fixture-rights",
            "provider_id": "huggingface",
            "access_prerequisite": "token_required"
        }])
        .to_string(),
    )
    .unwrap();
    let (host_facts, mut profile) = controlled_host();
    let reference_mode = matches!(
        mode.as_str(),
        "restart-reference-setup" | "restart-reference-reopen"
    );
    if reference_mode {
        catalog = reference_restart_catalog(&catalog);
    }
    let catalog_revision = catalog.revision.clone();
    let runtime_id = catalog.runtimes[if reference_mode {
        REFERENCE_RUNTIME
    } else {
        RUNTIME
    }]
    .id
    .clone();
    match mode.as_str() {
        "standard"
        | "digest-mismatch"
        | "probe-refusal"
        | "gated"
        | "hybrid"
        | "hybrid-missing"
        | "restart-setup"
        | "restart-reopen"
        | "restart-driver"
        | "restart-kit"
        | "restart-reference-setup"
        | "restart-reference-reopen" => {}
        "pagination" => {
            let mut alternate = catalog.runtimes[RUNTIME].clone();
            alternate.id = format!("rtp_{}", digest("alternate fixture runtime"));
            alternate.runtime_ref = "test.alt@fixture-r1".into();
            catalog
                .runtimes
                .insert(alternate.runtime_ref.clone(), alternate);
        }
        "truncated" => {
            catalog.models.get_mut(MODEL).unwrap().asset_closures[0].files[0].byte_length += 1;
        }
        "invalid-shard" => {
            catalog.models.get_mut(MODEL).unwrap().asset_closures[0].files[0].relative_path =
                RelativePath::parse("shards/<invalid>").unwrap();
        }
        "qualification" | "qualification-integrity" => profile.tested_support = false,
        "unprepared" => {
            catalog.models.get_mut(MODEL).unwrap().test_only = false;
        }
        _ => panic!("unknown preparation fixture mode"),
    }
    let session = handoff.parent().unwrap();
    let data_root = std::env::var_os("D3D_PREPARATION_FIXTURE_STORAGE")
        .map(std::path::PathBuf::from)
        .map_or_else(|| session.join("engine"), |parent| parent.join("engine"));
    let restart = matches!(
        mode.as_str(),
        "restart-reopen" | "restart-driver" | "restart-kit" | "restart-reference-reopen"
    );
    let root = if restart {
        OwnedRoot::open(&data_root, RootPurpose::EngineData).unwrap()
    } else {
        OwnedRoot::create_private(&data_root, RootPurpose::EngineData).unwrap()
    };
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    if !restart {
        enroll_preparation_clients(&store);
    }
    crate::preparation::recovery::sweep_before_readiness(store.preparation_root())
        .await
        .unwrap();
    let mut host = HostSource::Fixed(host_facts);
    if matches!(mode.as_str(), "restart-driver" | "restart-kit") {
        let (facts, mut scope) = host.snapshot();
        if mode == "restart-driver" {
            scope.driver_version = Some("controlled-new-driver".into());
        } else {
            scope.conformance_kit_version = Some("controlled-next-kit".into());
        }
        host = HostSource::FixedScope(facts, scope);
    }
    let (server, execution) = if mode == "restart-reference-reopen" {
        use crate::execution::{
            controller::{ExecutionDependencies, ExecutionLimits, start_prepared},
            loaded::LoadedWorkers,
            production_source::ProductionAttemptSource,
        };

        let catalog = Arc::new(catalog);
        let resources = ResourceMonitor::disabled();
        let preparation = Arc::new(
            PreparationService::new(store.clone(), catalog.clone(), host)
                .with_profile_override(profile)
                .with_fixture_realizer(base),
        );
        let root = store.preparation_root();
        let loaded = Arc::new(LoadedWorkers::default());
        let source = ProductionAttemptSource::new(
            store.clone(),
            catalog.clone(),
            preparation.clone(),
            resources.clone(),
            loaded.clone(),
        );
        let execution = Arc::new(start_prepared(
            ExecutionDependencies {
                store: store.clone(),
                root: root.clone(),
                source: Arc::new(source),
                limits: ExecutionLimits::CONTROLLED,
            },
            loaded,
            resources.clone(),
        ));
        let server = HttpServer::bind_catalog_execution(
            &root,
            store.clone(),
            CorePolicy::default(),
            catalog,
            resources,
            preparation,
            Some(execution.clone()),
        )
        .await
        .unwrap();
        (server, Some(execution))
    } else {
        (
            bind_preparation_host(
                &data_root,
                store.clone(),
                host,
                Some(profile),
                catalog,
                Some(base),
            )
            .await,
            None,
        )
    };
    let (listener, profiles) = publish_cli_profiles(&store, &server, &data_root, session);
    let manifest = json!({
        "base_url": server.base_url(),
        "ca_der": server.trust_anchor().0,
        "data_root": data_root,
        "profiles": profiles,
    });
    let (stop, stopped) = oneshot::channel();
    let http = tokio::spawn(server.run(stopped));
    let cancelled = Arc::new(AtomicBool::new(false));
    let bootstrap = tokio::task::spawn_blocking({
        let store = store.clone();
        let cancelled = cancelled.clone();
        move || {
            while !cancelled.load(Ordering::Acquire) {
                let _ = crate::bootstrap::serve_bootstrap_once_with_cancel(
                    &listener,
                    &store,
                    Duration::from_millis(250),
                    Some(cancelled.clone()),
                    &crate::bootstrap::AckPolicy::Deliver,
                );
            }
        }
    });
    verify_cli_profiles(profiles).await;
    let draft = handoff.with_extension("tmp");
    std::fs::write(&draft, serde_json::to_vec(&manifest).unwrap()).unwrap();
    std::fs::rename(draft, handoff).unwrap();

    // The consumer owns the HTTP and filesystem assertions. The control
    // channel gates the local origin and creates deterministic fixture faults.
    let preparation_root = store.preparation_root();
    let controlled_store = store.clone();
    let controlled_root = data_root.clone();
    tokio::task::spawn_blocking(move || {
        let mut output = std::io::stdout().lock();
        for line in std::io::stdin().lock().lines() {
            let line = line.unwrap();
            let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
            match command {
                "requests" => {
                    let bytes = serde_json::to_string(&*requests.lock().unwrap()).unwrap();
                    writeln!(output, "PREPARATION_OBSERVATION {bytes}").unwrap();
                    output.flush().unwrap();
                }
                "validate-paths" => {
                    let paths: Vec<String> = serde_json::from_str(argument).unwrap();
                    let accepted: Vec<bool> = paths
                        .iter()
                        .map(|path| {
                            crate::support::declarations::validate_manifest_relative_path(path)
                                .is_ok()
                        })
                        .collect();
                    let bytes = serde_json::to_string(&accepted).unwrap();
                    writeln!(output, "PREPARATION_OBSERVATION {bytes}").unwrap();
                    output.flush().unwrap();
                }
                "validate-runtime" => {
                    let accepted = crate::support::declarations::check_fixture_realization(
                        argument.as_bytes(),
                    )
                    .is_ok();
                    writeln!(output, "PREPARATION_OBSERVATION {accepted}").unwrap();
                    output.flush().unwrap();
                }
                "release" => gate.as_ref().unwrap().add_permits(1),
                "queue-preparation" if mode == "restart-setup" => {
                    let queued = queue_reconciliation_witness(&controlled_store, &runtime_id);
                    writeln!(
                        output,
                        "PREPARATION_OBSERVATION {}",
                        json!({"operation_id": queued})
                    )
                    .unwrap();
                    output.flush().unwrap();
                }
                "dispatch-reference" if mode == "restart-reference-setup" => {
                    let attempt = dispatch_reconciliation_witness(
                        &controlled_store,
                        argument,
                        &catalog_revision,
                    );
                    writeln!(
                        output,
                        "PREPARATION_OBSERVATION {}",
                        json!({"attempt_id": attempt})
                    )
                    .unwrap();
                    output.flush().unwrap();
                }
                "damage-runtime" => damage_runtime(&controlled_root),
                "damage-model" => {
                    let first = std::fs::read_dir(controlled_root.join("installations/models"))
                        .unwrap()
                        .next()
                        .unwrap()
                        .unwrap()
                        .path();
                    let path = std::fs::read_dir(first)
                        .unwrap()
                        .next()
                        .unwrap()
                        .unwrap()
                        .path();
                    damage_fixture_file(&path.join("assets/shards/a.bin"));
                }
                "stage-link-parent" if mode == "restart-setup" => {
                    let operation = OperationId::parse(argument.to_owned()).unwrap();
                    let path =
                        RelativePath::parse(format!("staging/prep/{}/assets", operation.as_str()))
                            .unwrap();
                    preparation_root.ensure_private_directory(&path).unwrap();
                }
                "seed-orphans" if mode == "restart-setup" => {
                    for index in 0..70 {
                        let path = RelativePath::parse(format!(
                            "staging/prep/orphan-fixture/partial-{index}"
                        ))
                        .unwrap();
                        preparation_root.write_atomic(&path, b"partial").unwrap();
                    }
                }
                "stop" => break,
                _ => panic!("unknown preparation fixture control"),
            }
        }
    })
    .await
    .unwrap();
    cancelled.store(true, Ordering::Release);
    bootstrap.await.unwrap();
    stop.send(()).unwrap();
    http.await.unwrap().unwrap();
    if let Some(execution) = execution {
        assert_eq!(
            execution
                .shutdown(std::time::Instant::now() + Duration::from_secs(3))
                .await,
            crate::execution::controller::ShutdownOutcome::Clean,
        );
    }
    drop(store);
    #[cfg(unix)]
    if restart || std::env::var_os("D3D_PREPARATION_FIXTURE_STORAGE").is_none() {
        make_fixture_installations_removable(&data_root.join("installations"));
    }
    upstream.abort();
}
