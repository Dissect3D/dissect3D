//! Authenticated discovery and operation controls for managed profile compatibility.
use super::*;
use crate::domain::preparation::{ReadinessStatus, ResolvedPreparationTarget};
use dissect3d_api::DeclarationValue;

const SUPPORT_REF: &str = "ref.image-part-count@1.0";
const RUNTIME_REF: &str = "test.python-cpu@1.0";

const CLIENT: u8 = 0x42;

fn profile_catalog(base: &Url, change: impl FnOnce(&mut Value)) -> Catalog {
    let fixture = composed_catalog(base, digest(SHARD));
    let native = fixture.runtimes[RUNTIME].realization.as_ref().unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../adapters/reference/image-part-count");
    let mut index: Value =
        serde_json::from_slice(&std::fs::read(path.join("index.json")).unwrap()).unwrap();
    let mut documents = Vec::new();
    let mut change = Some(change);
    for (entry, file) in index["documents"].as_array_mut().unwrap().iter_mut().zip([
        "schemas/input.json",
        "schemas/parameters.json",
        "schemas/output.json",
        "runtime.json",
        "support.json",
    ]) {
        let original = std::fs::read(path.join(file)).unwrap();
        assert_eq!(
            entry["sha256"],
            digest(&original),
            "fixture index order for {file}"
        );
        let mut value: Value = serde_json::from_slice(&original).unwrap();
        if file == "runtime.json" {
            value["test_only"] = json!(false);
            let component = &native.components[0];
            value["realization"] = json!({
                "kind": "curated_bundle",
                "accelerator_target": {"kind": "nvidia_cuda", "os": "windows", "arch": "x86_64"},
                "python_spec": {
                    "version": native.python_spec.version, "abi": native.python_spec.abi,
                    "architecture": "x86_64-pc-windows-msvc", "sha256": native.python_spec.sha256
                },
                "components": [{
                    "role": "bundle", "name": "fixture", "provider_id": "fixture",
                    "filename": "fixture.zip", "source_uri": "https://fixture.invalid/fixture.zip",
                    "byte_length": component.byte_length, "sha256": component.sha256,
                    "version": "1.0", "license_id": "MIT", "provenance": "controlled preparation witness"
                }],
                "verify_probes": [{"kind": "fallback_guard_check"}],
            });
            value["interpreter"] =
                json!({"version": native.python_spec.version, "sha256": native.python_spec.sha256});
            change.take().unwrap()(&mut value);
        }
        if file == "support.json" {
            value["test_only"] = json!(false);
            value["assets"] = json!([{
                "id":"fixture-asset", "kind":"weights", "source":"https://fixture.invalid/weights",
                "revision":"fixture-r1", "sha256":digest(SHARD), "byte_length":SHARD.len(),
                "prerequisites":[], "rights_id":"fixture-rights",
            }]);
            value["rights"] = json!([{
                "id":"fixture-rights", "component_ids":["fixture-asset"], "license":"MIT",
                "notices":[], "source":"repository:LICENSE", "access_prerequisites":[],
                "distribution":"allowed", "unresolved":[],
            }]);
        }
        let bytes = if matches!(file, "runtime.json" | "support.json") {
            serde_json::to_vec(&value).unwrap()
        } else {
            original
        };
        entry["sha256"] = json!(digest(&bytes));
        entry["byte_length"] = json!(bytes.len());
        documents.push(bytes);
    }
    let mut catalog = Catalog::load_controlled_packages(
        vec![crate::support::ControlledPackage {
            index_bytes: serde_json::to_vec(&index).unwrap(),
            document_bytes: documents,
        }],
        crate::support::DiscoveryLimits::default(),
    )
    .expect("structurally valid compatibility vector must remain inspectable");
    // Bind the acquisition fixture to loopback after structural intake.
    catalog.models.get_mut(SUPPORT_REF).unwrap().asset_closures =
        fixture.models[MODEL].asset_closures.clone();
    if let Some(realization) = catalog
        .runtimes
        .get_mut(RUNTIME_REF)
        .unwrap()
        .realization
        .as_mut()
    {
        realization.components[0].source_uri = native.components[0].source_uri.clone();
    }
    catalog
}

fn model_target() -> Value {
    json!({"kind": "model", "selector": SUPPORT_REF})
}

async fn operation(
    host: &Host,
    key: &str,
    verb: &str,
    target: Value,
    mut options: Value,
) -> (u16, Value) {
    let kind = if target["kind"] == "runtime" {
        format!("runtimes.{verb}")
    } else {
        format!("models.{verb}")
    };
    let acquisition = (verb == "prepare").then(|| credential("huggingface", CANARY));
    if verb == "prepare" && options["evaluation_consent"].is_null() {
        options["evaluation_consent"] = json!(true);
    }
    host.prepare(CLIENT, key, &kind, target, options, acquisition)
        .await
}

async fn profile_settled(host: &Host, receipt: &Value) -> Value {
    let path = format!(
        "/v1/operations/{}",
        receipt["operation_id"].as_str().unwrap()
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (status, snapshot) = host.get(CLIENT, &path).await;
            assert_eq!(status, 200, "{snapshot}");
            if snapshot["state"] != "queued" && snapshot["state"] != "running" {
                return snapshot;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap()
}

async fn assert_discovery(host: &Host, path: &str, incompatible: bool) {
    let (status, response) = host.get(CLIENT, path).await;
    assert_eq!(status, 200, "{response}");
    let observations = response["item"]["observations"].as_array().unwrap();
    assert!(!observations.is_empty(), "{response}");
    let has_blocker = observations.iter().any(|observation| {
        observation["eligibility"]["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason["code"] == "incompatible_profile")
    });
    assert_eq!(has_blocker, incompatible, "{response}");
}

#[expect(
    clippy::disallowed_methods,
    reason = "read-only row counts in a disposable fixture Store"
)]
fn durable_counts(host: &Host) -> [i64; 6] {
    let db = rusqlite::Connection::open_with_flags(
        host.dir.path().join("engine/metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT (SELECT count(*) FROM preparation_operations), (SELECT count(*) FROM readiness_records),
                (SELECT count(*) FROM prepared_blobs), (SELECT count(*) FROM prepared_realizations),
                (SELECT count(*) FROM prepared_blob_refs), (SELECT count(*) FROM active_installations)",
        [],
        |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?]),
    )
    .unwrap()
}

#[expect(
    clippy::disallowed_methods,
    reason = "read one retained readiness record from the disposable Store"
)]
fn retained_readiness(host: &Host, check_id: &str) -> String {
    let db = rusqlite::Connection::open_with_flags(
        host.dir.path().join("engine/metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT record_json FROM readiness_records WHERE check_id = ?1",
        [check_id],
        |row| row.get(0),
    )
    .unwrap()
}

fn sealed_probe_bytes(
    host: &Host,
    target: &ResolvedPreparationTarget,
    realization_id: &str,
) -> Vec<u8> {
    let directory =
        crate::preparation::coordinator::installation_path(target, realization_id).unwrap();
    std::fs::read(
        host.dir
            .path()
            .join("engine")
            .join(directory.as_str())
            .join("runtime/fixture.zip"),
    )
    .unwrap()
}

async fn assert_prepare_refusal(host: &Host, target: Value) {
    let original = durable_counts(host);
    let (status, refusal) =
        operation(host, "fresh-incompatible", "prepare", target, json!({})).await;
    assert_eq!(status, 409, "{refusal}");
    assert_eq!(
        refusal["error"]["code"], "incompatible_profile",
        "{refusal}"
    );
    assert_eq!(refusal["error"]["retryable"], false, "{refusal}");
    assert_eq!(durable_counts(host), original);
}

async fn assert_verify_refusal(host: &Host, target: Value) {
    let (status, receipt) = operation(
        host,
        "fresh-incompatible-verify",
        "verify",
        target,
        json!({}),
    )
    .await;
    assert_eq!(status, 201, "{receipt}");
    let snapshot = profile_settled(host, &receipt).await;
    assert_eq!(snapshot["state"], "failed", "{snapshot}");
    assert_eq!(snapshot["error"], "incompatible_profile", "{snapshot}");
    assert!(
        snapshot["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["code"] == "incompatible_profile"
                    && finding["field"] == "compatibility"
                    && finding["guidance"] == "choose_a_compatible_profile"
            }),
        "{snapshot}"
    );
}

async fn legacy_without_realization() {
    let (origin, requests, server) = upstream().await;
    let catalog = profile_catalog(&origin, |runtime| {
        runtime.as_object_mut().unwrap().remove("realization");
    });
    let host = Host::start_composed(windows_host(), None, catalog, Some(origin)).await;
    assert_discovery(&host, &format!("/v1/runtimes/{RUNTIME_REF}"), false).await;
    assert_discovery(&host, &format!("/v1/models/{SUPPORT_REF}"), false).await;
    assert_prepare_refusal(&host, model_target()).await;
    let (status, receipt) =
        operation(&host, "legacy-verify", "verify", model_target(), json!({})).await;
    assert_eq!(status, 201, "{receipt}");
    let snapshot = profile_settled(&host, &receipt).await;
    assert_eq!(snapshot["state"], "failed", "{snapshot}");
    assert_eq!(snapshot["error"], "not_prepared", "{snapshot}");
    assert_eq!(durable_counts(&host), [1, 0, 0, 0, 0, 0]);
    assert!(requests.lock().unwrap().is_empty());
    server.abort();
    println!("legacy discovery and operation baseline completed");
}

async fn interpreter_authority() {
    legacy_without_realization().await;
    for (field, contradictory) in [
        ("version", "3.11.9 "),
        (
            "sha256",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
    ] {
        let (origin, requests, server) = upstream().await;
        let catalog = profile_catalog(&origin, |runtime| {
            runtime["interpreter"][field] = json!(contradictory);
        });
        let resolved_target = ResolvedPreparationTarget::Model {
            model_id: catalog.models[SUPPORT_REF].id.clone(),
            runtime_id: catalog.runtimes[RUNTIME_REF].id.clone(),
            variant: Some("cpu-ref".into()),
        };
        let catalog_revision = catalog.revision.clone();
        let facts = windows_host();
        let legacy = if field == "version" {
            // Seed prior accepted state with the captured IDs of the package
            // the upgraded host will inspect.
            let mut seed = catalog.clone();
            let runtime = seed.runtimes.get_mut(RUNTIME_REF).unwrap();
            let version = runtime
                .realization
                .as_ref()
                .unwrap()
                .python_spec
                .version
                .clone();
            runtime.declaration["interpreter"]["version"] = DeclarationValue::String(version);
            let host = Host::start_composed(facts.clone(), None, seed, Some(origin.clone())).await;
            let (status, receipt) = operation(
                &host,
                "retained-prepare",
                "prepare",
                model_target(),
                json!({}),
            )
            .await;
            assert_eq!(status, 201, "{receipt}");
            assert_eq!(profile_settled(&host, &receipt).await["phase"], "activated");
            let (status, verified) = operation(
                &host,
                "task-free-verify",
                "verify",
                model_target(),
                json!({}),
            )
            .await;
            assert_eq!(status, 201, "{verified}");
            assert_eq!(profile_settled(&host, &verified).await["phase"], "verified");
            let ready = host
                .store
                .query_active_readiness(resolved_target.clone(), catalog_revision.clone())
                .unwrap()
                .unwrap();
            let record = ready.readiness.unwrap();
            assert!(record.ready_and_fresh());
            let prior_json = retained_readiness(&host, &record.check_id);
            let sealed = sealed_probe_bytes(&host, &resolved_target, &record.realization_id);
            Some((host, receipt, record, prior_json, sealed))
        } else {
            None
        };
        let target = match field {
            "version" => model_target(),
            _ => json!({"kind": "runtime", "selector": RUNTIME_REF}),
        };
        // Reuse an accepted legacy installation and binding. The catalog fixture
        // keeps the captured IDs so the exercise reaches the normal reopen path.
        let (host, retained) = match legacy {
            Some((host, receipt, prior, prior_json, sealed)) => (
                host.reopen(facts, None, catalog, Some(origin), |_| {})
                    .await,
                Some((receipt, prior, prior_json, sealed)),
            ),
            None => (
                Host::start_composed(facts, None, catalog, Some(origin)).await,
                None,
            ),
        };
        let before_requests = requests.lock().unwrap().len();
        assert_discovery(&host, &format!("/v1/runtimes/{RUNTIME_REF}"), true).await;
        assert_discovery(&host, &format!("/v1/models/{SUPPORT_REF}"), true).await;
        if let Some((mut receipt, prior, prior_json, sealed)) = retained {
            let (status, replay) = operation(
                &host,
                "retained-prepare",
                "prepare",
                model_target(),
                json!({}),
            )
            .await;
            assert_eq!(status, 200, "{replay}");
            receipt["replayed"] = true.into();
            assert_eq!(replay, receipt);
            let (status, conflict) = operation(
                &host,
                "retained-prepare",
                "prepare",
                model_target(),
                json!({"evaluation_consent": false}),
            )
            .await;
            assert_eq!((status, code(&conflict)), (409, "idempotency_conflict"));
            assert_prepare_refusal(&host, target.clone()).await;
            assert_verify_refusal(&host, target.clone()).await;
            let after = host
                .store
                .query_active_readiness(resolved_target.clone(), catalog_revision)
                .unwrap()
                .unwrap();
            let failed = after.readiness.unwrap();
            assert_eq!(failed.status, ReadinessStatus::Invalid);
            assert_eq!(failed.fingerprint, prior.fingerprint);
            assert_ne!(failed.check_id, prior.check_id);
            assert_eq!(failed.realization_id, prior.realization_id);
            assert_eq!(retained_readiness(&host, &prior.check_id), prior_json);
            assert_eq!(
                sealed_probe_bytes(&host, &resolved_target, &prior.realization_id),
                sealed
            );

            let auth = host
                .store
                .authenticate(
                    ClientId::parse(format!("cli_{}", "42".repeat(16))).unwrap(),
                    TokenDigest::new(Sha256::digest([CLIENT; 32]).into()),
                )
                .unwrap();
            host.store.revoke_self(auth).unwrap();
            let (status, replay) =
                operation(&host, "retained-prepare", "prepare", target, json!({})).await;
            assert_eq!((status, code(&replay)), (401, "unauthorized"));
        } else {
            assert_prepare_refusal(&host, target.clone()).await;
            assert_verify_refusal(&host, target).await;
            assert_eq!(durable_counts(&host), [1, 0, 0, 0, 0, 0]);
        }
        assert_eq!(requests.lock().unwrap().len(), before_requests);
        server.abort();
    }
}

async fn fallback_scalars() {
    for (symbol, nested) in [('a', false), ('a', true), ('\u{1f642}', false)] {
        for limit in [128, 129] {
            let (origin, _requests, server) = upstream().await;
            let entry = symbol.to_string().repeat(limit);
            let catalog = profile_catalog(&origin, |runtime| {
                if nested {
                    runtime["realization"]["declared_cpu_fallbacks"] = json!([entry]);
                } else {
                    runtime["declared_cpu_fallbacks"] = json!([entry]);
                }
            });
            let host = Host::start_composed(windows_host(), None, catalog, Some(origin)).await;
            assert_discovery(&host, &format!("/v1/models/{SUPPORT_REF}"), limit == 129).await;
            if limit == 129 {
                assert_prepare_refusal(&host, model_target()).await;
                assert_verify_refusal(&host, model_target()).await;
                assert_eq!(durable_counts(&host), [1, 0, 0, 0, 0, 0]);
            } else {
                let (status, receipt) =
                    operation(&host, "compatible", "prepare", model_target(), json!({})).await;
                assert_eq!(status, 201, "{receipt}");
                assert_eq!(profile_settled(&host, &receipt).await["phase"], "activated");
                let (status, verified) = operation(
                    &host,
                    "compatible-verify",
                    "verify",
                    model_target(),
                    json!({}),
                )
                .await;
                assert_eq!(status, 201, "{verified}");
                assert_eq!(profile_settled(&host, &verified).await["phase"], "verified");
            }
            server.abort();
        }
    }
}

#[tokio::test]
#[ignore = "Invoked by the configured profile compatibility integration test"]
async fn run_profile_compatibility_scenario() {
    let scenario = std::env::var("DISSECT3D_PROFILE_COMPATIBILITY_SCENARIO").unwrap();
    match scenario.as_str() {
        "interpreter" => interpreter_authority().await,
        "fallback" => fallback_scalars().await,
        other => panic!("unknown profile compatibility scenario: {other}"),
    }
    println!("{scenario} completed");
}
