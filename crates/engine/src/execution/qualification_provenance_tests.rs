use super::*;
use crate::domain::resources::ResourcePolicy;
use crate::resources::ProbeConfig;
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};

const DEVICE: &str = "GPU-00000000-0000-4000-8000-000000000001";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires DISSECT3D_S09_PYTHON_ARCHIVE and exact DISSECT3D_S09_PYTHON_VERSION"]
async fn qualification_observation_provenance_uses_bound_scope_and_survives_reverify() {
    for legacy_versions in [vec![], vec!["1.1", "1.2"], vec!["1.2", "1.1"]] {
        prove_readback(&legacy_versions).await;
    }
}

async fn prove_readback(legacy_versions: &[&str]) {
    let hardware = json!({
        "accelerator_kind":"nvidia_cuda","os":"windows","os_build":"19045.6466",
        "arch":"x86_64","driver_version":"552.0","pci_vendor_id":"0x10de",
        "pci_device_id":"0x2684","pci_subsystem_id":"0x168010de"
    });
    let archive = fixture_interpreter();
    let (wheel, adapter) = build_wheel(Case::QuietWithStdoutMarker, Some(DEVICE));
    let origin = start_origin_with(archive, wheel, |base, version, archive, wheel| {
        let mut catalog = controlled_catalog(base, version, archive, wheel, &adapter);
        let runtime = catalog.runtimes.get_mut(RUNTIME).unwrap();
        runtime.realization.as_mut().unwrap().accelerator_target =
            serde_json::from_value(json!({"kind":"nvidia_cuda","os":"windows","arch":"x86_64"}))
                .unwrap();
        let model = catalog.models.get_mut(MODEL).unwrap();
        let mut support = serde_json::to_value(&model.declaration).unwrap();
        support["tested_profiles"] = json!([{
            "id":"controlled", "task":{"id":"ref.image-to-parts-count","version":"1.0"},
            "runtime_ref":RUNTIME,"variant":VARIANT,"platform":"windows-x86_64-nvidia_cuda",
            "evidence_ids":["conformance-1-0"]
        }]);
        if !legacy_versions.is_empty() {
            support["evidence"] = Value::Array(
                legacy_versions
                    .iter()
                    .map(|version| {
                        json!({
                            "runtime_ref": RUNTIME, "conformance_kit_version": version,
                        })
                    })
                    .collect(),
            );
        }
        let support_bytes = serde_json::to_vec(&support).unwrap();
        model.document_sha256 = hex(&Sha256::digest(&support_bytes));
        model.declaration = dissect3d_api::decode_json(&support_bytes).unwrap();
        let mut receipt: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/evidence_attachment_v1.json"
        ))
        .unwrap();
        for (key, value) in [
            ("support_ref", json!(MODEL)),
            ("runtime_ref", json!(RUNTIME)),
            ("support_doc_sha256", json!(model.document_sha256)),
            ("runtime_doc_sha256", json!(runtime.document_sha256)),
            ("task_id", json!("ref.image-to-parts-count")),
            ("variant", json!(VARIANT)),
            ("host_scope", hardware.clone()),
            ("asset_digests", json!([hex(&Sha256::digest(WEIGHTS))])),
            (
                "runtime_component_digests",
                json!([hex(&Sha256::digest(archive)), hex(&Sha256::digest(wheel))]),
            ),
            (
                "adapter",
                json!({"id":support["adapter"]["id"],"revision":support["adapter"]["revision"],
                "interface_version":support["adapter"]["interface_version"],"sha256":adapter}),
            ),
        ] {
            receipt[key] = value;
        }
        catalog.attach_controlled_evidence(serde_json::to_vec(&receipt).unwrap());
        catalog
    })
    .await;
    let probe = ProbeConfig::ScriptedNative(Arc::new(move || {
        Ok(ProbeOutput {
        status: ProbeExitStatus::Exited(0),
        stdout: serde_json::to_vec(&json!({
            "report":{"probe_version":"1.0","status":"ok","devices":[{
                "device_id":"cuda:0","accelerator_kind":"cuda","name":"Controlled CUDA",
                "driver_or_os_version":"552.0","memory_model":"discrete_vram","physical_device_id":DEVICE,
                "memory":{"total_bytes":17179869184_u64,"driver_free_bytes":8589934592_u64}
            }]}, "hardware_classes":{"cuda:0":hardware}
        })).unwrap(),
        stderr: vec![], stdout_truncated: false, stderr_truncated: false, cleanup_confirmed: true,
    })
    }));
    let resources = Arc::new(ResourceMonitor::new(probe, ResourcePolicy::default()));
    resources.refresh().await;
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let bearer = enroll(&store);
    let catalog = origin.catalog.clone();
    let preparation = Arc::new(
        PreparationService::new(
            store.clone(),
            catalog.clone(),
            HostSource::ControlledLive(resources.clone(), HostOs::Windows, HostArch::X86_64),
        )
        .with_fixture_realizer(origin.endpoint.clone()),
    );
    let loaded = Arc::new(LoadedWorkers::default());
    let source = ProductionAttemptSource::new(
        store.clone(),
        catalog.clone(),
        preparation.clone(),
        resources.clone(),
        loaded.clone(),
    );
    #[cfg(unix)]
    let source = ProductionAttemptSource {
        guardian: Some(
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("dissect3d-worker-guardian"),
        ),
        ..source
    };
    let handle = Arc::new(start_prepared(
        ExecutionDependencies {
            root: store.preparation_root(),
            store: store.clone(),
            source: Arc::new(source),
            limits: ExecutionLimits::CONTROLLED,
        },
        loaded,
        resources.clone(),
    ));
    let provider = running_provider(
        store.clone(),
        catalog,
        resources,
        preparation,
        handle,
        bearer,
    )
    .await;
    let client = &provider.client;
    let prepared = prepare_model(client, "models.prepare", "qualification-prepare").await;
    assert_eq!(prepared["phase"], "activated", "{prepared}");
    let job = client
        .post(
            "/v1/jobs",
            "qualification-job",
            submit_body(client).await,
            StatusCode::CREATED,
        )
        .await;
    let job_id = job["job_id"].as_str().unwrap();
    let finished = settled(
        client,
        &format!("/v1/jobs/{job_id}"),
        &["queued", "running", "cancel_requested"],
    )
    .await;
    assert_eq!(finished["state"], "succeeded", "{finished}");
    let result_id = finished["result_ids"][0].as_str().unwrap();
    let path = format!("/v1/results/{result_id}/manifest");
    let manifest = client.get(&path).await;
    assert_eq!(
        manifest["provenance"]["conformance_kit_version"], "1.4",
        "{legacy_versions:?}"
    );
    let observation_path = format!("/v1/jobs/{job_id}/observation");
    let observation = client.get(&observation_path).await;
    assert_eq!(
        observation["observation"]["attempt_id"], manifest["attempt_id"],
        "{observation}"
    );
    assert_eq!(
        observation["observation"]["native_cleanup"]["evidence_kind"],
        "live_termination"
    );
    assert_eq!(
        observation["observation"]["offline_guard"]["intercepted_python_connections"],
        0
    );
    assert_eq!(observation["observation"]["complete"], true);
    let verified = prepare_model(client, "models.verify", "qualification-reverify").await;
    assert_eq!(verified["phase"], "verified", "{verified}");
    assert_eq!(client.get(&path).await, manifest);
    assert_eq!(client.get(&observation_path).await, observation);
    provider.finish().await;
}
