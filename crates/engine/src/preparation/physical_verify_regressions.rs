//! S-G03-02 connected verification through the platform-report boundary.

use super::*;
use crate::domain::resources::ResourcePolicy;
use crate::resources::{ProbeConfig, ResourceMonitor};
use dissect3d_platform::{ProbeExitStatus, ProbeOutput};
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn s_g03_02_verify_refuses_physical_replacement_during_its_probe() {
    const ORIGINAL: &str = "MPS-11111111111111111111111111111111";
    const REPLACEMENT: &str = "MPS-22222222222222222222222222222222";
    let (base, _, server) = upstream().await;
    let catalog = composed_catalog(&base, digest(SHARD));
    let (_, profile) = controlled_host();
    let stage = Arc::new(AtomicUsize::new(0));
    let read_stage = stage.clone();
    let probe = move || {
        let identity = match read_stage.load(Ordering::SeqCst) {
            0 => Some(ORIGINAL),
            1 => {
                read_stage.store(2, Ordering::SeqCst);
                Some(ORIGINAL)
            }
            2 => Some(REPLACEMENT),
            _ => None,
        };
        Ok(ProbeOutput {
            status: ProbeExitStatus::Exited(0),
            stdout: serde_json::to_vec(&json!({
                "report": {
                    "probe_version":"1.0",
                    "status":"ok",
                    "devices":[{
                        "device_id":"mps:0", "accelerator_kind":"mps", "name":"Controlled Apple GPU",
                        "driver_or_os_version":"15.7.9", "memory_model":"unified_memory", "memory":{}
                    }],
                },
                "hardware_classes":{"mps:0":{
                    "accelerator_kind":"apple_mps","os":"macos","os_build":"24G830",
                    "arch":"aarch64","soc_model":"Controlled Apple SoC"
                }},
                "mps_identity":identity
            }))
            .unwrap(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
            cleanup_confirmed: true,
        })
    };
    let monitor = Arc::new(ResourceMonitor::new(
        ProbeConfig::ScriptedNative(Arc::new(probe)),
        ResourcePolicy::default(),
    ));
    assert_eq!(
        monitor.refresh().await.probe_status,
        dissect3d_api::ProbeStatus::Ok
    );
    let host = Host::start_composed_source(
        HostSource::Live(monitor),
        Some(profile),
        catalog,
        Some(base),
    )
    .await;
    let (status, prepared) = host
        .prepare(
            0x41,
            "s-g03-02-prepare",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201, "{prepared}");
    assert_eq!(settled(&host, &prepared).await["phase"], "activated");
    let verify = |key| host.prepare(0x41, key, "models.verify", model(), json!({}), None);
    let (status, control) = verify("s-g03-02-control").await;
    assert_eq!(status, 201, "{control}");
    let control = settled(&host, &control).await;
    assert_eq!(control["phase"], "verified", "{control}");
    stage.store(1, Ordering::SeqCst);
    let (status, swapped) = verify("s-g03-02-swap").await;
    assert_eq!(status, 201, "{swapped}");
    let swapped = settled(&host, &swapped).await;
    assert_eq!(swapped["state"], "failed", "{swapped}");
    assert!(
        swapped["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["code"] == "host_environment_changed"),
        "{swapped}"
    );
    assert!(!swapped.to_string().contains(ORIGINAL));
    assert!(!swapped.to_string().contains(REPLACEMENT));
    stage.store(3, Ordering::SeqCst);
    let (status, unknown) = verify("s-g03-02-missing").await;
    assert_eq!(status, 201, "{unknown}");
    let unknown = settled(&host, &unknown).await;
    assert_eq!(unknown["state"], "failed", "{unknown}");
    assert!(
        unknown["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["code"] == "host_environment_changed")
    );
    assert_ne!(control["operation_id"], unknown["operation_id"]);
    server.abort();
}
