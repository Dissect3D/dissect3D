//! Execution authority exposed by authenticated model discovery.

use super::*;
use crate::preparation::profile::evidence_tests::load_profiles_with_receipt;
use crate::support::evidence::HardwareClass;

#[tokio::test]
async fn s_g02_02_discovery_uses_an_exact_receipt_without_changing_catalog_or_readiness() {
    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/evidence_attachment_v1.json"
    ))
    .unwrap();
    let hardware: HardwareClass = serde_json::from_value(fixture["host_scope"].clone()).unwrap();
    for (attached, matching, compatible, ordinary) in [
        (true, true, true, true),
        (true, false, true, false),
        (false, true, true, false),
        (true, true, false, false),
    ] {
        let driver = if compatible { "552.0" } else { "549.0" };
        let mut catalog = load_profiles_with_receipt(
            |support| {
                let mut other_task = support["tasks"][0].clone();
                other_task["task"]["version"] = json!("2.0");
                support["variants"][0]["task_keys"]
                    .as_array_mut()
                    .unwrap()
                    .push(other_task["task"].clone());
                support["tasks"].as_array_mut().unwrap().push(other_task);
            },
            attached.then_some(|receipt: &mut Value| {
                receipt["host_scope"]["driver_version"] = json!(driver);
            }),
        )
        .expect("valid catalog");
        let model = catalog.models.get_mut(MODEL).unwrap();
        // Run the production projection against immutable controlled declarations.
        model.test_only = false;
        let runtime = catalog.runtimes.get_mut(RUNTIME).unwrap();
        runtime.test_only = false;
        runtime.declaration["execution_kind"] = json!("managed_python").into();
        let python = &runtime.realization.as_ref().unwrap().python_spec;
        runtime.declaration["interpreter"] =
            json!({"version": python.version, "sha256": python.sha256}).into();
        let mut host = windows_host();
        let mut hardware = hardware.clone();
        if let HardwareClass::NvidiaCuda {
            os_build,
            driver_version,
            ..
        } = &mut hardware
        {
            *driver_version = driver.into();
            if !matching {
                *os_build = "19044".into();
            }
        }
        host.accelerator = HostAccelerator::NvidiaCuda {
            driver_version: Some(driver.into()),
        };
        host.hardware_class = Some(hardware);
        let host = Host::start_composed(host, None, catalog, None).await;
        let (status, shown) = host.get(0x41, &format!("/v1/models/{MODEL}")).await;
        assert_eq!(status, 200, "{shown}");
        let observation = &shown["item"]["observations"][0];
        assert_eq!(
            observation["execution_authorization"]["status"],
            if ordinary { "allowed" } else { "unavailable" }
        );
        assert_eq!(
            observation["execution_authorization"]["evaluation_required"],
            compatible && !ordinary
        );
        assert_eq!(observation["readiness"]["status"], "not_checked");
        assert_eq!(
            observation["tested_profiles"][0]["evidence_ids"],
            json!(["verification"])
        );
        assert_eq!(observation["evidence"]["ids"], json!(["verification"]));
        let (status, other) = host
            .get(
                0x41,
                &format!("/v1/models/{MODEL}?task_id=dissect3d.test.mesh-copy&task_version=2.0"),
            )
            .await;
        assert_eq!(status, 200, "{other}");
        assert_eq!(
            other["item"]["observations"][0]["execution_authorization"]["status"],
            "unavailable"
        );
        let (status, listed) = host.get(0x41, "/v1/models").await;
        assert_eq!(status, 200, "{listed}");
        assert_eq!(
            listed["items"][0]["observations"][0]["execution_authorization"],
            observation["execution_authorization"]
        );
    }
}
