use super::*;

#[test]
fn hardware_class_is_bound_to_the_native_device_observation() {
    let fixture: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/evidence_attachment_v1.json"
    ))
    .unwrap();
    let mut payload = serde_json::json!({
        "report": {
            "probe_version": "1.0",
            "status": "ok",
            "devices": [{
                "device_id": "cuda:0",
                "accelerator_kind": "cuda",
                "name": "controlled device",
                "driver_or_os_version": "552.0",
                "memory_model": "discrete_vram",
                "memory": {"total_bytes": 1000, "driver_free_bytes": 500}
            }]
        },
        "hardware_classes": {"cuda:0": fixture["host_scope"].clone()}
    });
    let decode = |payload: &serde_json::Value, native| {
        let stdout = serde_json::to_vec(payload).unwrap();
        let output = move || {
            Ok(ProbeOutput {
                status: ProbeExitStatus::Exited(0),
                stdout: stdout.clone(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                cleanup_confirmed: true,
            })
        };
        if native {
            run(
                &ProbeConfig::ScriptedNative(std::sync::Arc::new(output)),
                Duration::from_secs(1),
                16_384,
                None,
            )
        } else {
            classify(output())
        }
    };
    let ProbeOutcome::Report(_, classes, _) = decode(&payload, true) else {
        panic!("matching native observation rejected");
    };
    assert!(classes.contains_key("cuda:0"));
    assert!(matches!(decode(&payload, false), ProbeOutcome::Failed(_)));
    payload["hardware_classes"]["cuda:0"]["driver_version"] = serde_json::json!("552.1");
    let ProbeOutcome::Report(_, classes, _) = decode(&payload, true) else {
        panic!("the public probe observation should remain readable");
    };
    assert!(classes.is_empty());
}

#[test]
fn legacy_probe_output_remains_readable_by_the_closed_v1_reader() {
    let snapshot = NativeProbeSnapshot::NoSupportedAccelerator;
    let old = encode_native_report(snapshot.clone(), false).unwrap();
    assert!(decode_json::<ProbeReport>(&old).unwrap().validate().is_ok());
    let new = encode_native_report(snapshot, true).unwrap();
    let extended = decode_json::<NativeReport>(&new).unwrap();
    assert!(extended.report.validate().is_ok());
    assert!(decode_json::<ProbeReport>(&new).is_err());
}
