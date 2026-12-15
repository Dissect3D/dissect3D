#[test]
#[ignore = "requires a native Apple Silicon host with a Metal device"]
fn mps_native_snapshot_reports_a_stable_private_device_identity() {
    let super::NativeProbeSnapshot::Ok(first) = super::detect() else {
        // The native witness runs on Apple Silicon with Metal available.
        panic!("Apple Silicon Metal device unavailable");
    };
    let super::NativeProbeSnapshot::Ok(second) = super::detect() else {
        panic!("repeat Metal observation unavailable");
    };
    let identity = first[0]
        .physical_id
        .as_deref()
        .expect("private MPS identity");
    assert!(identity.starts_with("MPS-"));
    assert_eq!(identity.len(), 36);
    assert!(second[0].physical_id.as_deref() == Some(identity));
}
