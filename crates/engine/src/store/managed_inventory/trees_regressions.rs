use super::*;
use crate::support::declarations::RealizationDescriptor;
use dissect3d_platform::{AuthorityLease, RootPurpose};

#[test]
fn hybrid_inventory_accepts_damaged_known_and_partial_trees_but_refuses_extra_entries() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("data"), RootPurpose::EngineData).unwrap();
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let interpreter_digest = "0".repeat(64);
    let wheel_digest = "1".repeat(64);
    let declaration = serde_json::json!({
        "kind":"hybrid", "python_spec":{"version":"3.11.13", "abi":"cp311",
        "architecture":"x86_64-pc-windows-msvc", "sha256":interpreter_digest},
        "components":[
            {"role":"interpreter_archive","name":"python","provider_id":"fixture", "source_uri":"https://example.invalid/python.zip", "filename":"python.zip", "version":"1.0", "sha256":interpreter_digest, "byte_length":8, "license_id":"fixture", "provenance":"fixture"},
            {"role":"wheel","name":"package","provider_id":"fixture", "source_uri":"https://example.invalid/pkg.whl", "filename":"pkg-1.0-py3-none-any.whl", "version":"1.0", "sha256":wheel_digest, "byte_length":9, "license_id":"fixture", "provenance":"fixture"}
        ], "accelerator_target":{"kind":"nvidia_cuda", "os":"windows", "arch":"x86_64"},
        "verify_probes":[]
    });
    crate::support::declarations::check_fixture_realization(
        &serde_json::to_vec(&declaration).unwrap(),
    )
    .unwrap();
    let descriptor: RealizationDescriptor = serde_json::from_value(declaration).unwrap();
    let bindings = [
        format!("interpreter_archive:python.zip:{interpreter_digest}:8"),
        format!("wheel:pkg-1.0-py3-none-any.whl:{wheel_digest}:9"),
    ];
    let bytes = serde_json::to_vec(&serde_json::json!({"version":1,"components":bindings,
        "interpreter":"runtime/model.bin", "libraries":"runtime",
        "files":[{"path":"runtime/model.bin","sha256":"1".repeat(64),"byte_length":8,"executable":false}]})).unwrap();
    let expected =
        member_paths(crate::preparation::removal_members(&bytes, &descriptor).unwrap()).unwrap();
    assert_eq!(
        expected.keys().map(String::as_str).collect::<Vec<_>>(),
        ["hybrid-manifest.json", "runtime", "runtime/model.bin"]
    );
    let publish = |operation: &str, id: &str, include_member: bool, include_extra: bool| {
        let staged = RelativePath::parse(format!("staging/prep/{operation}")).unwrap();
        let tree = RelativePath::parse(format!("installations/r/{id}")).unwrap();
        let file = |name: &str| RelativePath::parse(format!("{}/{name}", staged.as_str())).unwrap();
        root.write_recovery_record(&file("hybrid-manifest.json"), &bytes)
            .unwrap();
        if include_member {
            root.write_recovery_record(&file("runtime/model.bin"), b"damaged bytes")
                .unwrap();
        }
        if include_extra {
            root.write_recovery_record(&file("runtime/unrelated"), b"keep")
                .unwrap();
        }
        dissect3d_platform::preparation_files::publish_immutable_dir(&root, &staged, &tree)
            .unwrap();
        tree
    };
    let damaged = publish("op_damaged", "abcdef0123456789", true, false);
    inspect(&root, &damaged, &expected).unwrap();
    let extra = publish("op_extra", "abcdef012345678a", true, true);
    assert!(inspect(&root, &extra, &expected).is_err());
    assert!(
        root.path()
            .join(format!("{}/runtime/unrelated", extra.as_str()))
            .exists()
    );
    let partial = publish("op_partial", "abcdef012345678b", false, false);
    inspect(&root, &partial, &expected).unwrap();
    for tree in [damaged, extra, partial] {
        root.reclaim_installation(&tree, true).unwrap();
        assert!(!root.path().join(tree.as_str()).exists());
    }
}
