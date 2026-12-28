use super::*;

const MODULE: &[u8] = b"value = 42\r\n";
const MODULE_PATH: &str = "runtime/Lib/site-packages/example/models/block.py";

fn module_fixture(
    root: &OwnedRoot,
    wheel: &[(&str, &[u8])],
    overlay: &[(&str, &[u8])],
) -> (RealizationDescriptor, VerifiedBlobSet) {
    let (mut manifest, blobs) = fixture(
        root,
        vec![
            // Declaration order is deliberately opposite to realization order.
            (Role::Overlay, "block.py", MODULE.to_vec()),
            (
                Role::InterpreterArchive,
                "python.tar.gz",
                interpreter_archive(),
            ),
            (Role::Overlay, "overlay.zip", zip(overlay)),
            (Role::Wheel, "sample-1.0-py3-none-any.whl", zip(wheel)),
        ],
    );
    manifest.components[0].role = "python_module".into();
    manifest.components[0].name = "example.models.block".into();
    (manifest, blobs)
}

#[test]
fn python_module_is_staged_exactly_and_covered_by_sealed_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let (manifest, blobs) = module_fixture(&root, &[("example/__init__.py", b"# package")], &[]);
    let cancelled = AtomicBool::new(false);
    let staged = RelativePath::parse("staging/prep/op_module").unwrap();
    let context = StagingDir {
        root: &root,
        path: &staged,
        cancelled: &cancelled,
    };
    HybridRealizer
        .staging_bytes(&manifest, &blobs, &context)
        .unwrap();
    HybridRealizer.realize(&manifest, &blobs, &context).unwrap();
    let inventory: Inventory =
        decode_json(&read_inventory(&context, &context.child(INVENTORY_FILE).unwrap()).unwrap())
            .unwrap();
    let member = inventory
        .files
        .iter()
        .find(|file| file.path == MODULE_PATH)
        .unwrap();
    assert_eq!(member.sha256, hex(&Sha256::digest(MODULE)));
    assert_eq!(member.byte_length, MODULE.len() as u64);
    assert!(!member.executable);

    let path = context.child(MODULE_PATH).unwrap();
    let runtime = HybridRealizer.inspect(&manifest, &context).unwrap();
    let mut moved = manifest.clone();
    moved.components[0].name = "example.other.block".into();
    assert!(HybridRealizer.inspect(&moved, &context).is_err());
    let mut actual = Vec::new();
    root.open_read_only(&path)
        .unwrap()
        .read_to_end(&mut actual)
        .unwrap();
    assert_eq!(actual, MODULE);
    dissect3d_platform::preparation_files::verify_preparation_tree(
        &root,
        &staged,
        &runtime.files,
        &cancelled,
    )
    .unwrap();
    root.write_atomic(&path, b"value = 43\r\n").unwrap();
    assert!(
        dissect3d_platform::preparation_files::verify_preparation_tree(
            &root,
            &staged,
            &runtime.files,
            &cancelled
        )
        .is_err()
    );
}

#[test]
fn python_module_refuses_archive_collisions_and_import_shadows_during_scan() {
    for (in_overlay, name) in [
        (false, "example/models/block.py"),
        (true, "Lib/site-packages/example/models/BLOCK.py"),
        (false, "example/models/block.py/inside"),
        (false, "example/models/block/__init__.py"),
        (false, "example/models/block.cp311-win_amd64.pyd"),
        (false, "example/models.pyc"),
        (false, "example/models/__pycache__/block.cpython-311.pyc"),
        (
            true,
            "Lib/site-packages/example/models/__pycache__/block.cpython-311.opt-2.pyc",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData)
            .unwrap();
        let collision = [(name, b"other bytes".as_slice())];
        let (wheel, overlay) = if in_overlay {
            (&[][..], collision.as_slice())
        } else {
            (collision.as_slice(), &[][..])
        };
        let (manifest, blobs) = module_fixture(&root, wheel, overlay);
        let cancelled = AtomicBool::new(false);
        let staged = RelativePath::parse("staging/prep/op_module").unwrap();
        let context = StagingDir {
            root: &root,
            path: &staged,
            cancelled: &cancelled,
        };
        assert_eq!(
            HybridRealizer.staging_bytes(&manifest, &blobs, &context),
            Err(INTEGRITY),
            "{name}"
        );
        assert!(
            root.open_read_only(&context.child(MODULE_PATH).unwrap())
                .is_err()
        );
    }
}
