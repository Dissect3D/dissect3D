use super::*;
use dissect3d_platform::preparation_files::{
    publish_immutable_dir, verify_installed_preparation_file,
    verify_installed_preparation_membership,
};
use dissect3d_platform::{OwnedRoot, RootPurpose};
use std::io::{Cursor, Write};
use std::sync::atomic::AtomicBool;

#[path = "hybrid_python_module_tests.rs"]
mod hybrid_python_module_tests;

fn role_tag(role: Role) -> &'static str {
    match role {
        Role::InterpreterArchive => "interpreter_archive",
        Role::Wheel => "wheel",
        Role::Overlay => "overlay",
        Role::PythonModule => "python_module",
    }
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        archive.start_file(*name, options).unwrap();
        archive.write_all(bytes).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

fn interpreter_archive() -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder
        .write_all(&tar_entry("python/python.exe", b"interpreter"))
        .unwrap();
    encoder.finish().unwrap()
}

fn tar_entry(path: &str, bytes: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_ustar();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o755);
    builder.append_data(&mut header, path, bytes).unwrap();
    builder.into_inner().unwrap()
}

fn fixture(
    root: &OwnedRoot,
    archives: Vec<(Role, &str, Vec<u8>)>,
) -> (RealizationDescriptor, VerifiedBlobSet) {
    let mut interpreter = String::new();
    let mut components = Vec::new();
    let mut blobs = Vec::new();
    for (index, (role, filename, bytes)) in archives.into_iter().enumerate() {
        let digest = hex(&Sha256::digest(&bytes));
        if role == Role::InterpreterArchive {
            interpreter = digest.clone();
        }
        let mut writer = root.begin_blob(&digest, bytes.len() as u64).unwrap();
        writer.write_chunk(&bytes).unwrap();
        blobs.push(writer.finish().unwrap());
        components.push(serde_json::json!({
            "role": role_tag(role), "name": format!("component-{index}"),
            "provider_id":"fixture", "source_uri": "https://example.invalid/component",
            "filename": filename, "version":"1.0", "sha256": digest,
            "byte_length": bytes.len(), "license_id":"fixture",
            "provenance":"synthetic runtime fixture"
        }));
    }
    let manifest = serde_json::from_value(serde_json::json!({
        "kind":"hybrid",
        "python_spec":{
            "version":"3.11.13", "abi":"cp311",
            "architecture":"x86_64-pc-windows-msvc", "sha256":interpreter,
        },
        "components":components,
        "accelerator_target":{"kind":"nvidia_cuda","os":"windows","arch":"x86_64"},
        "verify_probes":[],
    }))
    .unwrap();
    (manifest, blobs)
}

#[test]
fn hybrid_round_trips_sealed_overlay_and_unlisted_wheel_members() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let (manifest, blobs) = fixture(
        &root,
        vec![
            (
                Role::Overlay,
                "overlay.zip",
                zip(&[
                    ("Lib/site-packages/pkg.py", b"patched"),
                    ("msvcp140.dll", b"runtime library"),
                ]),
            ),
            (
                Role::Overlay,
                "overlay-extra.tar.zst",
                ruzstd::encoding::compress_to_vec(
                    tar_entry("extra.dll", b"extra").as_slice(),
                    ruzstd::encoding::CompressionLevel::Uncompressed,
                ),
            ),
            (
                Role::Wheel,
                "sample-1.0-py3-none-any.whl",
                zip(&[
                    ("pkg.py", b"original"),
                    ("empty.py", b""),
                    ("sample-1.0.dist-info/RECORD", b""),
                ]),
            ),
            (
                Role::InterpreterArchive,
                "python.tar.gz",
                interpreter_archive(),
            ),
        ],
    );
    let cancelled = AtomicBool::new(false);
    let staged = RelativePath::parse("staging/prep/op_hybrid").unwrap();
    let context = StagingDir {
        root: &root,
        path: &staged,
        cancelled: &cancelled,
    };
    let staged_runtime = HybridRealizer.realize(&manifest, &blobs, &context).unwrap();
    let inventory_path = context.child(INVENTORY_FILE).unwrap();
    let original = read_inventory(&context, &inventory_path).unwrap();
    let trusted = [ContentDigest::parse(hex(&Sha256::digest(&original))).unwrap()];
    check_inventory_binding(&staged_runtime, &context, &trusted).unwrap();

    let mut altered: Inventory = decode_json(&original).unwrap();
    let member = altered
        .files
        .iter_mut()
        .find(|file| file.path.ends_with("/pkg.py"))
        .unwrap();
    let member_path = context.child(&member.path).unwrap();
    member.sha256 = hex(&Sha256::digest(b"rehash!"));
    root.write_atomic(&member_path, b"rehash!").unwrap();
    root.write_atomic(&inventory_path, &serde_json::to_vec(&altered).unwrap())
        .unwrap();
    let altered_runtime = HybridRealizer.inspect(&manifest, &context).unwrap();
    dissect3d_platform::preparation_files::verify_preparation_tree(
        &root,
        &staged,
        &altered_runtime.files,
        &cancelled,
    )
    .unwrap();
    assert_eq!(
        check_inventory_binding(&altered_runtime, &context, &trusted),
        Err(INTEGRITY)
    );
    root.write_atomic(&member_path, b"patched").unwrap();
    root.write_atomic(&inventory_path, &original).unwrap();
    let installed = RelativePath::parse("installations/r/abcdef0123456789").unwrap();
    publish_immutable_dir(&root, &staged, &installed).unwrap();
    let context = StagingDir {
        path: &installed,
        ..context
    };
    let runtime = HybridRealizer.inspect(&manifest, &context).unwrap();
    check_inventory_binding(&runtime, &context, &trusted).unwrap();
    let path = context.child("runtime/Lib/site-packages/pkg.py").unwrap();
    let mut patched = Vec::new();
    root.open_read_only(&path)
        .unwrap()
        .read_to_end(&mut patched)
        .unwrap();
    assert_eq!(patched, b"patched");
    for file in &runtime.files {
        verify_installed_preparation_file(&root, file, &cancelled).unwrap();
    }
    verify_installed_preparation_membership(&root, &installed, &runtime.files, &cancelled).unwrap();
    let mut changed_binding = manifest.clone();
    changed_binding.components[0].sha256 = "0".repeat(64);
    assert!(HybridRealizer.inspect(&changed_binding, &context).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in [
            "",
            "/runtime",
            "/runtime/Lib",
            "/runtime/Lib/site-packages",
            "/runtime/Lib/site-packages/sample-1.0.dist-info",
        ] {
            std::fs::set_permissions(
                root.path()
                    .join(format!("{}{directory}", installed.as_str())),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
    }
}

#[test]
fn hybrid_refuses_unsafe_and_colliding_paths_and_bounds_work() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let cancelled = AtomicBool::new(false);
    for (index, name) in ["../escape", "file:ads", "/absolute", "pkg.py", "Pkg.py"]
        .into_iter()
        .enumerate()
    {
        let (manifest, blobs) = fixture(
            &root,
            vec![
                (
                    Role::InterpreterArchive,
                    "python.tar.gz",
                    interpreter_archive(),
                ),
                (
                    Role::Wheel,
                    "first-1.0-py3-none-any.whl",
                    zip(&[("pkg.py", b"first")]),
                ),
                (
                    Role::Wheel,
                    "second-1.0-py3-none-any.whl",
                    zip(&[(name, b"second")]),
                ),
            ],
        );
        let staged = RelativePath::parse(format!("staging/prep/op_unsafe_{index}")).unwrap();
        let context = StagingDir {
            root: &root,
            path: &staged,
            cancelled: &cancelled,
        };
        assert_eq!(
            HybridRealizer.realize(&manifest, &blobs, &context).err(),
            Some(INTEGRITY),
            "{name}"
        );
    }
    let staged = RelativePath::parse("staging/prep/op_overflow").unwrap();
    let context = StagingDir {
        root: &root,
        path: &staged,
        cancelled: &cancelled,
    };
    let mut tree = Extraction::default();
    let mut component = Component {
        role: Role::Overlay,
        site_packages: "Lib/site-packages".into(),
        staging: &context,
        tree: &mut tree,
        seen: BTreeSet::new(),
        write: true,
    };
    assert_eq!(
        component.member("file", false, MAX_EXTRACTED_BYTES + 1, 0, &[][..]),
        Err(ErrorCode::CapacityExceeded)
    );
    let (manifest, blobs) = fixture(
        &root,
        vec![
            (
                Role::InterpreterArchive,
                "python.tar.gz",
                interpreter_archive(),
            ),
            (
                Role::Wheel,
                "first-1.0-py3-none-any.whl",
                zip(&[("pkg.py", b"first")]),
            ),
        ],
    );
    cancelled.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(
        HybridRealizer.realize(&manifest, &blobs, &context).err(),
        Some(ErrorCode::EngineStopping)
    );
}

#[test]
fn preflight_reserves_expanded_payload_and_inventory_before_staging() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let cancelled = AtomicBool::new(false);
    let staged = RelativePath::parse("staging/prep/op_estimate").unwrap();
    let context = StagingDir {
        root: &root,
        path: &staged,
        cancelled: &cancelled,
    };
    let expanded = vec![0; 2 << 20];
    let wheel = zip(&[("sample-1.0.data/purelib/module.py", &expanded)]);
    assert!(wheel.len() < expanded.len() / 10);
    let (manifest, blobs) = fixture(
        &root,
        vec![
            (
                Role::InterpreterArchive,
                "python.tar.gz",
                interpreter_archive(),
            ),
            (Role::Wheel, "sample-1.0-py3-none-any.whl", wheel),
        ],
    );
    let estimate = HybridRealizer
        .staging_bytes(&manifest, &blobs, &context)
        .unwrap();
    assert!(
        estimate >= expanded.len() as u64 + 2 * MAX_INVENTORY_BYTES + 3 * STAGING_ENTRY_OVERHEAD
    );
    assert!(!root.path_for_native_vfs(&staged).exists());
}

#[test]
fn wheel_install_schemes_and_overlay_ownership_are_checked_after_mapping() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let cancelled = AtomicBool::new(false);
    for (case, extra, expected) in [
        (
            "purelib",
            vec![(
                Role::Wheel,
                "sample.whl",
                zip(&[
                    ("sample.data/purelib/a.py", b"pure"),
                    ("sample.data/platlib/native.dll", b"plat"),
                ]),
            )],
            None,
        ),
        (
            "mapped_collision",
            vec![(
                Role::Wheel,
                "sample.whl",
                zip(&[
                    ("scope/A.py", b"root"),
                    ("sample.data/platlib/scope/a.py", b"move"),
                ]),
            )],
            Some(INTEGRITY),
        ),
        (
            "unsupported",
            vec![(
                Role::Wheel,
                "sample.whl",
                zip(&[("sample.data/scripts/setup", b"unsupported")]),
            )],
            Some(ErrorCode::IncompatibleProfile),
        ),
        (
            "base_replacement",
            vec![
                (
                    Role::Wheel,
                    "sample.whl",
                    zip(&[("sample.data/purelib/a.py", b"base")]),
                ),
                (
                    Role::Overlay,
                    "overlay.zip",
                    zip(&[("Lib/site-packages/a.py", b"patched")]),
                ),
            ],
            None,
        ),
        (
            "two_overlays",
            vec![
                (Role::Wheel, "sample.whl", zip(&[("a.py", b"base")])),
                (
                    Role::Overlay,
                    "overlay.zip",
                    zip(&[("Lib/site-packages/a.py", b"patched")]),
                ),
                (
                    Role::Overlay,
                    "other.zip",
                    zip(&[("Lib/site-packages/a.py", b"ambiguous")]),
                ),
            ],
            Some(INTEGRITY),
        ),
    ] {
        let mut components = vec![(
            Role::InterpreterArchive,
            "python.tar.gz",
            interpreter_archive(),
        )];
        components.extend(extra);
        let (manifest, blobs) = fixture(&root, components);
        let staged = RelativePath::parse(format!("staging/prep/op_{case}")).unwrap();
        let context = StagingDir {
            root: &root,
            path: &staged,
            cancelled: &cancelled,
        };
        assert_eq!(
            HybridRealizer
                .staging_bytes(&manifest, &blobs, &context)
                .err(),
            expected,
            "{case}"
        );
        assert!(!root.path_for_native_vfs(&staged).exists(), "{case}");
        if expected.is_none() {
            HybridRealizer.realize(&manifest, &blobs, &context).unwrap();
            let pure = context.child("runtime/Lib/site-packages/a.py").unwrap();
            let contents = std::fs::read(root.path_for_native_vfs(&pure)).unwrap();
            if case == "purelib" {
                assert_eq!(contents, b"pure");
                let plat = context
                    .child("runtime/Lib/site-packages/native.dll")
                    .unwrap();
                assert_eq!(
                    std::fs::read(root.path_for_native_vfs(&plat)).unwrap(),
                    b"plat"
                );
            } else {
                assert_eq!(contents, b"patched");
            }
        }
    }
}

#[test]
fn zstd_rejects_a_bad_checksum_and_appended_frame_before_staging() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let cancelled = AtomicBool::new(false);
    let single = ruzstd::encoding::compress_to_vec(
        tar_entry("extra.dll", b"extra").as_slice(),
        ruzstd::encoding::CompressionLevel::Uncompressed,
    );
    assert_ne!(single[4] & 4, 0, "fixture has a content checksum");
    let mut damaged = single.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let doubled = [single.as_slice(), single.as_slice()].concat();
    for (index, archive) in [single, damaged, doubled].into_iter().enumerate() {
        let (manifest, blobs) = fixture(
            &root,
            vec![
                (
                    Role::InterpreterArchive,
                    "python.tar.gz",
                    interpreter_archive(),
                ),
                (Role::Wheel, "sample.whl", zip(&[("a.py", b"base")])),
                (Role::Overlay, "overlay.tar.zst", archive),
            ],
        );
        let staged = RelativePath::parse(format!("staging/prep/op_zstd_{index}")).unwrap();
        let context = StagingDir {
            root: &root,
            path: &staged,
            cancelled: &cancelled,
        };
        let expected = (index != 0).then_some(INTEGRITY);
        assert_eq!(
            HybridRealizer
                .staging_bytes(&manifest, &blobs, &context)
                .err(),
            expected
        );
        assert!(!root.path_for_native_vfs(&staged).exists());
    }
}

#[test]
fn zip_preflight_limits_index_and_preserves_overlap_rejection() {
    let good = zip(&[("entry", b"content")]);
    assert_eq!(
        hybrid_zip::open(Cursor::new(good.clone()), 0).err(),
        Some(ErrorCode::CapacityExceeded)
    );
    let mut oversized = good.clone();
    let end = oversized.len() - 22;
    oversized[end + 12..end + 16].copy_from_slice(&(33_u32 << 20).to_le_bytes());
    assert_eq!(
        hybrid_zip::open(Cursor::new(oversized), MAX_ENTRIES).err(),
        Some(ErrorCode::CapacityExceeded)
    );
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    archive
        .start_file("first", zip::write::SimpleFileOptions::default())
        .unwrap();
    archive.write_all(b"shared content").unwrap();
    archive.shallow_copy_file("first", "second").unwrap();
    let overlapping = archive.finish().unwrap().into_inner();
    assert_eq!(
        hybrid_zip::open(Cursor::new(overlapping), MAX_ENTRIES).err(),
        Some(INTEGRITY)
    );
}

#[test]
fn zip64_directory_is_bounded_before_indexing() {
    let mut archive = zip(&[("entry", b"content")]);
    let end = archive.len() - 22;
    let mut legacy = archive.split_off(end);
    let length = u32::from_le_bytes(legacy[12..16].try_into().unwrap());
    let start = u32::from_le_bytes(legacy[16..20].try_into().unwrap());
    let mut record = [0_u8; 56];
    record[..4].copy_from_slice(b"PK\x06\x06");
    record[4..12].copy_from_slice(&44_u64.to_le_bytes());
    record[12..16].copy_from_slice(&[45, 0, 45, 0]);
    record[24..32].copy_from_slice(&1_u64.to_le_bytes());
    record[32..40].copy_from_slice(&1_u64.to_le_bytes());
    record[40..48].copy_from_slice(&u64::from(length).to_le_bytes());
    record[48..56].copy_from_slice(&u64::from(start).to_le_bytes());
    let mut locator = [0_u8; 20];
    locator[..4].copy_from_slice(b"PK\x06\x07");
    locator[8..16].copy_from_slice(&(end as u64).to_le_bytes());
    locator[16..20].copy_from_slice(&1_u32.to_le_bytes());
    legacy[8..20].fill(0xff);
    archive.extend(record);
    archive.extend(locator);
    archive.extend(legacy);

    assert_eq!(hybrid_zip::open(Cursor::new(&archive), 1).unwrap().len(), 1);
    assert_eq!(
        hybrid_zip::open(Cursor::new(&archive), 0).err(),
        Some(ErrorCode::CapacityExceeded)
    );
}
