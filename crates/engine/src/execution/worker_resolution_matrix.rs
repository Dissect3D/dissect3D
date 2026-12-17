//! Historical source 24d562936089773d8e96a7d0b0ff685e4e8de15f.
//! Export its dissect3d_adapter_host package with Git LF bytes and set
//! DISSECT3D_RESOLUTION_HISTORICAL_ROOT to the package parent.
//! historical_attempt_files.rs preserves its attempt_files.rs.
//! previous_document reproduces its production_source.rs JSON expression.
use super::*;
use crate::execution::types;
#[path = "historical_attempt_files.rs"]
#[allow(dead_code)]
mod historical;

const OLD: &str = "2d0ba6f2a4dc868e9e1adc34344a57cd903102cbfb27e002d5ecd82fd21f16b9";

#[test]
#[ignore = "controlled historical and current Python closures"]
fn rust_producer_pair_matrix_and_exact_byte_bounds() {
    let old_root = PathBuf::from(
        std::env::var_os("DISSECT3D_RESOLUTION_HISTORICAL_ROOT")
            .or_else(|| std::env::var_os("G07_HISTORICAL_ROOT"))
            .expect("set DISSECT3D_RESOLUTION_HISTORICAL_ROOT to the historical package parent"),
    );
    let reader =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/worker_resolution/reader.py");
    let selection = selection();
    for (legacy, host) in [
        (true, "old"),
        (true, "known"),
        (false, "old"),
        (false, "known"),
        (false, "unknown"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData)
            .unwrap();
        let mut installation = install_host(
            &root,
            if host == "unknown" {
                "\n# Unlisted build\n"
            } else {
                ""
            },
        );
        if host == "old" {
            installation.runtime_files = HOST
                .iter()
                .map(|(name, _)| {
                    let path = RelativePath::parse(format!("{HOST_PACKAGE}/{name}")).unwrap();
                    let bytes =
                        std::fs::read(old_root.join("dissect3d_adapter_host").join(name)).unwrap();
                    root.write_atomic(&path, &bytes).unwrap();
                    StagedPreparationFile::new(path, digest(&bytes), bytes.len() as u64, false)
                })
                .collect();
        }
        let verified = sealed_host_digest(&root, &installation).unwrap();
        match host {
            "old" => assert_eq!(verified, OLD),
            "known" => assert_eq!(verified, KNOWN),
            _ => assert!(verified != KNOWN && verified != OLD),
        }
        let input = RelativePath::parse("input.bin".to_owned()).unwrap();
        root.write_atomic(&input, b"image").unwrap();
        let file = root.open_immutable_input(&input).unwrap();
        for size in [65_536, 65_537, 1_048_576, 1_048_577] {
            let assets = expanded_assets(&selection, size);
            let expected = previous_document(&selection, &assets);
            assert_eq!(expected.len(), size);
            let id = format!("att_{size:032x}");
            let dir = root.path_for_native_vfs(&attempt_folder(&id).unwrap());
            let mut command = WorkerCommand::new(std::env::current_exe().unwrap());
            if legacy {
                let handles = historical::prepare_attempt_files(
                    &root,
                    &id,
                    &expected,
                    b"{}",
                    &[historical::AttemptInput {
                        role: "image",
                        reader: &file,
                        sha256: "",
                        byte_length: 5,
                    }],
                    &mut command,
                )
                .unwrap();
                assert_eq!(handles.resolution_sha256, digest(&expected));
            } else {
                let bytes = bounded_prepared_resolution(
                    &selection,
                    TaskShape::ImagePartCount,
                    &[],
                    &assets,
                    &verified,
                );
                let limit = if host == "known" { 1_048_576 } else { 65_536 };
                let written = prepare_attempt_files_for_host(
                    &root,
                    &id,
                    (bytes.as_deref().unwrap_or(&expected), &verified),
                    b"{}",
                    &[AttemptInput {
                        role: "image",
                        reader: &file,
                        sha256: "",
                        byte_length: 5,
                    }],
                    &mut command,
                );
                if size > limit {
                    assert!(bytes.is_err() && written.is_err() && !dir.exists());
                    println!("new -> {host} {size}: refused before file");
                    continue;
                }
                assert_eq!(bytes.unwrap(), expected);
                assert_eq!(written.unwrap().resolution_sha256, digest(&expected));
            }
            drop(command);
            let path = dir.join("resolution.json");
            assert_eq!(std::fs::read(&path).unwrap(), expected);
            let outcome = if size <= if host == "old" { 65_536 } else { 1_048_576 } {
                "load"
            } else {
                "reject"
            };
            println!(
                "legacy={legacy} -> {host} {size}: wrote {} reader {outcome}",
                digest(&expected)
            );
            let status =
                std::process::Command::new(if cfg!(windows) { "python" } else { "python3" })
                    .arg("-B")
                    .arg(&reader)
                    .arg(root.path().join("runtime"))
                    .arg(path)
                    .arg(&verified)
                    .arg(outcome)
                    .status()
                    .unwrap();
            assert!(status.success());
        }
    }
    mismatched_sealed_inventory_refuses_instead_of_selecting_legacy_ceiling();
}
