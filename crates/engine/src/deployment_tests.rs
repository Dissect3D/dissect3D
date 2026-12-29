use super::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn write_valid_catalog(deploy_dir: &Path) {
    let catalog_dir = deploy_dir.join("catalog");
    let blobs_dir = catalog_dir.join("blobs").join("sha256");
    fs::create_dir_all(&blobs_dir).expect("create catalog blobs dir");

    let index_bytes = serde_json::to_vec(&json!({
        "schema_version": "1.0",
        "required_features": [],
        "documents": [],
        "aliases": []
    }))
    .expect("encode empty valid index");
    let index_hash = sha256_hex(&index_bytes);
    fs::write(catalog_dir.join("index.json"), &index_bytes).expect("write index.json");

    let pin_bytes = serde_json::to_vec(&json!({
        "schema_version": "1.0",
        "required_features": [],
        "catalog_dir": "catalog",
        "index": {
            "sha256": index_hash,
            "byte_length": index_bytes.len()
        }
    }))
    .expect("encode catalog-pin.json");
    fs::write(deploy_dir.join("catalog-pin.json"), pin_bytes).expect("write catalog-pin.json");
}

fn write_packaged_files(deploy_dir: &Path) {
    let required_binaries: &[&str] = if cfg!(windows) {
        &[
            "dissect3d.exe",
            "dissect3d-engine.exe",
            "dissect3d-maintenance.exe",
        ]
    } else {
        &[
            "dissect3d",
            "dissect3d-engine",
            "dissect3d-maintenance",
            "dissect3d-worker-guardian",
        ]
    };
    for binary in required_binaries {
        fs::write(deploy_dir.join(binary), b"stub-binary").expect("write stub binary");
    }
    let notices = deploy_dir.join("notices");
    fs::create_dir_all(&notices).expect("create notices dir");
    fs::write(notices.join("NOTICE"), b"NOTICE").expect("write NOTICE");
    fs::write(notices.join("LICENSE"), b"MIT License\n").expect("write LICENSE");
    fs::write(
        notices.join("THIRD_PARTY_NOTICES"),
        b"Third-party notices\n",
    )
    .expect("write THIRD_PARTY_NOTICES");
}

#[test]
fn source_mode_accepts_absent_or_valid_pin_and_rejects_corrupt_pin_without_side_effects() {
    let dir = tempfile::tempdir().expect("isolated deployment dir");
    verify_deployment_in(dir.path()).expect("absent pin succeeds in source mode");
    assert_eq!(
        fs::read_dir(dir.path()).expect("list dir").count(),
        0,
        "verification must not create any files"
    );

    write_valid_catalog(dir.path());
    verify_deployment_in(dir.path()).expect("valid pinned catalog succeeds");

    fs::write(dir.path().join("catalog-pin.json"), b"{\"schema_version\":").expect("corrupt pin");
    assert_eq!(
        verify_deployment_in(dir.path()),
        Err(DeploymentVerifyError::InvalidCatalog)
    );
}

#[test]
fn source_mode_rejects_corrupt_index_closure() {
    let dir = tempfile::tempdir().expect("isolated deployment dir");
    write_valid_catalog(dir.path());
    fs::write(dir.path().join("catalog").join("index.json"), b"corrupted")
        .expect("corrupt index.json");
    assert_eq!(
        verify_deployment_in(dir.path()),
        Err(DeploymentVerifyError::InvalidCatalog)
    );
}

#[test]
fn packaged_mode_requires_pin_binaries_and_notices_independently_of_source_mode() {
    let dir = tempfile::tempdir().expect("isolated packaged dir");
    write_packaged_files(dir.path());

    // Source mode accepts missing pin, while packaged mode rejects it.
    verify_deployment_in(dir.path()).expect("source mode allows absent pin");
    assert_eq!(
        verify_packaged_deployment(dir.path()),
        Err(DeploymentVerifyError::MissingCatalogPin)
    );

    write_valid_catalog(dir.path());
    verify_packaged_deployment(dir.path()).expect("complete packaged layout passes");

    // Removing a required notice fails packaged validation.
    fs::remove_file(dir.path().join("notices").join("THIRD_PARTY_NOTICES")).expect("remove notice");
    assert_eq!(
        verify_packaged_deployment(dir.path()),
        Err(DeploymentVerifyError::MissingNotices)
    );
    fs::write(
        dir.path().join("notices").join("THIRD_PARTY_NOTICES"),
        b"Third-party notices\n",
    )
    .expect("restore notice");

    // Removing a required binary fails packaged validation.
    let cli_name = if cfg!(windows) {
        "dissect3d.exe"
    } else {
        "dissect3d"
    };
    fs::remove_file(dir.path().join(cli_name)).expect("remove cli binary");
    assert_eq!(
        verify_packaged_deployment(dir.path()),
        Err(DeploymentVerifyError::MissingBinary)
    );
}
