#![expect(clippy::unwrap_used, reason = "test-support package regressions")]

use super::packages::*;
use crate::support::{Catalog, DiscoveryLimits};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

fn reference(name: &str) -> PathBuf {
    repo_root()
        .join("adapters/reference")
        .join(name)
        .canonicalize()
        .unwrap()
}

fn launch() -> HostLaunch {
    HostLaunch {
        python_bin: PathBuf::from(if cfg!(windows) {
            r"C:\python\python.exe"
        } else {
            "/usr/bin/python3"
        }),
        ..HostLaunch::default()
    }
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A private copy of a reference package whose support document is changed
/// by `edit`, with `index.json` re-pinned to the new bytes.
fn mutated_copy(name: &str, edit: impl FnOnce(&mut Value)) -> (tempfile::TempDir, PathBuf) {
    let source = reference(name);
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join(name);
    std::fs::create_dir_all(dir.join("schemas")).unwrap();
    for entry in std::fs::read_dir(source.join("schemas")).unwrap() {
        let path = entry.unwrap().path();
        std::fs::copy(&path, dir.join("schemas").join(path.file_name().unwrap())).unwrap();
    }
    for file in ["runtime.json", "index.json"] {
        std::fs::copy(source.join(file), dir.join(file)).unwrap();
    }
    for entry in std::fs::read_dir(&source).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "py") {
            std::fs::copy(&path, dir.join(path.file_name().unwrap())).unwrap();
        }
    }
    let old = std::fs::read(source.join("support.json")).unwrap();
    let mut support: Value = serde_json::from_slice(&old).unwrap();
    edit(&mut support);
    let new = serde_json::to_vec(&support).unwrap();
    std::fs::write(dir.join("support.json"), &new).unwrap();
    let mut index: Value =
        serde_json::from_slice(&std::fs::read(dir.join("index.json")).unwrap()).unwrap();
    for document in index["documents"].as_array_mut().unwrap() {
        if document["sha256"] == hex(&old).as_str() {
            document["sha256"] = hex(&new).into();
            document["byte_length"] = new.len().into();
        }
    }
    std::fs::write(dir.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    (temp, dir)
}

#[test]
fn packages_match_index_documents_by_exact_digest() {
    let package = load_package(&reference("mesh-part-processing")).unwrap();
    assert_eq!(package.support_refs, ["ref.mesh-part-processing@1.0"]);
    // Every indexed document is the file of exactly that digest.
    let index: Value = serde_json::from_slice(&package.package.index_bytes).unwrap();
    let documents = index["documents"].as_array().unwrap();
    assert_eq!(documents.len(), package.package.document_bytes.len());
    for (entry, bytes) in documents.iter().zip(&package.package.document_bytes) {
        assert_eq!(entry["sha256"], hex(bytes).as_str());
    }
    assert!(load_package(Path::new("relative/package")).is_err());
    // One changed byte no longer matches its pinned digest.
    let (_temp, dir) = mutated_copy("image-part-count", |_| {});
    let mut bytes = std::fs::read(dir.join("runtime.json")).unwrap();
    bytes[0] = b' ';
    std::fs::write(dir.join("runtime.json"), bytes).unwrap();
    assert!(load_package(&dir).is_err());
}

#[test]
fn host_digest_follows_the_shared_sorted_file_formula() {
    let root = repo_root();
    let mut expected = Vec::new();
    for name in [
        "__init__.py",
        "__main__.py",
        "context.py",
        "gate.py",
        "host.py",
        "protocol.py",
    ] {
        expected.extend_from_slice(format!("{name}\n").as_bytes());
        expected.extend(std::fs::read(root.join("dissect3d_adapter_host").join(name)).unwrap());
        expected.push(b'\n');
    }
    assert_eq!(compute_adapter_host_sha256(&root).unwrap(), hex(&expected));
    assert!(compute_adapter_host_sha256(Path::new("/nonexistent")).is_err());
}

#[test]
fn resolvable_part_set_bindings_become_profiles_and_unknown_shapes_do_not() {
    let names = [
        "image-part-count",
        "image-part-mask",
        "mesh-part-processing",
    ];
    let packages: Vec<_> = names
        .iter()
        .map(|name| load_package(&reference(name)).unwrap())
        .collect();
    let catalog = Catalog::from_packages(
        packages.iter().map(|p| p.package.clone()).collect(),
        DiscoveryLimits::default(),
    )
    .unwrap();
    let profiles = python_profiles(&catalog, &packages, &launch(), &"a".repeat(64)).unwrap();
    let mut tasks: Vec<_> = profiles
        .iter()
        .map(|profile| profile.readiness.resolved.task.id().to_owned())
        .collect();
    tasks.sort();
    assert_eq!(
        tasks,
        [
            "ref.image-to-parts-count",
            "ref.image-to-parts-mask",
            "ref.mesh-complete",
            "ref.mesh-segment"
        ]
    );
    let segment = profiles
        .iter()
        .find(|profile| profile.readiness.resolved.task.id() == "ref.mesh-segment")
        .unwrap();
    assert_eq!(segment.module, "ref_mesh_part_processing");
    assert_eq!(
        segment.required_features,
        ["cooperative_cancel", "release_outcome"]
    );
    assert_eq!(
        segment.part_set.conformance_kit_version.as_deref(),
        Some("1.0")
    );
    let document: Value = serde_json::from_slice(&segment.resolution_document).unwrap();
    assert_eq!(document["task"]["id"], "ref.mesh-segment");
    assert_eq!(document["task_shape"], "mesh_part_segmentation");

    let (_temp, dir) = mutated_copy("image-part-count", |support| {
        support["tasks"][0]["task_shape"] = "video_4d".into();
    });
    let unknown = [load_package(&dir).unwrap()];
    let catalog =
        Catalog::from_packages(vec![unknown[0].package.clone()], DiscoveryLimits::default())
            .unwrap();
    // Still discoverable, never prepared.
    assert!(catalog.model("ref.image-part-count@1.0").is_some());
    assert!(
        python_profiles(&catalog, &unknown, &launch(), &"a".repeat(64))
            .unwrap()
            .is_empty()
    );

    let (_temp, dir) = mutated_copy("image-part-count", |support| {
        support["adapter"]["sha256"] = "b".repeat(64).into();
    });
    let tampered = [load_package(&dir).unwrap()];
    let catalog = Catalog::from_packages(
        vec![tampered[0].package.clone()],
        DiscoveryLimits::default(),
    )
    .unwrap();
    assert!(python_profiles(&catalog, &tampered, &launch(), &"a".repeat(64)).is_err());
}

#[test]
fn dotted_entrypoint_launch_pins_the_declared_source_and_digest() {
    let (_temp, dir) = mutated_copy("image-part-count", |support| {
        support["adapter"]["entrypoint"]["module"] = "package.entrypoint".into();
    });
    let path = dir.join("package").join("entrypoint.py");
    std::fs::create_dir(path.parent().unwrap()).unwrap();
    std::fs::rename(dir.join("ref_image_part_count.py"), &path).unwrap();
    let packages = [load_package(&dir).unwrap()];
    let catalog = Catalog::from_packages(
        vec![packages[0].package.clone()],
        DiscoveryLimits::default(),
    )
    .unwrap();
    let profiles = python_profiles(&catalog, &packages, &launch(), &"a".repeat(64)).unwrap();
    let command = profiles[0]
        .command(&launch(), &repo_root(), None, &dir)
        .unwrap();
    let digest = hex(&std::fs::read(&path).unwrap());
    assert!(command.args.ends_with(&[
        "--adapter-file".into(),
        path.into_os_string(),
        "--adapter-sha256".into(),
        digest.into(),
    ]));
}

#[test]
fn launch_environment_is_exactly_the_allowlisted_offline_set() {
    let root = PathBuf::from(if cfg!(windows) { r"C:\repo" } else { "/repo" });
    let package = root.join("adapters").join("reference").join("p");
    let scratch = root.join("scratch");
    let mut options = launch();
    options.disallow_undeclared_cpu_fallback = true;
    options.network_denied = true;
    options.inject_adapter_fault = Some("cancel_wait".into());
    let environment = launch_environment(&options, &root, &package, &scratch).unwrap();
    let value = |key: &str| {
        environment
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(
        value("PYTHONPATH"),
        Some(std::env::join_paths([&root, &package]).unwrap())
    );
    for (key, expected) in [
        ("PYTHONUTF8", "1"),
        ("HF_HUB_OFFLINE", "1"),
        ("TRANSFORMERS_OFFLINE", "1"),
        ("DISSECT3D_OFFLINE_MODE", "1"),
        ("DISSECT3D_DISALLOW_UNDECLARED_FALLBACK", "1"),
        ("PYTORCH_ENABLE_MPS_FALLBACK", "0"),
        ("DISSECT3D_NETWORK_DENIED", "1"),
        (FAULT_ENV, "cancel_wait"),
    ] {
        assert_eq!(value(key), Some(OsString::from(expected)), "{key}");
    }
    let temporary = if cfg!(windows) {
        vec!["TEMP", "TMP"]
    } else {
        vec!["TMPDIR"]
    };
    for key in temporary {
        assert_eq!(value(key), Some(scratch.clone().into_os_string()));
    }
    let mut allowed = vec![
        "PYTHONPATH",
        "PYTHONUTF8",
        "HF_HUB_OFFLINE",
        "TRANSFORMERS_OFFLINE",
        "DISSECT3D_OFFLINE_MODE",
        "DISSECT3D_DISALLOW_UNDECLARED_FALLBACK",
        "PYTORCH_ENABLE_MPS_FALLBACK",
        "DISSECT3D_NETWORK_DENIED",
        FAULT_ENV,
        "TEMP",
        "TMP",
        "TMPDIR",
        "SYSTEMROOT",
    ];
    allowed.sort_unstable();
    assert!(
        environment
            .iter()
            .all(|(name, _)| allowed.binary_search(&name.to_str().unwrap()).is_ok())
    );
    // Without explicit guards, none of the guard variables is set.
    let plain = launch_environment(&launch(), &root, &package, &scratch).unwrap();
    assert!(plain.iter().all(|(name, _)| {
        !name.to_str().unwrap().starts_with("DISSECT3D_DISALLOW")
            && name != "DISSECT3D_NETWORK_DENIED"
            && name != FAULT_ENV
    }));
}
