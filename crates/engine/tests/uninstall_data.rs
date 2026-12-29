//! Real offline helper processes against disposable native roots.
#![allow(clippy::unwrap_used)]
use dissect3d_engine::{CorePolicy, Store};
use dissect3d_platform::{AuthorityLease, InstallationLock, OwnedRoot, RootPurpose};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

fn hash(path: &Path) -> String {
    Sha256::digest(fs::read(path).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn installed_helpers_require_exact_scope_and_exclusive_ownership() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("app");
    let bin = install.join("bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(install.join("install.json"),serde_json::to_vec(&serde_json::json!({
        "schema_version":"1.0","install_source":"test","installed_at":"test","version":env!("CARGO_PKG_VERSION")
    })).unwrap()).unwrap();
    let mut inventory = String::new();
    let mut paths = vec![];
    for built in [
        env!("CARGO_BIN_EXE_dissect3d-engine"),
        env!("CARGO_BIN_EXE_dissect3d-maintenance"),
    ] {
        let name = Path::new(built).file_name().unwrap().to_str().unwrap();
        let path = bin.join(name);
        fs::copy(built, &path).unwrap();
        let digest = hash(&path);
        if cfg!(windows) {
            inventory.push_str(&format!("{digest}|{name}\r\n"));
        } else {
            inventory.push_str(&format!("{digest} bin/{name}\n"));
        }
        paths.push(path);
    }
    let inv = install.join(".payload.inventory");
    fs::write(&inv, &inventory).unwrap();
    let pending = install.join(".maintenance.pending");
    let data = temp.path().join("data");
    let db = data.join("metadata.sqlite3");
    let root = OwnedRoot::create_private(&data, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let before = store.identity().unwrap().installation_id;
    let run = |full: bool, success: bool| {
        let output = Command::new(&paths[usize::from(full)])
            .args(["--uninstall-data", if full { "full" } else { "default" }])
            .arg(&data)
            .arg("--yes")
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(false, false);
    assert!(!pending.exists());
    drop(store);
    let lock = InstallationLock::shared(&install).unwrap();
    run(true, false);
    drop(lock);
    fs::write(&inv, b"untrusted inventory").unwrap();
    run(false, false);
    fs::write(&inv, &inventory).unwrap();
    assert!(!pending.exists());
    run(false, true);
    let settled = fs::read_to_string(&pending).unwrap();
    assert!(settled.starts_with(&format!(
        "settled|default|{}|{}|",
        env!("CARGO_PKG_VERSION"),
        hash(&inv)
    )));
    fs::write(&pending, settled.replacen("settled", "pending", 1)).unwrap();
    run(true, false);
    run(false, true);
    assert_eq!(fs::read_to_string(&pending).unwrap(), settled);
    fs::remove_file(&pending).unwrap();
    let root = OwnedRoot::open(&data, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    assert_eq!(before, store.identity().unwrap().installation_id);
    drop(store);
    fs::remove_file(&paths[0]).unwrap();
    let foreign = data.join("unrelated.txt");
    fs::write(&foreign, b"keep").unwrap();
    run(true, false);
    assert!(!pending.exists() && db.exists());
    assert_eq!(fs::read(&foreign).unwrap(), b"keep");
    fs::remove_file(&foreign).unwrap();
    run(true, true);
    assert!(!db.exists() && data.join("authority.lock").exists());
    assert!(
        fs::read_to_string(&pending)
            .unwrap()
            .starts_with("settled|full|")
    );
}
