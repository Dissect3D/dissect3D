#![expect(
    clippy::expect_used,
    reason = "a failed deployment fixture or subprocess must fail the integration test"
)]

use dissect3d_platform::InstallationLock;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Deployment {
    _temp: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    engine: PathBuf,
}

impl Deployment {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temporary parent");
        let root = temp.path().join("installation");
        let bin = root.join("bin");
        fs::create_dir_all(&bin).expect("deployment directories");
        let built = Path::new(env!("CARGO_BIN_EXE_dissect3d-engine"));
        let engine = bin.join(built.file_name().expect("built engine basename"));
        fs::copy(built, &engine).expect("copy engine");
        Self {
            _temp: temp,
            root,
            bin,
            engine,
        }
    }

    fn command(&self, flag: &str) -> Output {
        Command::new(&self.engine)
            .arg(flag)
            .output()
            .expect("run engine command")
    }

    fn start(&self) -> Output {
        // An invalid data root makes the successful guard path terminate
        // instead of requiring a detached engine or opening a real Store.
        Command::new(&self.engine)
            .args(["--data-root", "relative-root"])
            .output()
            .expect("run engine startup")
    }

    fn write_receipt(&self, version: &str) {
        fs::write(
            self.root.join("install.json"),
            serde_json::to_vec(&json!({
                "schema_version": "1.0",
                "version": version,
                "install_source": "future_install_route",
                "installed_at": "2026-12-29T00:00:00Z",
                "future_metadata": {"revision": 1},
            }))
            .expect("encode receipt"),
        )
        .expect("write receipt");
    }

    fn write_package(&self) {
        let catalog = self.bin.join("catalog");
        fs::create_dir(&catalog).expect("catalog dir");
        let index =
            br#"{"schema_version":"1.0","required_features":[],"documents":[],"aliases":[]}"#;
        fs::write(catalog.join("index.json"), index).expect("write index");
        let index_digest: String = Sha256::digest(index)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let pin = json!({
            "schema_version": "1.0",
            "required_features": [],
            "catalog_dir": "catalog",
            "index": {
                "sha256": index_digest,
                "byte_length": index.len(),
            },
        });
        fs::write(
            self.bin.join("catalog-pin.json"),
            serde_json::to_vec(&pin).expect("encode catalog pin"),
        )
        .expect("write pin");
        let notices = self.bin.join("notices");
        fs::create_dir(&notices).expect("notices directory");
        for notice in ["LICENSE", "NOTICE", "THIRD_PARTY_NOTICES"] {
            fs::write(notices.join(notice), b"notice").expect("write notice");
        }
        if cfg!(windows) {
            fs::write(self.bin.join("dissect3d.exe"), b"CLI binary").expect("CLI");
            fs::write(self.bin.join("dissect3d-maintenance.exe"), b"maintenance")
                .expect("maintenance");
        } else {
            fs::write(self.bin.join("dissect3d"), b"CLI binary").expect("CLI");
            fs::write(self.bin.join("dissect3d-maintenance"), b"maintenance").expect("maintenance");
            fs::write(
                self.bin.join("dissect3d-worker-guardian"),
                b"guardian binary",
            )
            .expect("guardian");
        }
    }
}

fn assert_failure(output: Output, code: &str) {
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 diagnostics");
    assert!(stderr.trim_end().ends_with(code), "{stderr}");
}

#[test]
fn strict_offline_verification_works_under_installer_lock() {
    let deployment = Deployment::new();
    let exclusive = InstallationLock::exclusive(&deployment.root).expect("installer lock");
    assert!(deployment.command("--verify-deployment").status.success());
    assert_failure(
        deployment.command("--verify-packaged-deployment"),
        "missing_catalog_pin",
    );
    deployment.write_package();
    assert!(
        deployment
            .command("--verify-packaged-deployment")
            .status
            .success()
    );
    let notice = deployment.bin.join("notices/NOTICE");
    fs::remove_file(&notice).expect("remove notice");
    assert_failure(
        deployment.command("--verify-packaged-deployment"),
        "missing_deployment_notices",
    );
    fs::write(&notice, b"").expect("empty notice");
    assert_failure(
        deployment.command("--verify-packaged-deployment"),
        "missing_deployment_notices",
    );
    fs::write(&notice, b"notice").expect("restore notice");
    fs::write(deployment.bin.join("catalog/index.json"), b"changed index").expect("change index");
    assert_failure(
        deployment.command("--verify-packaged-deployment"),
        "discovery_unavailable",
    );
    drop(exclusive);
}

#[test]
fn pending_or_unsettled_installation_blocks_start_before_runtime() {
    let deployment = Deployment::new();
    let pending = deployment.root.join(".maintenance.pending");
    fs::write(&pending, b"interrupted maintenance").expect("write pending marker");

    assert_failure(deployment.start(), "deployment_maintenance_active");
    fs::remove_file(&pending).expect("remove pending marker");
    assert_failure(deployment.start(), "deployment_unavailable");
    deployment.write_receipt("0.0.0");
    assert_failure(deployment.start(), "deployment_unavailable");
    deployment.write_receipt(env!("CARGO_PKG_VERSION"));
    let exclusive = InstallationLock::exclusive(&deployment.root).expect("installer lock");
    assert_failure(deployment.start(), "deployment_maintenance_active");
    drop(exclusive);

    let output = deployment.start();
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 diagnostics");
    assert!(!output.status.success());
    let code = stderr.trim_end().rsplit(' ').next();
    assert!(
        code == Some("protected_storage_unavailable")
            || (cfg!(windows) && code == Some("runtime_unavailable")),
        "{stderr}"
    );
}
