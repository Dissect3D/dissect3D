//! Validate the PartCrafter bundle generator's output through production catalog intake.

use std::fs;
use std::path::Path;
use std::process::Command;

// Use the real catalog templates and locks. Only the two maintainer archives
// stand in for packaged bytes, since catalog verification does not install them.
const ASSEMBLE_CATALOG: &str = r#"
import json
from pathlib import Path
import sys

packaging, deployment = map(Path, sys.argv[1:])
sys.path.insert(0, str(packaging))
from build_bundle import assemble_catalog, identify

runtime = json.loads((packaging / "runtime-lock.json").read_bytes())
assets = json.loads((packaging / "assets-lock.json").read_bytes())
archives = deployment.parent / "archives"
archives.mkdir()
for artifact in runtime["local_package"]["artifacts"]:
    path = archives / artifact["filename"]
    path.write_bytes(b"local test input")
    artifact.update(identify(path))
assemble_catalog(deployment, packaging.parent / "catalog", runtime, assets, archives,
                 "https://example.invalid")
"#;

#[test]
fn production_engine_accepts_generated_partcrafter_catalog() {
    let root = tempfile::tempdir().expect("temporary deployment parent");
    let deployment = root.path().join("deployment");
    let packaging =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../adapters/partcrafter/packaging");
    let python = std::env::var_os("DISSECT3D_TEST_PYTHON")
        .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into());
    let assembled = Command::new(python)
        .args(["-I", "-B", "-c", ASSEMBLE_CATALOG])
        .arg(packaging)
        .arg(&deployment)
        .output()
        .expect("run catalog generator with Python 3.11 or newer");
    assert!(
        assembled.status.success(),
        "catalog assembly failed: {}",
        String::from_utf8_lossy(&assembled.stderr)
    );
    assert!(deployment.join("catalog-pin.json").is_file());

    let built_engine = Path::new(env!("CARGO_BIN_EXE_dissect3d-engine"));
    let engine = deployment.join(built_engine.file_name().expect("engine executable name"));
    fs::copy(built_engine, &engine).expect("place engine next to catalog");
    let verification = Command::new(engine)
        .arg("--verify-deployment")
        .output()
        .expect("run production catalog intake");
    assert!(
        verification.status.success(),
        "deployment verification failed: {}",
        String::from_utf8_lossy(&verification.stderr)
    );
}
