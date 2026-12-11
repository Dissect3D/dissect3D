//! Native packaging witness: a real interpreter archive and wheel closure run
//! through the production probe runner, sealing and publication. The archives
//! are gigabytes and need an NVIDIA host, so the test is opt-in:
//!
//! `DISSECT3D_TEST_PACKAGE_CLOSURE=<dir with one *.tar.gz and *.whl>`
//!
//! Extraction here is test scaffolding. It selects no package format
//! (`ENG-016` stays open) and proves no model inference.
use super::realizer::{StagedRuntime, StagingDir, run_verify_probes};
use crate::support::declarations::VerifyProbe;
use dissect3d_platform::preparation_files::publish_immutable_dir;
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const SITE_PACKAGES: &str = "runtime/Lib/site-packages";

fn tar(arguments: &[&OsStr]) -> Vec<u8> {
    let system = std::env::var_os("SystemRoot").unwrap();
    let output = std::process::Command::new(Path::new(&system).join("System32/tar.exe"))
        .args(arguments)
        .output()
        .unwrap();
    assert!(output.status.success(), "{arguments:?}");
    output.stdout
}

/// Extract beneath `destination`, dropping the leading `prefix` directory.
/// Sealing needs every directory to carry its own private access list, so the
/// platform creates them before `tar` writes the files.
fn extract(root: &OwnedRoot, archive: &Path, destination: &RelativePath, prefix: &str) {
    const SKIPPED: &str = "python/Lib/site-packages";
    let listing = String::from_utf8(tar(&["-tf".as_ref(), archive.as_ref()])).unwrap();
    let directories: BTreeSet<&str> = listing
        .lines()
        .filter(|name| !name.starts_with(SKIPPED))
        .filter_map(|name| Some(name.strip_prefix(prefix)?.rsplit_once('/')?.0))
        .collect();
    for directory in directories {
        let path = format!("{}/{directory}", destination.as_str());
        root.ensure_private_directory(&RelativePath::parse(path).unwrap())
            .unwrap();
    }
    let destination = root.path_for_native_vfs(destination);
    let mut arguments: Vec<&OsStr> = vec!["-xf".as_ref(), archive.as_ref()];
    arguments.extend([OsStr::new("-C"), destination.as_ref()]);
    if !prefix.is_empty() {
        arguments.push("--strip-components=1".as_ref());
    }
    let skipped = format!("--exclude={SKIPPED}");
    arguments.push(skipped.as_ref());
    tar(&arguments);
}

fn probe(root: &OwnedRoot, tree: &RelativePath) {
    let cancelled = AtomicBool::new(false);
    let tree = StagingDir {
        root,
        path: tree,
        cancelled: &cancelled,
    };
    let runtime = StagedRuntime {
        interpreter: tree.child("runtime/python.exe").unwrap(),
        libraries: tree.child(&format!("{SITE_PACKAGES}/torch/lib")).unwrap(),
        files: vec![],
    };
    let import = |module: &str| VerifyProbe::ImportModule {
        module: module.into(),
    };
    for probe in [
        VerifyProbe::PythonVersion {
            exact: "3.11.13".into(),
        },
        VerifyProbe::LoadNativeLib {
            library: "c10_cuda.dll".into(),
        },
        import("ssl"),
        import("torch"),
        import("torchvision"),
        import("torch_cluster"),
        import("diffusers"),
        import("transformers"),
        VerifyProbe::AdapterHostHandshake {},
        VerifyProbe::FallbackGuardCheck {},
    ] {
        let started = Instant::now();
        let outcome = run_verify_probes(
            &tree,
            &runtime,
            std::slice::from_ref(&probe),
            &[],
            Duration::from_secs(60),
        );
        println!("{probe:?}: {outcome:?} in {:?}", started.elapsed());
        assert_eq!(outcome, Ok(()), "{probe:?}");
    }
}

#[test]
#[ignore = "needs DISSECT3D_TEST_PACKAGE_CLOSURE and an NVIDIA host"]
fn representative_windows_package_loads_before_and_after_publication() {
    let closure = PathBuf::from(std::env::var_os("DISSECT3D_TEST_PACKAGE_CLOSURE").unwrap());
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("engine"), RootPurpose::EngineData).unwrap();
    let staged = RelativePath::parse("staging/prep/op_package").unwrap();
    let site = RelativePath::parse(format!("{}/{SITE_PACKAGES}", staged.as_str())).unwrap();
    root.ensure_private_directory(&site).unwrap();
    let runtime = RelativePath::parse(format!("{}/runtime", staged.as_str())).unwrap();
    let (mut interpreters, mut wheels) = (0, 0);
    for entry in std::fs::read_dir(closure).unwrap() {
        let archive = entry.unwrap().path();
        if archive.extension().is_some_and(|kind| kind == "whl") {
            extract(&root, &archive, &site, "");
            wheels += 1;
        } else {
            extract(&root, &archive, &runtime, "python/");
            interpreters += 1;
        }
    }
    assert!(interpreters == 1 && wheels > 0);
    let host = RelativePath::parse(format!("{}/dissect3d_adapter_host", site.as_str())).unwrap();
    root.ensure_private_directory(&host).unwrap();
    let host = root.path_for_native_vfs(&host);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dissect3d_adapter_host");
    for entry in std::fs::read_dir(source).unwrap() {
        let file = entry.unwrap().path();
        if file.extension().is_some_and(|kind| kind == "py") {
            std::fs::copy(&file, host.join(file.file_name().unwrap())).unwrap();
        }
    }

    probe(&root, &staged);
    let short_id =
        dissect3d_platform::preparation_files::runtime_short_id("rtp_package", "rel_op_package");
    let installed = RelativePath::parse(format!("installations/r/{short_id}")).unwrap();
    let started = Instant::now();
    publish_immutable_dir(&root, &staged, &installed).unwrap();
    println!("sealed and published in {:?}", started.elapsed());
    probe(&root, &installed);
}
