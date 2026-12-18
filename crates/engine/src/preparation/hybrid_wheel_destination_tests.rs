use super::*;
use dissect3d_platform::{OwnedRoot, RootPurpose};
use std::sync::atomic::AtomicBool;

#[test]
fn wheel_schemes_use_their_final_destinations_during_scan() {
    let cases = [
        (
            "demo.py",
            false,
            Ok(Some("runtime/Lib/site-packages/demo.py")),
        ),
        ("demo.data", true, Ok(None)),
        ("demo.data/data", true, Ok(None)),
        (
            "demo.data/data/share/manual",
            false,
            Ok(Some("runtime/share/manual")),
        ),
        (
            "demo.data/purelib/demo.py",
            false,
            Ok(Some("runtime/Lib/site-packages/demo.py")),
        ),
        (
            "demo.data/platlib/native.pyd",
            false,
            Ok(Some("runtime/Lib/site-packages/native.pyd")),
        ),
        ("demo.data/data", false, Err(INTEGRITY)),
        (
            "demo.data/headers/demo.h",
            false,
            Err(ErrorCode::IncompatibleProfile),
        ),
        (
            "demo.data/scripts/tool",
            false,
            Err(ErrorCode::IncompatibleProfile),
        ),
        (
            "demo.data/other/file",
            false,
            Err(ErrorCode::IncompatibleProfile),
        ),
    ];
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let staged = RelativePath::parse("staging/prep/wheel-scan").unwrap();
    let cancelled = AtomicBool::new(false);
    let context = StagingDir {
        root: &root,
        path: &staged,
        cancelled: &cancelled,
    };
    for (member, directory, expected) in cases {
        let mut tree = Extraction::default();
        let mut component = Component {
            role: Role::Wheel,
            site_packages: "Lib/site-packages".into(),
            staging: &context,
            tree: &mut tree,
            seen: BTreeSet::new(),
            write: false,
        };
        let bytes: &[u8] = if directory { b"" } else { b"wheel data" };
        let actual = component
            .member(member, directory, bytes.len() as u64, 0, bytes)
            .map(|()| tree.files.values().next().map(|file| file.path.as_str()));
        assert_eq!(actual, expected, "{member}");
        if let Ok(Some(_)) = expected {
            assert_eq!(tree.bytes, bytes.len() as u64, "{member}");
        }
    }
    assert!(!root.path_for_native_vfs(&staged).exists());
}
