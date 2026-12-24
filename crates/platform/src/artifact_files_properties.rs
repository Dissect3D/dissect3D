use crate::{OwnedRoot, RelativePath, RootPurpose};
use proptest::{prelude::*, test_runner::RngSeed};

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64, rng_seed: RngSeed::Fixed(0x1803), ..ProptestConfig::default()
    })]
    #[test]
    fn attempt_capture_is_confined_to_unique_direct_children(suffix in "[a-z0-9]{1,18}") {
        let dir = tempfile::tempdir().unwrap();
        let root = OwnedRoot::create_private(&dir.path().join("engine"),RootPurpose::EngineData).unwrap();
        let nested = RelativePath::parse(format!("attempts/a{suffix}/stage")).unwrap();
        let attempt = root.create_attempt_root(&nested).unwrap();
        let file = format!("mesh_{suffix}.obj");
        let name = RelativePath::parse(&file).unwrap();
        std::fs::write(attempt.worker_path().join(&file), b"mesh").unwrap();
        let alias = RelativePath::parse(file.to_ascii_uppercase()).unwrap();
        prop_assert!(attempt.close_entries(&[name.clone(),alias]).is_err());
        for unsafe_name in [format!("../{file}"), format!("/{file}"),format!("dir/{file}"),format!("{file}:stream"),format!("..\\{file}")] {
            if let Ok(path) = RelativePath::parse(unsafe_name) {
                prop_assert!(attempt.close_entries(&[path]).is_err());
            }
        }
        let closed = attempt.close_entries(std::slice::from_ref(&name)).unwrap();
        prop_assert!(closed.capture_candidate(&name,3).is_err());
        prop_assert_eq!(closed.capture_candidate(&name,4).unwrap().bytes().to_vec(),b"mesh");
    }
}
