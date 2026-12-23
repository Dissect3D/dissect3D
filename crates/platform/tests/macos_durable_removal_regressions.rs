#![cfg(target_os = "macos")]

use dissect3d_platform::{OwnedRoot, PlatformError, RelativePath, RootPurpose};
use std::sync::Barrier;

#[test]
fn concurrent_removals_on_fresh_roots_all_cross_the_durability_barrier() {
    const WORKERS: usize = 8;
    let temp = tempfile::tempdir().unwrap();
    for round in 0..24 {
        let root_path = temp.path().join(format!("root-{round}"));
        let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).unwrap();
        let entries: Vec<_> = (0..WORKERS)
            .map(|index| {
                let path = RelativePath::parse(format!("inputs/data/{index}.bin")).unwrap();
                root.write_atomic(&path, b"captured input").unwrap();
                path
            })
            .collect();
        // Prepare every handle before any worker waits at the barrier.
        let removals: Vec<_> = entries
            .iter()
            .map(|path| {
                let handle = OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap();
                (handle, path)
            })
            .collect();
        let start = Barrier::new(WORKERS);
        std::thread::scope(|scope| {
            let workers: Vec<_> = removals
                .into_iter()
                .map(|(root, path)| {
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        root.remove_durable(path)
                    })
                })
                .collect();
            for worker in workers {
                assert_eq!(worker.join().unwrap(), Ok(()), "fresh root {round}");
            }
        });
        for entry in &entries {
            assert!(matches!(
                root.file_metadata(entry),
                Err(PlatformError::NotFound)
            ));
        }
    }
}
