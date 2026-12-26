//! Child for test_reclaim_interruption.py. Only the explicitly armed process
//! pauses, after native removal and before opening the confirmation transaction.
use std::path::PathBuf;
use std::sync::OnceLock;

static MARKER: OnceLock<PathBuf> = OnceLock::new();

pub(super) fn before_confirmation(objects: &[String]) {
    if let Some(marker) = MARKER.get().filter(|_| !objects.is_empty()) {
        let pending = marker.with_extension("pending");
        std::fs::write(&pending, objects.join("\n")).unwrap();
        std::fs::rename(pending, marker).unwrap();
        loop {
            std::thread::park();
        }
    }
}

#[test]
fn recovery_host() {
    let Some(root) = std::env::var_os("D3_RECLAIM_TEST_ROOT") else {
        return;
    };
    MARKER
        .set(std::env::var_os("D3_RECLAIM_TEST_MARKER").unwrap().into())
        .unwrap();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(crate::run_engine_with_native_probe(std::path::Path::new(
            &root,
        )))
        .unwrap();
}
