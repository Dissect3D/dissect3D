//! WE-P11.3 (2026-12-02): `execution_restart_tests` failed with "host exited
//! at startup" when `execution_test_host` was older than the lib test binary.
//! `cargo test --lib` rebuilds the test binary but never the examples, and
//! `build.rs` binds every engine file into the r2 build closure, so the stale
//! host refused the freshly prepared package (`fixture_integrity_failed`,
//! reproduced on Darwin arm64). The harness now detects the stale host before
//! launch and reports it as BLOCKED with the rebuild command.
use super::execution_restart_tests::host_embeds_build_closure;

/// A host from another build closure embeds another digest: detected before launch.
#[test]
fn a_host_from_another_build_closure_is_detected_before_launch() {
    let dir = tempfile::tempdir().unwrap();
    let stale = dir.path().join("execution_test_host");
    let other = "0".repeat(env!("D3D_R2_WORKER_CLOSURE_SHA256").len());
    assert_ne!(other, env!("D3D_R2_WORKER_CLOSURE_SHA256"));
    std::fs::write(&stale, format!("binary prefix {other} suffix")).unwrap();
    assert!(!host_embeds_build_closure(&stale));
}

/// A host built from this closure embeds this binary's digest and is accepted.
#[test]
fn a_host_from_this_build_closure_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let current = dir.path().join("execution_test_host");
    std::fs::write(
        &current,
        format!(
            "binary prefix {} suffix",
            env!("D3D_R2_WORKER_CLOSURE_SHA256")
        ),
    )
    .unwrap();
    assert!(host_embeds_build_closure(&current));
}

/// A missing host is never mistaken for a current one.
#[test]
fn a_missing_host_is_not_current() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!host_embeds_build_closure(
        &dir.path().join("execution_test_host")
    ));
}
