//! Build with cargo test -p dissect3d-engine --lib --test worker_resolution_compatibility --locked --no-run.
//! Set DISSECT3D_RESOLUTION_TEST_HOST to the emitted library test binary.
//! Set DISSECT3D_MANAGED_PYTHON_ARCHIVE and DISSECT3D_MANAGED_PYTHON_VERSION
//! for the controlled interpreter. See worker_resolution_matrix.rs for
//! DISSECT3D_RESOLUTION_HISTORICAL_ROOT and the older adapter host revision.
//! Set DISSECT3D_RESOLUTION_LEGACY_HOST to the retained library test binary
//! with seed_legacy from before task resolution limits were enforced.
//! On Unix, build the dissect3d-worker-guardian binary and keep each build's
//! guardian beside its deps directory. On Windows, build the
//! preparation_fixture_launcher example and use an independent terminal.
//! Set DISSECT3D_PROFILE_COMPATIBILITY_TEST_HOST to the current library test
//! binary for the profile cases. Run the integration binary with
//! --include-ignored --test-threads=1 --nocapture.
pub fn run(name: &str) {
    let module = if name.starts_with("rust_producer") {
        "execution::worker_resolution_pair_tests::worker_resolution_matrix"
    } else {
        "execution::production_source::tests::managed_resolution_scenarios"
    };
    let case = format!("{module}::{name}");
    if name.starts_with("legacy_queued") {
        run_exact(
            "execution::production_source::tests::managed_resolution_scenarios::managed_prelaunch_race",
            true,
        );
        run_exact(
            "execution::worker_resolution_pair_tests::committed_attempt_refuses_new_pair_before_start_and_releases_its_reservation",
            false,
        );
    }
    run_exact(&case, true);
}
fn run_exact(case: &str, ignored: bool) {
    let result = std::process::Command::new(
        std::env::var_os("DISSECT3D_RESOLUTION_TEST_HOST")
            .or_else(|| std::env::var_os("DISSECT3D_G07_TEST_HOST"))
            .expect("set DISSECT3D_RESOLUTION_TEST_HOST to the engine library test binary"),
    )
    .args(ignored.then_some("--ignored"))
    .args(["--exact", case, "--test-threads=1", "--nocapture"])
    .output()
    .expect("run worker resolution test provider");
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    println!("{stdout}");
    eprintln!("{stderr}");
    assert!(
        result.status.success() && stdout.contains("1 passed"),
        "{case}: {}",
        result.status
    );
}
