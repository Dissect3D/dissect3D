//! Store reopen behavior and dispatch of queued jobs after fresh verification.

use dissect3d_engine::{CorePolicy, Store};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose};

#[test]
fn store_reopen_preserves_installation_identity_and_advances_instance_id() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_root = temp.path().join("engine");

    let first_identity = {
        let owned = OwnedRoot::create_private(&data_root, RootPurpose::EngineData)
            .expect("create private data root");
        let lease = AuthorityLease::acquire(&owned).expect("acquire initial lease");
        let store = Store::open(owned, lease, &CorePolicy::default()).expect("open initial store");
        store.identity().expect("read initial identity")
    };

    let second_identity = {
        let owned =
            OwnedRoot::open(&data_root, RootPurpose::EngineData).expect("reopen private data root");
        let lease = AuthorityLease::acquire(&owned).expect("reacquire lease after close");
        let store = Store::open(owned, lease, &CorePolicy::default()).expect("reopen store");
        store.identity().expect("read reopened identity")
    };

    assert_eq!(
        second_identity.installation_id, first_identity.installation_id,
        "reopening the same Store must preserve installation_id"
    );
    assert_ne!(
        second_identity.instance_id, first_identity.instance_id,
        "reopening the same Store must mint a fresh instance_id"
    );
}

// Build the engine library test host with `cargo test -p dissect3d-engine --lib --locked --no-run`.
// Set DISSECT3D_MANAGED_DISPATCH_TEST_HOST to the emitted executable and
// configure the CPython archive and version read by fixture_interpreter in
// production_source_tests.rs. On Unix, build dissect3d-worker-guardian
// in the same Cargo target directory. Run this integration target with
// `--include-ignored --test-threads=1 --nocapture`.
fn run_dispatch_scenario(scenario: &str) -> Result<(), Box<dyn std::error::Error>> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let provider = std::env::var_os("DISSECT3D_MANAGED_DISPATCH_TEST_HOST")
        .ok_or("set DISSECT3D_MANAGED_DISPATCH_TEST_HOST to the engine library test binary")?;
    let log = tempfile::NamedTempFile::new()?;
    let output = log.reopen()?;
    let mut child = Command::new(provider)
        .args([
            "--ignored",
            "--exact",
            "execution::production_source::tests::queued_dispatch_scenarios::run_verified_dispatch_scenario",
            "--nocapture",
        ])
        .env("DISSECT3D_MANAGED_DISPATCH_SCENARIO", scenario)
        .stderr(Stdio::from(output.try_clone()?))
        .stdout(Stdio::from(output))
        .spawn()?;
    let limit = Instant::now() + Duration::from_secs(480);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error.into());
            }
        }
        if Instant::now() >= limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "{scenario} timed out: {}",
                std::fs::read_to_string(log.path())?
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let output = std::fs::read_to_string(log.path())?;
    assert!(
        status.success() && output.contains(&format!("{scenario} completed")),
        "{scenario}: {status}\n{output}"
    );
    eprintln!("{output}");
    Ok(())
}

macro_rules! managed_scenario {
    ($name:ident, $scenario:literal) => {
        #[test]
        #[ignore = "requires DISSECT3D_MANAGED_DISPATCH_TEST_HOST and a host-specific CPython fixture"]
        fn $name() -> Result<(), Box<dyn std::error::Error>> {
            run_dispatch_scenario($scenario)
        }
    };
}

managed_scenario!(
    equivalent_verification_dispatches_after_queued_restart,
    "queued-restart"
);
managed_scenario!(
    exact_verify_replay_job_replay_and_revocation_controls,
    "replay-and-revocation"
);
managed_scenario!(
    required_identity_absent_or_changed_refuses_substitution,
    "readiness-identity-change"
);
managed_scenario!(
    integrity_interruption_recovery_and_post_dispatch_byte_race,
    "integrity-and-interruption"
);
managed_scenario!(
    standalone_runtime_verify_does_not_authorize_model_job,
    "runtime-and-model-scope"
);
managed_scenario!(
    exact_execution_authority_and_verifier_grant_isolation,
    "exact-task-authority"
);
managed_scenario!(
    dispatch_and_launch_bind_fences_and_duplicate_dispatch_witness,
    "dispatch-and-launch-ordering"
);
managed_scenario!(
    offline_finalization_invalidates_only_chosen_structured_scope,
    "offline-failure-attribution"
);
managed_scenario!(
    fresh_linked_retry_keeps_exact_readiness_while_retained_replay_preserved,
    "linked-retry-precedence"
);
