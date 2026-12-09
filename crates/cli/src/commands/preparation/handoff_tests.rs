use super::*;
use serde_json::json;

#[test]
fn only_matching_terminal_activation_can_advance_the_handoff() {
    let mut snapshot: PreparationOperationSnapshot = serde_json::from_value(json!({
        "api_version": "1.0",
        "operation_id": "op_00000000000000000000000000000000",
        "kind": "models.prepare",
        "target": {"kind": "model", "selector": "mdl_fixture", "runtime_selector": "rtp_fixture", "variant": "fixture"},
        "state": "succeeded",
        "phase": "activated",
        "created_at_ms": 1,
        "updated_at_ms": 2,
        "error": null,
        "findings": [],
        "active_realization_id": "rel_fixture",
        "progress": null
    })).unwrap();
    let target = snapshot.target.clone();
    for phase in [
        PreparationOperationPhase::Activated,
        PreparationOperationPhase::AlreadyPrepared,
    ] {
        snapshot.phase = phase;
        assert!(matches!(activation(&snapshot, &target), Ok("rel_fixture")));
    }
    snapshot.state = OperationState::Running;
    assert!(activation(&snapshot, &target).is_err());
    snapshot.state = OperationState::Succeeded;
    snapshot.phase = PreparationOperationPhase::Verified;
    assert!(activation(&snapshot, &target).is_err());
    snapshot.phase = PreparationOperationPhase::Activated;
    assert!(
        activation(
            &snapshot,
            &PreparationTarget::Runtime {
                selector: "rtp_other".into()
            }
        )
        .is_err()
    );
    snapshot.active_realization_id = None;
    assert!(activation(&snapshot, &target).is_err());
}

#[test]
fn fresh_ready_observation_must_describe_the_same_active_realization() {
    let mut observation: DiscoveryObservation = serde_json::from_value(json!({
        "scope": "selection",
        "selection": {"runtime_ref": "runtime@r1"},
        "observed_at_ms": 10,
        "evidence": {"status": "unknown", "ids": [], "limitations": []},
        "tested_profiles": [],
        "installation": {"status": "installed", "realization": "rel_fixture"},
        "readiness": {
            "status": "ready", "freshness": "fresh",
            "check_id": null, "configuration_id": null, "checked_at_ms": 1,
            "fingerprint": null, "findings": [], "invalidation_reasons": []
        },
        "eligibility": {"status": "unknown", "blockers": [], "unknowns": []},
        "execution_authorization": {"status": "allowed", "evaluation_required": false, "reasons": []}
    })).unwrap();
    assert!(matches_activation(
        &observation,
        "runtime@r1",
        "rel_fixture"
    ));
    assert!(!matches_activation(
        &observation,
        "runtime@r2",
        "rel_fixture"
    ));
    assert!(!matches_activation(&observation, "runtime@r1", "other"));
    observation.readiness.freshness = "stale".into();
    assert!(!matches_activation(
        &observation,
        "runtime@r1",
        "rel_fixture"
    ));
}
