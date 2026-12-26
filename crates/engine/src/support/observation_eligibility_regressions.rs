use super::*;

#[test]
fn managed_and_fixture_states_share_eligibility_without_changing_wire_spellings() {
    let scope = InspectionScope::Runtime {
        runtime_ref: "runtime@r1".into(),
        unresolved_paths: Vec::new(),
    };
    for (installation, ready, fresh, invalid) in [
        ("present", "passed", "current", "failed"),
        ("installed", "ready", "fresh", "invalid"),
    ] {
        let mut facts = ObservationFacts::phase_two(&scope);
        facts.installation_status = installation.into();
        facts.readiness_status = ready.into();
        facts.freshness = fresh.into();
        facts.project_execution_authorization(true, true);
        facts.blockers.clear();
        facts.unknowns.clear();

        let project = |facts: &ObservationFacts| {
            observe(
                &scope,
                facts,
                EvidenceObservation {
                    status: "complete".into(),
                    ids: Vec::new(),
                    limitations: Vec::new(),
                },
                Vec::new(),
            )
        };
        let observation = project(&facts);
        assert_eq!(observation.installation.status, installation);
        assert_eq!(observation.readiness.status, ready);
        assert_eq!(observation.readiness.freshness, fresh);
        assert_eq!(observation.eligibility.status, "eligible");

        facts
            .unknowns
            .push(reason("hardware_unknown", "hardware", "refresh_resources"));
        assert_eq!(project(&facts).eligibility.status, "unknown");
        facts
            .blockers
            .push(reason("device_unavailable", "hardware", "check_device"));
        assert_eq!(project(&facts).eligibility.status, "blocked");

        facts.unknowns.clear();
        facts.blockers.clear();
        facts.readiness_status = invalid.into();
        assert_eq!(project(&facts).eligibility.status, "blocked");
        facts.readiness_status = ready.into();
        for freshness in ["stale", "invalidated"] {
            facts.freshness = freshness.into();
            assert_eq!(project(&facts).eligibility.status, "blocked");
        }
    }
}
