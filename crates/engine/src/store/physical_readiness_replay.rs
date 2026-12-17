//! Physical readiness through durable verification settlement and exact replay.

use super::finalize_tests::install_model_check;
use super::retry_tests::{authorize, db};
use super::*;
use crate::credentials::ScopeBundle;
use crate::domain::preparation::{ReadinessScope, ReadinessScopeV2, StoredReadinessScope};
use crate::store::preparation::{OperationUpdate, VerificationSettlement};
use crate::submission::admission::PreparedAdmission;

#[test]
fn s_g03_03_reverification_keeps_the_original_job_and_exact_replay() {
    let f = Fixture::new();
    let auth = authorize(&f);
    let identity = f.store.identity().unwrap();
    let (client, token_digest) = fixture_credentials();
    f.store
        .authorize_scopes(
            reauthorization::VerifiedAuthorization {
                owner: current_owner_identity().unwrap(),
                installation_id: identity.installation_id,
                instance_id: identity.instance_id,
                client_id: client.clone(),
                token_digest: token_digest.clone(),
                authorization_id: "aut_22222222222222222222222222222222".into(),
            },
            &[ScopeBundle::Preparation],
        )
        .unwrap();
    let verify_auth = f.store.authenticate(client, token_digest).unwrap();
    let request = f.request(&f.capture());
    let key = IdempotencyKey::parse("physical-readiness-job").unwrap();
    let revision = &f.prepared.catalog.revision;
    let legacy_scope = ReadinessScope {
        host_os_build: Some("24G830".into()),
        accelerator_identity: Some("mps:0".into()),
        offline_policy_revision: Some("retired-policy".into()),
        offline_coverage_revision: Some("retired-coverage".into()),
        conformance_kit_version: Some("1.2".into()),
        ..ReadinessScope::default()
    };
    let mut admitted = f.prepared.readiness.snapshot.clone();
    admitted.check_id = "check_before_physical_scope".into();
    admitted.fingerprint = legacy_scope
        .fingerprint(&admitted.integrity_sha256)
        .unwrap();
    let prepared = PreparedAdmission::from_verified_profile(
        f.prepared.readiness.resolved.clone(),
        admitted.clone(),
        revision,
    );
    let candidate = || f.candidate_with_prepared(&request, &prepared);
    let initial = candidate();
    let (target, old) = install_model_check(
        &f,
        &initial.facts().resolved.selection,
        &admitted,
        revision,
        Some(legacy_scope),
    );
    let accepted = f
        .store
        .accept_execution_job(auth.clone(), key.clone(), request.clone(), initial)
        .unwrap();
    let db = db(&f);
    let prior = |table: &rusqlite::Connection| -> String {
        table
            .query_row(
                "SELECT record_json FROM readiness_records WHERE check_id=?1",
                [&admitted.check_id],
                |row| row.get(0),
            )
            .unwrap()
    };
    let original = prior(&db);
    let operation = f
        .store
        .accept_preparation_operation(
            verify_auth,
            IdempotencyKey::parse("physical-readiness-reverify").unwrap(),
            PreparationOperationKind::ModelsVerify,
            target.clone(),
            None,
        )
        .unwrap();
    f.store
        .update_preparation_phase(
            operation.operation_id.clone(),
            OperationUpdate {
                phase: PreparationOperationPhase::Verifying,
                findings: Vec::new(),
                progress: None,
                error: None,
            },
        )
        .unwrap();
    let installation_key = f.store.installation_hmac_key().unwrap();
    let physical = ReadinessScopeV2 {
        scope_version: 2,
        os: "macos".into(),
        os_build: "24G830".into(),
        arch: "aarch64".into(),
        active_kit_version: "1.3".into(),
        accelerator_kind: AcceleratorKind::Mps,
        selected_ordinal: "mps:0".into(),
        driver_scope: None,
        keyed_physical_device_hmac: installation_key
            .bind_device(AcceleratorKind::Mps, "MPS-11111111111111111111111111111111")
            .unwrap(),
    };
    let new_check = format!("check_{}", operation.operation_id.as_str());
    f.store
        .settle_preparation_verification(
            crate::domain::preparation::ReadinessRecord {
                check_id: new_check.clone(),
                fingerprint: physical
                    .fingerprint(&admitted.integrity_sha256, &installation_key)
                    .unwrap(),
                scope: Some(StoredReadinessScope::V2(physical)),
                checked_at_ms: 2,
                ..old
            },
            VerificationSettlement {
                operation_id: operation.operation_id,
                error: None,
            },
        )
        .unwrap();
    let latest = f
        .store
        .query_active_readiness(target, revision.clone())
        .unwrap()
        .unwrap();
    assert_eq!(latest.readiness.unwrap().check_id, new_check);
    assert_eq!(prior(&db), original);
    let replay = f
        .store
        .accept_execution_job(auth.clone(), key, request.clone(), candidate())
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.job_id, accepted.job_id);
    let snapshot = f
        .store
        .execution_job_snapshot(auth, accepted.job_id)
        .unwrap();
    assert_eq!(snapshot.resolved.readiness, admitted);
    assert!(snapshot.summary.attempt_id.is_none());
}
