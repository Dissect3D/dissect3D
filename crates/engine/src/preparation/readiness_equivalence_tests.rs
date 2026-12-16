use crate::credentials::{ScopeBundle, VerifiedEnrollment};
use crate::domain::preparation::{
    PreparedRealizationRecord, ReadinessFreshness, ReadinessRecord, ReadinessScope,
    ReadinessScopeV2, ReadinessStatus, ResolvedPreparationTarget, StoredReadinessScope,
};
use crate::store::preparation::{OperationUpdate, VerificationSettlement};
use crate::store::reauthorization::VerifiedAuthorization;
use crate::{CorePolicy, Store};
use dissect3d_api::{
    AcceleratorKind, ClientId, ContentDigest, EnrollmentId, ErrorCode, IdempotencyKey,
    PreparationOperationKind as Kind, PreparationOperationPhase as Phase, PreparedReadiness,
    TokenDigest,
};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};

#[test]
fn verifier_compatibility_cannot_supply_ordinary_execution_authority() {
    use super::gate::{
        AccessPrerequisite, HostAccelerator, HostArch, HostFacts, HostOs, ProfileFacts,
        ProfileTarget, TargetAccelerator,
    };
    use super::verify::{compatibility, ordinary_dispatch_authority};

    let host = HostFacts {
        hardware_class: None,
        os: HostOs::Windows,
        arch: HostArch::X86_64,
        accelerator: HostAccelerator::NvidiaCuda {
            driver_version: Some("552.0".into()),
        },
    };
    let mut profile = ProfileFacts {
        target: Some(ProfileTarget {
            accelerator: TargetAccelerator::NvidiaCuda,
            os: HostOs::Windows,
            arch: HostArch::X86_64,
            min_driver_version: None,
        }),
        mps_assessment_permits: false,
        known_incompatibility: false,
        declaration_valid: true,
        access: AccessPrerequisite::None,
        tested_support: false,
    };
    assert!(compatibility(host.clone(), &profile).is_ok());
    assert_eq!(
        ordinary_dispatch_authority(host.clone(), &profile),
        Err(ErrorCode::NotPrepared)
    );
    profile.tested_support = true;
    assert_eq!(ordinary_dispatch_authority(host, &profile), Ok(()));
}

fn digest(digit: char) -> ContentDigest {
    ContentDigest::parse(digit.to_string().repeat(64)).unwrap()
}

fn records() -> (
    PreparedReadiness,
    ReadinessRecord,
    ReadinessRecord,
    ReadinessScopeV2,
) {
    let scope = ReadinessScopeV2 {
        scope_version: 2,
        os: "windows".into(),
        os_build: "19045.6466".into(),
        arch: "x86_64".into(),
        active_kit_version: "1.3".into(),
        accelerator_kind: AcceleratorKind::Cuda,
        selected_ordinal: "cuda:0".into(),
        driver_scope: Some("552.0".into()),
        keyed_physical_device_hmac: digest('1'),
    };
    let admitted = PreparedReadiness {
        check_id: "check_1".into(),
        fingerprint: digest('2'),
        runtime_realization: "realization".into(),
        integrity_sha256: digest('3'),
    };
    let original = ReadinessRecord {
        check_id: admitted.check_id.clone(),
        configuration_id: "4".repeat(64),
        realization_id: admitted.runtime_realization.clone(),
        fingerprint: admitted.fingerprint.clone(),
        scope: Some(StoredReadinessScope::V2(scope.clone())),
        checked_at_ms: 1,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: vec![],
        invalidation_reasons: vec![],
    };
    let latest = ReadinessRecord {
        check_id: "check_2".into(),
        checked_at_ms: 2,
        ..original.clone()
    };
    (admitted, original, latest, scope)
}

#[test]
fn complete_fresh_scope_can_replace_only_the_dispatch_check() {
    let (admitted, original, latest, scope) = records();
    assert!(original.equivalent_dispatch_check(&latest, &admitted, &scope));
}

#[test]
fn equal_fingerprints_cannot_cover_scope_or_receipt_mismatches() {
    let (admitted, original, latest, scope) = records();
    let changes: [fn(&mut ReadinessScopeV2); 10] = [
        |s| s.scope_version = 1,
        |s| s.os = "macos".into(),
        |s| s.os_build = "19045.6467".into(),
        |s| s.arch = "arm64".into(),
        |s| s.active_kit_version = "1.4".into(),
        |s| s.accelerator_kind = AcceleratorKind::Mps,
        |s| s.selected_ordinal = "cuda:1".into(),
        |s| s.driver_scope = Some("553.0".into()),
        |s| s.driver_scope = None,
        |s| s.keyed_physical_device_hmac = digest('5'),
    ];
    for change in changes {
        let mut contradicted_scope = scope.clone();
        change(&mut contradicted_scope);
        let contradicted = ReadinessRecord {
            scope: Some(StoredReadinessScope::V2(contradicted_scope.clone())),
            ..latest.clone()
        };
        assert!(!original.equivalent_dispatch_check(&contradicted, &admitted, &scope));
        assert!(!original.equivalent_dispatch_check(&latest, &admitted, &contradicted_scope));
    }
    let changes: [fn(&mut ReadinessRecord); 6] = [
        |r| r.configuration_id = "6".repeat(64),
        |r| r.realization_id = "another-realization".into(),
        |r| r.fingerprint = digest('7'),
        |r| r.status = ReadinessStatus::Invalid,
        |r| r.scope = None,
        |r| r.scope = Some(StoredReadinessScope::V1(ReadinessScope::default())),
    ];
    for change in changes {
        let mut contradicted = latest.clone();
        change(&mut contradicted);
        assert!(!original.equivalent_dispatch_check(&contradicted, &admitted, &scope));
    }
    let scope = ReadinessScopeV2 {
        driver_scope: None,
        ..scope
    };
    let original = ReadinessRecord {
        scope: Some(StoredReadinessScope::V2(scope.clone())),
        ..original
    };
    let latest = ReadinessRecord {
        scope: original.scope.clone(),
        ..latest
    };
    assert!(!original.equivalent_dispatch_check(&latest, &admitted, &scope));
}

#[test]
fn only_the_latest_successful_model_verify_supplies_dispatch_provenance() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let owner = current_owner_identity().unwrap();
    let id = store.identity().unwrap();
    let client = ClientId::parse("cli_11111111111111111111111111111111").unwrap();
    let token = TokenDigest::new([9; 32]);
    store
        .enroll(VerifiedEnrollment::new(
            owner.clone(),
            id.installation_id.clone(),
            id.instance_id.clone(),
            EnrollmentId::parse("enr_11111111111111111111111111111111").unwrap(),
            client.clone(),
            token.clone(),
        ))
        .unwrap();
    store
        .authorize_scopes(
            VerifiedAuthorization {
                owner,
                installation_id: id.installation_id,
                instance_id: id.instance_id,
                client_id: client.clone(),
                token_digest: token.clone(),
                authorization_id: "aut_11111111111111111111111111111111".into(),
            },
            &[ScopeBundle::Preparation],
        )
        .unwrap();
    let auth = store.authenticate(client, token).unwrap();
    let target = ResolvedPreparationTarget::Model {
        model_id: "model".into(),
        runtime_id: "runtime".into(),
        variant: Some("variant".into()),
    };
    let (admitted, mut original, mut latest, _) = records();
    let revision = "catalog-revision";
    original.configuration_id =
        target.readiness_configuration(&admitted.runtime_realization, revision);
    latest.configuration_id = original.configuration_id.clone();
    let begin = |name, kind, target: &ResolvedPreparationTarget| {
        store
            .accept_preparation_operation(
                auth.clone(),
                IdempotencyKey::parse(name).unwrap(),
                kind,
                target.clone(),
                None,
            )
            .unwrap()
            .operation_id
    };
    let update = |op: &dissect3d_api::OperationId, phase| {
        store
            .update_preparation_phase(
                op.clone(),
                OperationUpdate {
                    phase,
                    findings: vec![],
                    progress: None,
                    error: None,
                },
            )
            .unwrap();
    };
    let install =
        |name, kind, target: &ResolvedPreparationTarget, readiness: ReadinessRecord, digest| {
            let op = begin(name, kind, target);
            for phase in [
                Phase::Resolving,
                Phase::Staging,
                Phase::Verifying,
                Phase::Activating,
            ] {
                update(&op, phase);
            }
            store
                .activate_preparation(
                    op,
                    PreparedRealizationRecord {
                        realization_id: readiness.realization_id.clone(),
                        target: target.clone(),
                        digest,
                        blobs: vec![],
                    },
                    readiness,
                )
                .unwrap();
        };
    install(
        "prepare-model",
        Kind::ModelsPrepare,
        &target,
        original,
        admitted.integrity_sha256.clone(),
    );
    let query = || {
        store
            .query_dispatch_verification(target.clone(), revision.into(), admitted.clone())
            .unwrap()
    };
    assert!(query().is_none());
    let settle = |name, kind, target: &ResolvedPreparationTarget, record, error| {
        let op = begin(name, kind, target);
        update(&op, Phase::Verifying);
        store
            .settle_preparation_verification(
                record,
                VerificationSettlement {
                    operation_id: op,
                    error,
                },
            )
            .unwrap();
    };
    settle(
        "verify-model",
        Kind::ModelsVerify,
        &target,
        latest.clone(),
        None,
    );
    assert_eq!(query().unwrap().selected.check_id, "check_2");

    let runtime = ResolvedPreparationTarget::Runtime {
        runtime_id: "runtime".into(),
    };
    let runtime_ready = ReadinessRecord {
        check_id: "runtime_1".into(),
        configuration_id: runtime.readiness_configuration("runtime-realization", revision),
        realization_id: "runtime-realization".into(),
        ..latest.clone()
    };
    install(
        "prepare-runtime",
        Kind::RuntimesPrepare,
        &runtime,
        runtime_ready.clone(),
        digest('8'),
    );
    settle(
        "verify-runtime",
        Kind::RuntimesVerify,
        &runtime,
        ReadinessRecord {
            check_id: "runtime_2".into(),
            ..runtime_ready
        },
        None,
    );
    assert_eq!(query().unwrap().selected.check_id, "check_2");

    settle(
        "verify-invalid",
        Kind::ModelsVerify,
        &target,
        ReadinessRecord {
            check_id: "check_3".into(),
            status: ReadinessStatus::Invalid,
            ..latest
        },
        Some(ErrorCode::IntegrityCheckFailed),
    );
    assert!(
        query().is_none(),
        "a newer failed verify must hide older success"
    );
}
