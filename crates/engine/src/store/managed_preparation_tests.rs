#![expect(
    clippy::disallowed_methods,
    reason = "Disposable test databases exercise the Store's transactions"
)]
use super::*;
use crate::credentials::ScopeBundle;
use crate::domain::preparation::preparation_fingerprint;
use dissect3d_api::EnrollmentId;
use dissect3d_api::PreparationOperationKind;
use dissect3d_platform::RootPurpose;

#[test]
fn fingerprint_excludes_credentials_includes_consent() {
    let hash = |variant, consent| {
        preparation_fingerprint(
            PreparationOperationKind::ModelsPrepare,
            Some("model"),
            "runtime",
            Some(variant),
            consent,
        )
    };
    assert_eq!(hash("adaptive", None), hash("adaptive", None));
    assert_ne!(hash("adaptive", Some(true)), hash("adaptive", Some(false)));
    assert_ne!(hash("adaptive", None), hash("fast", None));
    assert_ne!(
        preparation_fingerprint(
            PreparationOperationKind::ModelsPrepare,
            Some("ab"),
            "c",
            None,
            None
        ),
        preparation_fingerprint(
            PreparationOperationKind::ModelsPrepare,
            Some("a"),
            "bc",
            None,
            None
        )
    );
}

#[test]
fn scope_authorization_replays_preserves_grants_and_rejects_revocation() {
    let mut db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    initialize_schema(&mut db).unwrap();
    let id = read_identity(&db).unwrap();
    let owner = current_owner_identity().unwrap();
    let client_id = ClientId::parse("cli_11111111111111111111111111111111").unwrap();
    let digest = TokenDigest::new([9; 32]);
    enroll(
        &mut db,
        VerifiedEnrollment {
            owner: owner.clone(),
            installation_id: id.installation_id.clone(),
            instance_id: id.instance_id.clone(),
            client_id: client_id.clone(),
            enrollment_id: EnrollmentId::parse("enr_11111111111111111111111111111111").unwrap(),
            token_digest: digest.clone(),
            grant_policy: GrantPolicy::CoreV1,
        },
    )
    .unwrap();
    let request = |authorization_id: &str| reauthorization::VerifiedAuthorization {
        owner: owner.clone(),
        installation_id: id.installation_id.clone(),
        instance_id: id.instance_id.clone(),
        client_id: client_id.clone(),
        token_digest: digest.clone(),
        authorization_id: authorization_id.into(),
    };
    let first = "aut_11111111111111111111111111111111";
    let scopes = [ScopeBundle::Preparation];
    let receipt = reauthorization::authorize_scopes(&mut db, request(first), &scopes).unwrap();
    assert_eq!(
        receipt,
        reauthorization::authorize_scopes(&mut db, request(first), &scopes).unwrap()
    );
    let effective = authenticate(&mut db, client_id.clone(), digest.clone()).unwrap();
    assert!(
        effective
            .granted_operations()
            .iter()
            .any(|grant| grant == "engine.shutdown")
    );
    assert!(
        effective
            .granted_operations()
            .iter()
            .any(|grant| grant == "models.prepare")
    );
    assert!(
        !effective
            .granted_operations()
            .iter()
            .any(|grant| grant == "evaluation.qualify")
    );
    let both = [ScopeBundle::Preparation, ScopeBundle::Qualification];
    assert!(matches!(
        reauthorization::authorize_scopes(&mut db, request(first), &both),
        Err(CoreError::Conflict)
    ));
    let second = "aut_22222222222222222222222222222222";
    let receipt = reauthorization::authorize_scopes(&mut db, request(second), &both).unwrap();
    assert!(
        receipt
            .granted_operations
            .iter()
            .any(|grant| grant == "evaluation.qualify")
    );
    revoke_self(&mut db, effective).unwrap();
    assert!(matches!(
        reauthorization::authorize_scopes(&mut db, request(first), &scopes),
        Err(CoreError::Unauthorized)
    ));
}

#[test]
fn activation_rolls_back_missing_blobs_then_commits_and_survives_reopen() {
    use super::preparation::{ActivationOutcome, OperationUpdate};
    use crate::domain::preparation::*;
    use dissect3d_api::{ContentDigest, OperationListQuery, PreparationOperationPhase as Phase};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("root");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let open = |root: OwnedRoot| {
        let lease = AuthorityLease::acquire(&root).unwrap();
        Store::open(root, lease, &CorePolicy::default()).unwrap()
    };
    let store = open(root);
    let owner = current_owner_identity().unwrap();
    let client = ClientId::parse("cli_11111111111111111111111111111111").unwrap();
    let second = ClientId::parse("cli_22222222222222222222222222222222").unwrap();
    let digest = TokenDigest::new([9; 32]);
    let identity = store.identity().unwrap();
    for (client_id, number) in [(client.clone(), '1'), (second.clone(), '2')] {
        store
            .enroll(VerifiedEnrollment {
                owner: owner.clone(),
                installation_id: identity.installation_id.clone(),
                instance_id: identity.instance_id.clone(),
                client_id: client_id.clone(),
                enrollment_id: EnrollmentId::parse(format!(
                    "enr_{}",
                    number.to_string().repeat(32)
                ))
                .unwrap(),
                token_digest: digest.clone(),
                grant_policy: GrantPolicy::CoreV1,
            })
            .unwrap();
        store
            .authorize_scopes(
                reauthorization::VerifiedAuthorization {
                    owner: owner.clone(),
                    installation_id: identity.installation_id.clone(),
                    instance_id: identity.instance_id.clone(),
                    client_id,
                    token_digest: digest.clone(),
                    authorization_id: format!("aut_{}", number.to_string().repeat(32)),
                },
                &[ScopeBundle::Preparation],
            )
            .unwrap();
    }
    let ctx = store.authenticate(client.clone(), digest.clone()).unwrap();
    let other = store.authenticate(second, digest.clone()).unwrap();
    let kind = PreparationOperationKind::RuntimesPrepare;
    let target = ResolvedPreparationTarget::Runtime {
        runtime_id: "runtime".into(),
    };
    let key = |name| IdempotencyKey::parse(name).unwrap();
    let accept = |name| {
        store
            .accept_preparation_operation(ctx.clone(), key(name), kind, target.clone(), None)
            .unwrap()
    };
    let first = accept("first");
    assert!(accept("first").replayed);
    assert!(matches!(
        store.accept_preparation_operation(
            ctx.clone(),
            key("first"),
            kind,
            target.clone(),
            Some(true)
        ),
        Err(CoreError::Conflict)
    ));
    assert!(matches!(
        store.show_preparation_operation(other.clone(), first.operation_id.clone()),
        Err(CoreError::NotFound)
    ));
    assert!(
        store
            .list_preparation_operations(other, OperationListQuery::default())
            .unwrap()
            .items
            .is_empty()
    );
    let move_to_activation = |operation_id: &OperationId| {
        for phase in [
            Phase::Resolving,
            Phase::Staging,
            Phase::Verifying,
            Phase::Activating,
        ] {
            store
                .update_preparation_phase(
                    operation_id.clone(),
                    OperationUpdate {
                        phase,
                        findings: Vec::new(),
                        progress: None,
                        error: None,
                    },
                )
                .unwrap();
        }
    };
    let too_deep = (0..33).fold(serde_json::Value::Null, |value, _| {
        serde_json::json!([value])
    });
    assert!(matches!(
        store.update_preparation_phase(
            first.operation_id.clone(),
            OperationUpdate {
                phase: Phase::Resolving,
                findings: Vec::new(),
                progress: Some(too_deep),
                error: None,
            }
        ),
        Err(CoreError::Conflict)
    ));
    assert_eq!(
        store
            .show_preparation_operation(ctx.clone(), first.operation_id.clone())
            .unwrap()
            .phase,
        Phase::Accepted
    );
    move_to_activation(&first.operation_id);
    let blob = ContentDigest::parse("1".repeat(64)).unwrap();
    let realization = PreparedRealizationRecord {
        realization_id: "immutable".into(),
        target: target.clone(),
        digest: ContentDigest::parse("2".repeat(64)).unwrap(),
        blobs: vec![blob.clone()],
    };
    let ready = ReadinessRecord {
        check_id: "check_prepare".into(),
        configuration_id: "3".repeat(64),
        realization_id: "immutable".into(),
        fingerprint: ContentDigest::parse("4".repeat(64)).unwrap(),
        scope: None,
        checked_at_ms: 10,
        status: ReadinessStatus::Ready,
        freshness: ReadinessFreshness::Fresh,
        findings: Vec::new(),
        invalidation_reasons: Vec::new(),
    };
    assert!(
        store
            .activate_preparation(
                first.operation_id.clone(),
                realization.clone(),
                ready.clone()
            )
            .is_err()
    );
    assert!(
        store
            .query_active_installation(target.clone())
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .query_latest_readiness(ready.configuration_id.clone())
            .unwrap()
            .is_none()
    );
    store
        .record_verified_blob(PreparedBlobRecord {
            digest: blob.clone(),
            byte_length: 7,
        })
        .unwrap();
    store
        .record_verified_blob(PreparedBlobRecord {
            digest: blob,
            byte_length: 7,
        })
        .unwrap();
    assert_eq!(
        store
            .activate_preparation(
                first.operation_id.clone(),
                realization.clone(),
                ready.clone()
            )
            .unwrap(),
        ActivationOutcome::Activated
    );
    let duplicate = accept("duplicate");
    move_to_activation(&duplicate.operation_id);
    assert_eq!(
        store
            .activate_preparation(duplicate.operation_id, realization.clone(), ready.clone())
            .unwrap(),
        ActivationOutcome::AlreadyPreparedActiveReady
    );
    let verify = store
        .accept_preparation_operation(
            ctx.clone(),
            key("verify"),
            PreparationOperationKind::RuntimesVerify,
            target.clone(),
            None,
        )
        .unwrap();
    let verify_update = |phase| OperationUpdate {
        phase,
        findings: Vec::new(),
        progress: None,
        error: None,
    };
    store
        .update_preparation_phase(verify.operation_id.clone(), verify_update(Phase::Verifying))
        .unwrap();
    assert!(matches!(
        store.update_preparation_phase(verify.operation_id.clone(), verify_update(Phase::Verified)),
        Err(CoreError::Conflict)
    ));
    assert_eq!(
        store
            .show_preparation_operation(ctx.clone(), verify.operation_id.clone())
            .unwrap()
            .phase,
        Phase::Verifying
    );
    let mut verified = ready.clone();
    verified.check_id = "check_verify".into();
    store
        .settle_preparation_verification(
            verified,
            preparation::VerificationSettlement {
                operation_id: verify.operation_id.clone(),
                error: None,
            },
        )
        .unwrap();
    let snapshot = store
        .show_preparation_operation(ctx.clone(), verify.operation_id)
        .unwrap();
    assert_eq!(snapshot.phase, Phase::Verified);
    assert_eq!(snapshot.active_realization_id.as_deref(), Some("immutable"));
    assert_eq!(
        store
            .query_latest_readiness(ready.configuration_id.clone())
            .unwrap()
            .unwrap()
            .check_id,
        "check_verify"
    );
    let mut stale = ready.clone();
    stale.check_id = "check_stale".into();
    stale.freshness = ReadinessFreshness::Stale;
    store.record_preparation_readiness(stale).unwrap();
    let unfinished = accept("unfinished");
    move_to_activation(&unfinished.operation_id);
    assert_eq!(
        store
            .activate_preparation(
                unfinished.operation_id.clone(),
                realization.clone(),
                ready.clone()
            )
            .unwrap(),
        ActivationOutcome::AlreadyPreparedConflict
    );
    let query = OperationListQuery {
        limit: Some(1),
        ..Default::default()
    };
    let page = store
        .list_preparation_operations(ctx.clone(), query.clone())
        .unwrap();
    let cursor = page.next_cursor.unwrap();
    assert!(matches!(
        store.list_preparation_operations(
            ctx,
            OperationListQuery {
                limit: Some(0),
                ..Default::default()
            }
        ),
        Err(preparation::ListError::InvalidQuery)
    ));
    drop(store);
    let store = open(OwnedRoot::open(&path, RootPurpose::EngineData).unwrap());
    let ctx = store.authenticate(client, digest).unwrap();
    assert_eq!(
        store.query_active_installation(target).unwrap().unwrap(),
        realization
    );
    assert_eq!(
        store
            .query_latest_readiness(ready.configuration_id)
            .unwrap()
            .unwrap()
            .freshness,
        ReadinessFreshness::Stale
    );
    assert_eq!(
        store
            .show_preparation_operation(ctx.clone(), unfinished.operation_id)
            .unwrap()
            .phase,
        Phase::Interrupted
    );
    assert!(matches!(
        store.list_preparation_operations(
            ctx,
            OperationListQuery {
                cursor: Some(cursor),
                ..query
            }
        ),
        Err(preparation::ListError::CursorExpired)
    ));
    assert!(
        !store
            .has_nonterminal_preparation_ref("immutable".into())
            .unwrap()
    );
    store.interrupt_unfinished_preparation().unwrap();
}

#[test]
fn preparation_and_upload_reservations_share_an_exact_free_space_boundary() {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Store::open(root, lease, &CorePolicy::default()).unwrap();
    let identity = store.identity().unwrap();
    let digest = TokenDigest::new([0x35; 32]);
    let enrollment = store
        .enroll(VerifiedEnrollment::new_submission_access(
            current_owner_identity().unwrap(),
            identity.installation_id,
            identity.instance_id,
            EnrollmentId::parse("enr_2223456789abcdef0123456789abcdef").unwrap(),
            ClientId::parse("cli_2223456789abcdef0123456789abcdef").unwrap(),
            digest.clone(),
        ))
        .unwrap();
    let auth = store.authenticate(enrollment.client_id, digest).unwrap();
    const FLOOR: u64 = 1 << 30;
    const BLOB: u64 = 4096;
    const UPLOAD: u64 = 8192;
    let available = FLOOR + BLOB + UPLOAD + UPLOAD_METADATA_RESERVE_BYTES;
    let reserve = |size, free| {
        store.request::<_, CoreError>(|reply| {
            Command::ReservePreparationBytes(size, Some(free), reply)
        })
    };
    let upload = || {
        store.reserve_upload(
            auth.clone(),
            UPLOAD,
            "application/octet-stream".into(),
            available,
        )
    };
    let bound = CoreError::CapacityExceeded("storage_free_reserve_bytes");
    let existing = upload().unwrap();
    assert!(matches!(reserve(BLOB, available - 1), Err(error) if error == bound));
    let blob = reserve(BLOB, available).unwrap();
    assert!(matches!(reserve(1, available), Err(error) if error == bound));
    store.abandon_upload(existing.reservation_id).unwrap();
    assert!(
        matches!(store.reserve_upload(auth.clone(), UPLOAD, "application/octet-stream".into(), available - 1),
        Err(error) if error == bound)
    );
    let replacement = upload().unwrap();
    drop(blob);
    assert!(reserve(BLOB, available).is_ok());
    store.abandon_upload(replacement.reservation_id).unwrap();
}
