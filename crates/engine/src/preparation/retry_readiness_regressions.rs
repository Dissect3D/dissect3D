use super::*;
use dissect3d_api::{ErrorCode, ResolvedJob, TaskKey};

#[tokio::test]
async fn fresh_linked_retry_readiness_refuses_an_equivalent_successor() {
    let (base, _, upstream) = upstream().await;
    let catalog = composed_catalog(&base, digest(SHARD));
    let (host_facts, profile) = controlled_host();
    let host = Host::start_composed(
        host_facts.clone(),
        Some(profile.clone()),
        catalog.clone(),
        Some(base.clone()),
    )
    .await;
    let service = PreparationService::new(
        host.store.clone(),
        Arc::new(catalog.clone()),
        HostSource::Fixed(host_facts),
    )
    .with_profile_override(profile.clone())
    .with_fixture_realizer(base);
    let (status, accepted) = host
        .prepare(
            0x41,
            "prepare-for-retry",
            "models.prepare",
            model(),
            json!({}),
            Some(credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(status, 201);
    assert_eq!(settled(&host, &accepted).await["phase"], "activated");
    let selection = catalog
        .resolve(&crate::support::Selection {
            support_ref: MODEL.into(),
            task: TaskKey::new("dissect3d.test.mesh-copy", "1.0").unwrap(),
            runtime_ref: Some(RUNTIME.into()),
            variant: None,
        })
        .unwrap()
        .snapshot();
    let target = crate::domain::preparation::ResolvedPreparationTarget::Model {
        model_id: selection.support_id.clone(),
        runtime_id: selection.runtime_id.clone(),
        variant: Some(selection.variant.clone()),
    };
    let (readiness, _) = service
        .exact_current_job_readiness(&target, &profile)
        .unwrap()
        .unwrap();
    let retained = ResolvedJob {
        selection,
        readiness,
        effective_parameters: Default::default(),
        inputs: Default::default(),
        validation: vec![],
        evidence_scope: "input-admission".into(),
    };
    assert!(
        service
            .require_exact_readiness(&retained, &retained.readiness)
            .is_ok()
    );
    let (status, accepted) = host
        .prepare(
            0x41,
            "verify-after-admission",
            "models.verify",
            model(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201);
    assert_eq!(settled(&host, &accepted).await["phase"], "verified");
    let (current, _) = service
        .exact_current_job_readiness(&target, &profile)
        .unwrap()
        .unwrap();
    assert_eq!(current.fingerprint, retained.readiness.fingerprint);
    assert_ne!(current.check_id, retained.readiness.check_id);
    assert!(matches!(
        service.require_exact_readiness(&retained, &retained.readiness),
        Err(ErrorCode::NotPrepared)
    ));
    upstream.abort();
}
