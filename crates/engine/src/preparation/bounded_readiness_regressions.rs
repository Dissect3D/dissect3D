use super::*;
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::store::preparation::OperationUpdate;
use dissect3d_api::PreparationOperationPhase as Phase;

#[tokio::test]
async fn overlapping_verification_keeps_one_operation_and_preserves_exact_replay() {
    let (base, _, upstream) = upstream().await;
    let host = start(base, digest(SHARD)).await;
    let context = host
        .store
        .authenticate(
            ClientId::parse(format!("cli_{}", "41".repeat(16))).unwrap(),
            TokenDigest::new(Sha256::digest([0x41; 32]).into()),
        )
        .unwrap();
    let kind = PreparationOperationKind::RuntimesVerify;
    let submit = |key: &str, runtime: &str| {
        host.store.accept_preparation_operation(
            context.clone(),
            IdempotencyKey::parse(key).unwrap(),
            kind,
            ResolvedPreparationTarget::Runtime {
                runtime_id: runtime.into(),
            },
            None,
        )
    };
    let first = submit("verify-one", "runtime-one").unwrap();
    let replay = submit("verify-one", "runtime-one").unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation_id, first.operation_id);
    assert!(matches!(
        submit("verify-two", "runtime-one"),
        Err(CoreError::Busy)
    ));
    assert!(submit("verify-other", "runtime-other").is_ok());
    host.store
        .update_preparation_phase(
            first.operation_id,
            OperationUpdate {
                phase: Phase::Failed,
                findings: vec![],
                progress: None,
                error: Some(ErrorCode::NotPrepared),
            },
        )
        .unwrap();
    assert!(submit("verify-two", "runtime-one").is_ok());
    upstream.abort();
}
