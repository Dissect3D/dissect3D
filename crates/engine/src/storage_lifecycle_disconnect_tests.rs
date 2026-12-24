use super::*;
use std::future::Future;
use std::task::{Context, Poll, Waker};

#[tokio::test]
async fn dropping_receipt_before_phase_one_cannot_cancel_engine_owned_deletion() {
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner, store, root, service) = setup_service();
        let auth = enroll_client(&store, &owner, 23);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let request_target = match &target {
            Target::Result { id, .. } => StorageDeleteTarget::Result {
                result_id: id.clone(),
            },
            Target::Input { id, .. } => StorageDeleteTarget::Input {
                input_id: id.as_str().to_owned(),
            },
        };
        let key = IdempotencyKey::parse("disconnect-before-receipt").unwrap();

        // Park the actor with room for the acceptance command. Poll the
        // submission once, then disconnect before the actor can commit it.
        let parked = store.saturate_queue_for_test(0);
        let mut submit =
            Box::pin(service.submit_delete(auth.clone(), key.clone(), request_target.clone()));
        assert_eq!(
            submit
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        );
        drop(submit);
        parked.release();

        // No background recovery loop is running to rescue an orphan intent.
        tokio::time::timeout(Duration::from_secs(10), service.wait_quiescent())
            .await
            .unwrap();
        let replay = service
            .submit_delete(auth.clone(), key, request_target)
            .await
            .unwrap();
        assert!(replay.replayed);
        assert_terminal_at(&root_path, &store, &auth, &target, &replay.operation_id);
    }
}
