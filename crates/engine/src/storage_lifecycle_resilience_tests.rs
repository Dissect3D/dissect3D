use super::*;

#[test]
fn a_missing_parent_retains_the_charge_until_absence_is_durable() {
    for kind in [Kind::Result, Kind::Input] {
        let (_dir, root_path, owner, store, root, service) = setup_service();
        let auth = enroll_client(&store, &owner, 0x24);
        let target = seed_target(&root, &root_path, &store, &auth, kind);
        let operation_id = begin_delete(&store, &auth, &target, "missing-parent");
        let paths = match &target {
            Target::Result { paths, .. } | Target::Input { paths, .. } => paths,
        };
        let parent = paths[0].parent().unwrap();
        let moved = root_path.join("moved-test-objects");
        std::fs::rename(parent, &moved).unwrap();

        assert!(!service.drain_recovery_turn().unwrap());
        let failed = store
            .show_storage_delete_operation(auth.clone(), operation_id.clone())
            .unwrap();
        assert_eq!(failed.state, OperationState::Failed);
        assert_eq!(target_state(&root_path, kind, &target.id()), "deleting");
        assert_eq!(charge(&store, &auth, kind), 512);

        // A missing leaf in the restored directory can complete the barrier.
        std::fs::rename(&moved, parent).unwrap();
        for path in paths {
            std::fs::remove_file(path).unwrap();
        }
        assert!(service.drain_recovery_turn().unwrap());
        assert_eq!(
            store
                .show_storage_delete_operation(auth.clone(), operation_id)
                .unwrap(),
            failed
        );
        assert_eq!(charge(&store, &auth, kind), 0);
        assert_eq!(target_state(&root_path, kind, &target.id()), "deleted");
    }
}

#[test]
fn exhausted_shutdown_budget_leaves_an_unsettled_claim_for_restart() {
    let (_dir, root_path, owner, store, root, service) = setup_service();
    let auth = enroll_client(&store, &owner, 0x25);
    let kind = Kind::Input;
    let target = seed_target(&root, &root_path, &store, &auth, kind);
    let operation_id = begin_delete(&store, &auth, &target, "settlement-deadline");
    let hooks = Arc::new(Hooks::default());
    test_support::register(&root_path, &hooks);
    let (entered, release) = arm_removal_barrier(&hooks, kind);
    let worker = spawn_live_worker(&service, &target);
    entered.recv_timeout(Duration::from_secs(5)).unwrap();

    let instance = store.identity().unwrap().instance_id;
    let deadline = store.signal_shutdown(instance, 1_000).unwrap();
    service.begin_shutdown(deadline);
    let saturation = store.saturate_queue_for_test(QUEUE_CAPACITY);
    release.send(()).unwrap();
    let timeout = deadline + Duration::from_secs(5);
    while !worker.is_finished() && Instant::now() < timeout {
        std::thread::sleep(Duration::from_millis(10));
    }
    let stopped_under_pressure = worker.is_finished();
    saturation.release();
    worker.join().unwrap();

    assert!(stopped_under_pressure);
    assert!(target.all_absent());
    assert_eq!(claim_count(&root_path, kind), 1);
    assert_eq!(charge(&store, &auth, kind), 512);
    assert_eq!(raw_operation(&root_path, &operation_id).0, "queued");
    drop(service);
    drop(store);

    let lease = AuthorityLease::acquire(&root).unwrap();
    let reopened = Arc::new(
        Store::open(
            OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap(),
            lease,
            &CorePolicy::default(),
        )
        .unwrap(),
    );
    let service = StorageLifecycleService::new(reopened.clone(), root);
    assert!(service.drain_recovery_turn().unwrap());
    assert_eq!(raw_operation(&root_path, &operation_id).0, "interrupted");
    assert_eq!(charge(&reopened, &auth, kind), 0);
}
