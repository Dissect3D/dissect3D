use super::*;

#[test]
fn preparation_and_publication_cannot_promise_the_same_free_bytes() {
    let f = Fixture::new();
    let job = accept(&f, "shared-space").job_id;
    let record = dispatch(&f, &job);
    let mut output = reservation(&job, &record.attempt_id);
    output.available_space_bytes = STORAGE_FREE_RESERVE_BYTES + 72;
    let prepare = || {
        f.store.request::<_, CoreError>(|reply| {
            Command::ReservePreparationBytes(1, Some(STORAGE_FREE_RESERVE_BYTES + 72), reply)
        })
    };
    let held = prepare().unwrap();
    let full = CoreError::CapacityExceeded("storage_free_reserve_bytes");
    assert_eq!(f.store.reserve_publication(output.clone()), Err(full));
    drop(held);
    f.store.reserve_publication(output.clone()).unwrap();
    assert_eq!(prepare().unwrap_err(), full);
    f.store.mark_publication_prepared(output.result_id).unwrap();
    assert!(prepare().is_ok());
}
