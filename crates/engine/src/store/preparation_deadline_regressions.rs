use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preparation_refusal_after_the_attempt_deadline_keeps_the_deadline_outcome() {
    let shared = Shared::new(Fixture::new(), Faults::default());
    let mut source = Source::new(&shared, Behavior::default());
    source.refuse = true;
    *source.hook.get_mut().unwrap() = Some(Box::new(|record| {
        assert!(record.timing.deadline().is_some());
        while !record.timing.expired() {
            std::thread::yield_now();
        }
    }));
    let source = Arc::new(source);
    let (job, input) = accept(&shared.f, "preparation-deadline");
    db(&shared.f)
        .execute(
            "UPDATE job_execution SET timeout_ms=1 WHERE job_id=?1",
            [job.as_str()],
        )
        .unwrap();
    source.input(&job, input);
    let _handle = controller(&shared, &source, 1);
    let (state, outcome, held, _) = terminal(&shared.f, &job).await;
    assert_eq!(state, "failed");
    assert_eq!(outcome.as_deref(), Some("execution_deadline_exceeded"));
    assert_eq!(source.launches(), 0);
    assert_eq!(held, 0);
    assert_eq!(result_rows(&shared.f, &job), 0);
}
