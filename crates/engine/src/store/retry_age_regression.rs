//! The retry transaction ages a capacity sample only when it has one.

use super::retry_tests::{authorize, canceled_source, db, prerequisites};
use super::*;

#[test]
fn a_slow_prerequisite_refusal_stays_definitive_without_a_capacity_sample() {
    let fixture = Fixture::new();
    let auth = authorize(&fixture);
    let source = canceled_source(&fixture, &auth, "age-source");
    let key = IdempotencyKey::parse("age-retry").unwrap();
    let prepare = |prerequisites: &retry::RetryPrerequisites| {
        let state = fixture
            .store
            .request(|reply| Command::ReadRetry(auth.clone(), key.clone(), source.clone(), reply))
            .unwrap();
        let mut prepared =
            retry::prepare_retry(&fixture.root, &auth, &key, &source, prerequisites, state);
        // Model elapsed time without waiting, leaving the source and Store
        // generation alone between the real read and finish transactions.
        prepared.observed_at = Instant::now() - std::time::Duration::from_secs(1);
        prepared
    };
    let finish = |prepared: retry::RetryPrepared| {
        fixture.store.request(|reply| {
            Command::FinishRetry(
                auth.clone(),
                key.clone(),
                source.clone(),
                Box::new(prepared),
                reply,
            )
        })
    };

    let ready = prerequisites(&fixture);
    assert!(finish(prepare(&ready)).unwrap().is_none());
    let unavailable = retry::RetryPrerequisites {
        prepared: vec![],
        live_readiness: None,
        reconciled: true,
    };
    let refusal = finish(prepare(&unavailable)).unwrap_err();
    assert_eq!(refusal.code, ErrorCode::RetryPrerequisiteUnavailable);

    let counts: (i64, i64, i64) = db(&fixture)
        .query_row(
            "SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM job_attempts),
                    (SELECT count(*) FROM retry_bindings)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(counts, (1, 0, 0));
}
