use super::*;
use crate::execution::scheduler::{QueuedBlocker, merge_dispatch_blocker};
use dissect3d_api::{ErrorCode, JobId};
use std::collections::HashMap;

#[test]
fn current_incompatibility_survives_an_older_device_probe() {
    let job = JobId::parse("job_0123456789abcdef0123456789abcdef").unwrap();
    let current = QueuedBlocker::Eligibility("incompatible_profile");
    let mut blockers = HashMap::from([(job.clone(), current.clone())]);
    merge_dispatch_blocker(&mut blockers, &job, "hardware_unknown", None);
    assert_eq!(blockers.get(&job), Some(&current));
}

#[test]
fn post_probe_refresh_preserves_new_pair_refusal_and_lost_readiness() {
    for (error, expected) in [
        (ErrorCode::IncompatibleProfile, "incompatible_profile"),
        (ErrorCode::NotPrepared, "not_prepared"),
        (ErrorCode::IntegrityCheckFailed, "not_prepared"),
    ] {
        let result = confirm_probe_readiness(Err(error), |_| panic!("no fresh witness"));
        assert_eq!(result, Err(expected));
    }
}
