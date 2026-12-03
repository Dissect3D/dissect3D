//! WE-P02.2 (WE-005, CR-WK-01) at store level on macOS: restart confirms an
//! earlier worker's cleanup only from its guardian's durable `CLEAN` verdict
//! bound to the attempt's session nonce and worker identity. Records are
//! planted at `execution/attempts/<attempt>/guardian-verdict`; the recorded
//! worker (pid 4242, `macos-start-1-0`) names no live process, so
//! `reconcile_survivors` finds nothing to terminate.
#![expect(
    clippy::unwrap_used,
    reason = "Test-only module behind a compound cfg(all(test, ...)) gate that clippy test \
              allowances do not recognize; Rule 6 permits unwrap in tests"
)]
use super::cleanup::{AttemptRef, test_identity};
use super::execution_page_tests::reopen;
use super::launch_identity::LaunchRecord;
use super::retry_tests::{accept, authorize, db, dispatch};
use super::*;
use crate::execution::recovery::{
    RecoveryReport, VERDICT_FAULT, VERDICT_MISMATCH, VERDICT_MISSING, reconcile,
};
use dissect3d_platform::{
    GuardianVerdictKind, GuardianVerdictRecord, ProcessIdentity, RelativePath, WorkerIdentity,
};

const MARKER: &str = "macos-start-1-0";

/// (state, cleanup status, cleanup reason, held reservations)
fn facts(f: &Fixture, attempt: &AttemptRef) -> (String, String, Option<String>, i64) {
    db(f)
        .query_row(
            "SELECT e.state,e.cleanup_status,e.cleanup_reason,
                    (SELECT count(*) FROM resource_reservations r
                      WHERE r.attempt_id=?1 AND r.released=0)
             FROM job_execution e JOIN job_attempts a USING(job_id) WHERE a.attempt_id=?1",
            [attempt.attempt_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
}

fn worker() -> ProcessIdentity {
    ProcessIdentity {
        pid: 4242,
        start_marker: MARKER.into(),
    }
}

/// Dispatch and record a launch identity the record grammar accepts.
fn launched(f: &Fixture, key: &str) -> (JobId, AttemptRef, [u8; 16]) {
    let job = accept(f, key).job_id;
    let attempt = AttemptRef::from(&dispatch(f, &job));
    let nonce = test_identity(&attempt.session_id, "launch").session_nonce;
    f.store
        .record_launch_identity(LaunchRecord {
            attempt: attempt.clone(),
            identity: WorkerIdentity {
                process: worker(),
                guardian: None,
                session_nonce: nonce,
            },
        })
        .unwrap();
    (job, attempt, nonce)
}

fn folder(attempt: &AttemptRef) -> String {
    format!("execution/attempts/{}", attempt.attempt_id)
}

/// Plant exact record bytes (mode 0600 in a private folder).
fn plant(f: &Fixture, attempt: &AttemptRef, bytes: &[u8]) {
    let folder = folder(attempt);
    f.root
        .ensure_private_directory(&RelativePath::parse(folder.clone()).unwrap())
        .unwrap();
    f.root
        .write_atomic(
            &RelativePath::parse(format!("{folder}/guardian-verdict")).unwrap(),
            bytes,
        )
        .unwrap();
}

fn encoded(nonce: [u8; 16], worker: ProcessIdentity, kind: GuardianVerdictKind) -> Vec<u8> {
    GuardianVerdictRecord {
        session_nonce: nonce,
        worker,
        kind,
    }
    .encode()
    .unwrap()
}

fn clean(nonce: [u8; 16]) -> Vec<u8> {
    encoded(nonce, worker(), GuardianVerdictKind::Clean)
}

/// Restart once and return the single attempt's cleanup facts.
fn restart_with(
    planted: impl FnOnce(&Fixture, &AttemptRef, [u8; 16]),
) -> (RecoveryReport, String, Option<String>, i64) {
    let f = Fixture::new();
    let (_, attempt, nonce) = launched(&f, "verdict-case");
    planted(&f, &attempt, nonce);
    let f = reopen(f);
    let report = reconcile(&f.store, &f.root).unwrap();
    let (state, cleanup, reason, held) = facts(&f, &attempt);
    assert_eq!(state, "interrupted");
    (report, cleanup, reason, held)
}

fn faulted(reason: &str) -> (RecoveryReport, String, Option<String>, i64) {
    (
        RecoveryReport {
            confirmed: 0,
            faulted: 1,
        },
        "fault".into(),
        Some(reason.into()),
        1,
    )
}

#[test]
fn a_matching_clean_verdict_confirms_with_guardian_clean_verdict() {
    let f = Fixture::new();
    let (_, attempt, nonce) = launched(&f, "verdict-clean");
    plant(&f, &attempt, &clean(nonce));
    let f = reopen(f);
    assert_eq!(facts(&f, &attempt).3, 1, "restart alone releases nothing");
    assert_eq!(
        reconcile(&f.store, &f.root).unwrap(),
        RecoveryReport {
            confirmed: 1,
            faulted: 0
        }
    );
    assert_eq!(
        facts(&f, &attempt),
        (
            "interrupted".into(),
            "confirmed".into(),
            Some("guardian_clean_verdict".into()),
            0
        )
    );
    // A second pass finds nothing left.
    assert_eq!(
        reconcile(&f.store, &f.root).unwrap(),
        RecoveryReport::default()
    );
}

#[test]
fn no_verdict_is_a_missing_fault_that_keeps_the_hold() {
    let f = Fixture::new();
    let (_, attempt, _) = launched(&f, "verdict-none");
    let f = reopen(f);
    let report = reconcile(&f.store, &f.root).unwrap();
    assert_eq!(
        report,
        RecoveryReport {
            confirmed: 0,
            faulted: 1
        }
    );
    assert_eq!(
        facts(&f, &attempt),
        (
            "interrupted".into(),
            "fault".into(),
            Some(VERDICT_MISSING.into()),
            1
        )
    );
    // Repeating it changes nothing.
    assert_eq!(reconcile(&f.store, &f.root).unwrap(), report);
    assert_eq!(facts(&f, &attempt).3, 1);
}

#[test]
fn a_fault_verdict_is_a_fault() {
    let (report, cleanup, reason, held) = restart_with(|f, attempt, nonce| {
        plant(
            f,
            attempt,
            &encoded(nonce, worker(), GuardianVerdictKind::Fault),
        );
    });
    assert_eq!((report, cleanup, reason, held), faulted(VERDICT_FAULT));
}

#[test]
fn a_verdict_for_another_nonce_or_worker_is_a_mismatch() {
    let (report, cleanup, reason, held) = restart_with(|f, attempt, nonce| {
        let mut other = nonce;
        other[0] ^= 0xff;
        plant(f, attempt, &clean(other));
    });
    assert_eq!((report, cleanup, reason, held), faulted(VERDICT_MISMATCH));
    let (report, cleanup, reason, held) = restart_with(|f, attempt, nonce| {
        let other = ProcessIdentity {
            pid: 4242,
            start_marker: "macos-start-1-1".into(),
        };
        plant(
            f,
            attempt,
            &encoded(nonce, other, GuardianVerdictKind::Clean),
        );
    });
    assert_eq!((report, cleanup, reason, held), faulted(VERDICT_MISMATCH));
}

#[test]
fn a_malformed_verdict_counts_as_missing() {
    type Mutation = fn(Vec<u8>) -> Vec<u8>;
    let mutations: [(&str, Mutation); 4] = [
        ("fifth line", |mut bytes| {
            bytes.extend_from_slice(b"extra 1\n");
            bytes
        }),
        ("duplicate line", |bytes| {
            let text = String::from_utf8(bytes).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            format!(
                "{}\n{}\n{}\n{}\n{}\n",
                lines[0], lines[1], lines[1], lines[2], lines[3]
            )
            .into_bytes()
        }),
        ("257 bytes", |mut bytes| {
            bytes.resize(257, b'x');
            bytes
        }),
        ("no final LF", |mut bytes| {
            bytes.pop();
            bytes
        }),
    ];
    for (name, mutate) in mutations {
        let (report, cleanup, reason, held) = restart_with(|f, attempt, nonce| {
            plant(f, attempt, &mutate(clean(nonce)));
        });
        assert_eq!(
            (report, cleanup, reason, held),
            faulted(VERDICT_MISSING),
            "{name}"
        );
    }
}

#[test]
fn a_symlink_in_place_of_the_verdict_counts_as_missing() {
    let (report, cleanup, reason, held) = restart_with(|f, attempt, nonce| {
        // A genuine matching record elsewhere in the root, linked into place.
        plant(f, attempt, &clean(nonce));
        let folder = f.root.path().join(folder(attempt));
        std::fs::rename(folder.join("guardian-verdict"), folder.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(folder.join("elsewhere"), folder.join("guardian-verdict"))
            .unwrap();
    });
    assert_eq!((report, cleanup, reason, held), faulted(VERDICT_MISSING));
}

#[test]
fn a_committed_cancel_completes_as_canceled_with_a_matching_clean_verdict() {
    let f = Fixture::new();
    let (job, attempt, nonce) = launched(&f, "verdict-cancel");
    let auth = authorize(&f);
    assert_eq!(
        f.store.cancel_execution_job(auth, job).unwrap(),
        "requested"
    );
    plant(&f, &attempt, &clean(nonce));
    let f = reopen(f);
    assert_eq!(facts(&f, &attempt).0, "cancel_requested", "intent survives");
    reconcile(&f.store, &f.root).unwrap();
    assert_eq!(
        facts(&f, &attempt),
        (
            "canceled".into(),
            "confirmed".into(),
            Some("guardian_clean_verdict".into()),
            0
        )
    );
}

#[test]
fn a_committed_cancel_without_a_verdict_stays_requested_with_its_hold() {
    let f = Fixture::new();
    let (job, attempt, _) = launched(&f, "verdict-cancel-none");
    let auth = authorize(&f);
    assert_eq!(
        f.store.cancel_execution_job(auth, job).unwrap(),
        "requested"
    );
    let f = reopen(f);
    reconcile(&f.store, &f.root).unwrap();
    assert_eq!(
        facts(&f, &attempt),
        (
            "cancel_requested".into(),
            "fault".into(),
            Some(VERDICT_MISSING.into()),
            1
        )
    );
}
