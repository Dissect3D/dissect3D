//! WE-P07/4 restart reconciliation of earlier workers (WE-005, ENG-031/035;
//! user decision 2026-11-24). Runs once at startup of the execution host,
//! after the Store marked formerly running work `interrupted` and before the
//! controller dispatches. For each earlier attempt whose cleanup is not
//! confirmed:
//! - a recorded launch identity is reconciled natively: no recorded member
//!   alive is `owner_death_containment`; a member found alive is ended by its
//!   verified identity (`restart_survivor_terminated`);
//! - on macOS, which has no tested owner-death subtree containment (WE-005,
//!   CR-WK-01), absence of every recorded member is not enough: cleanup is
//!   confirmed only by the guardian's durable `CLEAN` verdict bound to the
//!   attempt's session nonce and worker (`guardian_clean_verdict`); a
//!   missing, unreadable, `FAULT` or mismatched verdict is a fault, even
//!   after a matching live survivor was terminated;
//! - no recorded identity (death between spawn and the identity write, or
//!   before launch) leaves a `cleanup_identity_unrecorded` fault: restart
//!   alone is not proof that a survivor died, so the holds stay;
//! - a native failure or a survivor outliving its bound is a fault too.
//!
//! The reservation index already keeps held resources from being dispatched
//! again, so a fault blocks only the resources it holds.
use crate::store::cleanup::{AttemptRef, CleanupEvidence, CleanupOutcome, CleanupReport};
use crate::store::{CoreError, Store};
use dissect3d_platform::{OwnedRoot, SurvivorsAbsent};
use std::time::Duration;

/// Bound for one attempt's survivors (a guardian finishing its own cleanup
/// gets half of it).
pub(crate) const SURVIVOR_TIMEOUT: Duration = Duration::from_secs(5);
/// Safe fault code when no launch identity was recorded.
pub(crate) const IDENTITY_UNRECORDED: &str = "cleanup_identity_unrecorded";
/// Safe fault code: the guardian verdict is absent, unreadable or malformed.
#[cfg(target_os = "macos")]
pub(crate) const VERDICT_MISSING: &str = "guardian_verdict_missing";
/// Safe fault code: the guardian recorded `FAULT`.
#[cfg(target_os = "macos")]
pub(crate) const VERDICT_FAULT: &str = "guardian_verdict_fault";
/// Safe fault code: the verdict names another session nonce or worker.
#[cfg(target_os = "macos")]
pub(crate) const VERDICT_MISMATCH: &str = "guardian_verdict_mismatch";

/// What one recovery pass established.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecoveryReport {
    /// Attempts whose cleanup is now confirmed (their holds are released).
    pub(crate) confirmed: usize,
    /// Attempts left with a cleanup fault (their holds stay).
    pub(crate) faulted: usize,
}

/// Reconcile every earlier attempt with unconfirmed cleanup (blocking).
/// `root` is the engine data root holding the attempt folders.
pub(crate) fn reconcile(store: &Store, root: &OwnedRoot) -> Result<RecoveryReport, CoreError> {
    let mut report = RecoveryReport::default();
    for candidate in store.recovery_candidates()? {
        let outcome = match &candidate.identity {
            None => CleanupOutcome::Fault {
                reason: IDENTITY_UNRECORDED.into(),
            },
            Some(identity) => {
                match dissect3d_platform::reconcile_survivors(identity, SURVIVOR_TIMEOUT) {
                    Ok(absent) => restart_outcome(root, &candidate.attempt, absent),
                    Err(fault) => fault.into(),
                }
            }
        };
        let confirmed = matches!(outcome, CleanupOutcome::Confirmed(_));
        store.record_attempt_cleanup(CleanupReport {
            attempt: candidate.attempt,
            outcome,
        })?;
        if confirmed {
            report.confirmed += 1;
        } else {
            report.faulted += 1;
        }
    }
    Ok(report)
}

/// Where tested owner-death containment exists (Windows Job Object, Linux
/// guardian lifeline), no recorded member alive confirms cleanup.
#[cfg(not(target_os = "macos"))]
fn restart_outcome(
    _root: &OwnedRoot,
    _attempt: &AttemptRef,
    absent: SurvivorsAbsent,
) -> CleanupOutcome {
    CleanupOutcome::Confirmed(CleanupEvidence::after_restart(absent))
}

/// macOS: only the guardian's durable `CLEAN` verdict for this attempt
/// confirms cleanup; every other result keeps the holds as a fault.
#[cfg(target_os = "macos")]
fn restart_outcome(
    root: &OwnedRoot,
    attempt: &AttemptRef,
    absent: SurvivorsAbsent,
) -> CleanupOutcome {
    use dissect3d_platform::VerdictRejection;
    let fault = |reason: &str| CleanupOutcome::Fault {
        reason: reason.into(),
    };
    let Ok(folder) = crate::execution::attempt_files::attempt_folder(&attempt.attempt_id) else {
        return fault(VERDICT_MISSING);
    };
    match dissect3d_platform::confirm_guardian_verdict(absent, root, &folder) {
        Ok(verdict) => CleanupOutcome::Confirmed(CleanupEvidence::guardian_clean_verdict(verdict)),
        Err(VerdictRejection::Missing) => fault(VERDICT_MISSING),
        Err(VerdictRejection::Fault) => fault(VERDICT_FAULT),
        Err(VerdictRejection::Mismatch) => fault(VERDICT_MISMATCH),
    }
}
