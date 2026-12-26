//! Restart reconciliation of earlier workers runs once at startup,
//! after the Store marked formerly running work `interrupted` and before the
//! controller dispatches. For each earlier attempt whose cleanup is not
//! confirmed:
//! - a recorded launch identity is reconciled natively: no recorded member
//!   alive is `owner_death_containment`; a member found alive is ended by its
//!   verified identity (`restart_survivor_terminated`);
//! - on macOS, owner-death subtree containment remains unverified. Cleanup is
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
//!
//! Accelerator grants backed by evidence also require a fresh sample for
//! the physical GPU or unified slot. After native confirmation, reconciliation
//! returns the hold for the engine to probe again. The Store releases it only
//! with a qualifying sample. A native fault or missing identity is recorded
//! without probing. Keyset pagination prevents persistent faults from hiding
//! later attempts.
pub(crate) use super::holds::{HoldTarget, UnresolvedHold};
use super::loaded::LoadedProfile;
use crate::store::cleanup::{CleanupEvidence, CleanupOutcome, CleanupReport};
use crate::store::recovery::RecoveryCandidate;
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

/// What reconciliation established, and the accelerator holds whose native
/// verdict is established but whose memory evidence is still needed.
#[derive(Debug, Default)]
pub(crate) struct Recovered {
    pub(crate) report: RecoveryReport,
    pub(crate) holds: Vec<UnresolvedHold>,
    /// Grants that remain held without a native verdict. They are observable
    /// as unconfirmed but cannot enter the memory reclamation queue.
    pub(crate) faulted_jobs: Vec<FaultedJobHold>,
    pub(crate) standalone: Vec<crate::store::allocations::AllocationRecovery>,
}

#[derive(Debug)]
pub(crate) struct FaultedJobHold {
    pub(crate) attempt_id: String,
    pub(crate) profile: LoadedProfile,
    pub(crate) grant: crate::store::allocations::AllocationGrant,
}

/// Reconcile every earlier attempt with unconfirmed cleanup (blocking).
/// `root` is the engine data root holding the attempt folders.
#[cfg(test)]
pub(crate) fn reconcile(store: &Store, root: &OwnedRoot) -> Result<RecoveryReport, CoreError> {
    reconcile_all(store, root).map(|recovered| recovered.report)
}

/// Reconcile prior attempts and standalone idle grants. Return unresolved
/// accelerator holds alongside the cleanup report for later probing.
pub(crate) fn reconcile_all(store: &Store, root: &OwnedRoot) -> Result<Recovered, CoreError> {
    let mut recovered = Recovered::default();
    let mut cursor = None;
    loop {
        let page = store.recovery_candidates(cursor.take())?;
        let Some(last) = page.last() else {
            break;
        };
        cursor = Some(last.cursor.clone());
        for candidate in page {
            reconcile_one(store, root, candidate, &mut recovered)?;
        }
    }
    // Standalone idle grants have no attempt: page the allocation ledger.
    {
        use crate::store::allocations::RECOVERY_PAGE;
        let mut after = None;
        loop {
            let page = store.allocation_recovery_page(after.take(), RECOVERY_PAGE)?;
            let Some(last) = page.last() else {
                break;
            };
            after = Some(last.allocation_id.clone());
            for row in page {
                if row.origin == "standalone" {
                    reconcile_standalone(store, root, row, &mut recovered)?;
                }
            }
        }
    }
    Ok(recovered)
}

/// Check whether the recorded tree of a standalone grant has exited, using
/// the same native evidence as restart reconciliation. On
/// macOS only the guardian verdict in the grant's owned folder confirms; no
/// owned root there fails closed.
pub(crate) fn exited_tree_outcome(
    root: Option<&OwnedRoot>,
    row: &crate::store::allocations::AllocationRecovery,
    identity: &dissect3d_platform::WorkerIdentity,
    timeout: Duration,
) -> CleanupOutcome {
    match dissect3d_platform::reconcile_survivors(identity, timeout) {
        Ok(absent) => match root {
            Some(root) => {
                let folder = match row
                    .profile_ref
                    .as_deref()
                    .and_then(|p| p.strip_prefix("accounting:"))
                {
                    Some(attempt) => super::attempt_files::attempt_folder(attempt).ok(),
                    None => Some(row.locator.clone()),
                };
                restart_outcome(root, folder, absent)
            }
            #[cfg(target_os = "macos")]
            None => CleanupOutcome::Fault {
                reason: VERDICT_MISSING.into(),
            },
            #[cfg(not(target_os = "macos"))]
            None => CleanupOutcome::Confirmed(CleanupEvidence::after_restart(absent)),
        },
        Err(fault) => fault.into(),
    }
}

/// Reconcile a standalone idle grant from an earlier instance using the same
/// native rules as an attempt, with the grant's own launch binding and folder.
fn reconcile_standalone(
    store: &Store,
    root: &OwnedRoot,
    row: crate::store::allocations::AllocationRecovery,
    recovered: &mut Recovered,
) -> Result<(), CoreError> {
    use crate::store::allocations::IdleRelease;
    let grant = row.grant.clone();
    let outcome = match &row.launch_identity {
        // Crash before the launch binding: no evidence can be established.
        None => CleanupOutcome::Fault {
            reason: IDENTITY_UNRECORDED.into(),
        },
        Some(identity) => exited_tree_outcome(Some(root), &row, identity, SURVIVOR_TIMEOUT),
    };
    match outcome {
        CleanupOutcome::Confirmed(evidence) => {
            // After restart this allocation is no longer a live idle worker.
            // A fresh unload must leave it with autonomous recovery, even
            // when no unload receipt existed before the crash.
            if row.state == "held" {
                store.release_idle_allocation(
                    row.allocation_id.clone(),
                    IdleRelease::Fault("cleanup_unconfirmed".into()),
                )?;
            }
            recovered.holds.push(UnresolvedHold {
                target: HoldTarget::Standalone(row.allocation_id.clone()),
                evidence,
                grant,
                occupied_free: row.occupied_free,
                reason: row.reason.clone(),
                profile: None,
            });
        }
        CleanupOutcome::Fault { reason } => {
            // A repeated fault keeps the recorded one.
            if row.state != "fault" || row.reason.as_deref() != Some(reason.as_str()) {
                store.release_idle_allocation(
                    row.allocation_id.clone(),
                    IdleRelease::Fault(reason),
                )?;
            }
            recovered.report.faulted += 1;
        }
    }
    recovered.standalone.push(row);
    Ok(())
}

fn reconcile_one(
    store: &Store,
    root: &OwnedRoot,
    candidate: RecoveryCandidate,
    recovered: &mut Recovered,
) -> Result<(), CoreError> {
    let outcome = match &candidate.identity {
        None => CleanupOutcome::Fault {
            reason: IDENTITY_UNRECORDED.into(),
        },
        Some(identity) => match dissect3d_platform::reconcile_survivors(identity, SURVIVOR_TIMEOUT)
        {
            Ok(absent) => restart_outcome(
                root,
                super::attempt_files::attempt_folder(&candidate.attempt.attempt_id).ok(),
                absent,
            ),
            Err(fault) => fault.into(),
        },
    };
    // An evidenced grant requires a device observation after native cleanup.
    // Discrete grants also have to satisfy the memory threshold.
    if let (CleanupOutcome::Confirmed(evidence), Some(held)) = (&outcome, &candidate.grant) {
        recovered.holds.push(UnresolvedHold {
            target: HoldTarget::Job(candidate.attempt.clone()),
            evidence: evidence.clone(),
            grant: held.grant.clone(),
            occupied_free: held.occupied_free,
            reason: held.reason.clone(),
            profile: LoadedProfile::of_resolution(&held.resolved_json),
        });
        return Ok(());
    }
    let confirmed = matches!(outcome, CleanupOutcome::Confirmed(_));
    let faulted_job = candidate.grant.and_then(|held| {
        Some(FaultedJobHold {
            attempt_id: candidate.attempt.attempt_id.clone(),
            profile: LoadedProfile::of_resolution(&held.resolved_json)?,
            grant: held.grant,
        })
    });
    store.record_attempt_cleanup(CleanupReport {
        attempt: candidate.attempt,
        outcome,
    })?;
    if confirmed {
        recovered.report.confirmed += 1;
    } else {
        recovered.report.faulted += 1;
        recovered.faulted_jobs.extend(faulted_job);
    }
    Ok(())
}

/// Where tested owner-death containment exists (Windows Job Object, Linux
/// guardian lifeline), no recorded member alive confirms cleanup.
#[cfg(not(target_os = "macos"))]
fn restart_outcome(
    _root: &OwnedRoot,
    _folder: Option<dissect3d_platform::RelativePath>,
    absent: SurvivorsAbsent,
) -> CleanupOutcome {
    CleanupOutcome::Confirmed(CleanupEvidence::after_restart(absent))
}

/// macOS: only the guardian's durable `CLEAN` verdict for this attempt or
/// standalone grant, in its owned folder, confirms cleanup; every other
/// result keeps the holds as a fault.
#[cfg(target_os = "macos")]
fn restart_outcome(
    root: &OwnedRoot,
    folder: Option<dissect3d_platform::RelativePath>,
    absent: SurvivorsAbsent,
) -> CleanupOutcome {
    use dissect3d_platform::VerdictRejection;
    let fault = |reason: &str| CleanupOutcome::Fault {
        reason: reason.into(),
    };
    let Some(folder) = folder else {
        return fault(VERDICT_MISSING);
    };
    match dissect3d_platform::confirm_guardian_verdict(absent, root, &folder) {
        Ok(verdict) => CleanupOutcome::Confirmed(CleanupEvidence::guardian_clean_verdict(verdict)),
        Err(VerdictRejection::Missing) => fault(VERDICT_MISSING),
        Err(VerdictRejection::Fault) => fault(VERDICT_FAULT),
        Err(VerdictRejection::Mismatch) => fault(VERDICT_MISMATCH),
    }
}
