//! One supervised future per dispatch. Registration keeps the independent
//! stop sender live even during preparation, before this future exists.

use super::loaded::Reservation;
use super::reclamation;
use super::shutdown::ShutdownClock;
use super::supervisor::{LaunchLedger, Supervision, WorkerLauncher, WorkerSupervisor};
use super::types::{AttemptExit, AttemptPlan, StopIntent};
use crate::cleanup_proof::NeverLaunched;
use crate::domain::{attempt_observation::ObservationUpdate, resources::DeviceSample};
use crate::resources::ResourceMonitor;
use crate::store::{
    cleanup::CleanupEvidence,
    execution::{AttemptTiming, DispatchRecord},
    finalize::AttemptCleanup,
};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::sync::watch;

pub(crate) type StopHandle = watch::Sender<StopIntent>;

pub(crate) struct LaunchRequest<'a, L, K> {
    pub(crate) record: &'a DispatchRecord,
    pub(crate) plan: AttemptPlan,
    pub(crate) launcher: L,
    pub(crate) ledger: Arc<K>,
    pub(crate) stop: watch::Receiver<StopIntent>,
    pub(crate) observations: &'a watch::Sender<Option<ObservationUpdate>>,
    pub(crate) supervision: Supervision<'a>,
}

/// Monitoring consumes the single supervisor future created for this dispatch.
pub(crate) struct Running<F>(F);

pub(crate) struct Reclamation<'a> {
    pub(crate) resources: &'a Arc<ResourceMonitor>,
    pub(crate) reservation: &'a Reservation,
    pub(crate) occupied: Option<&'a DeviceSample>,
    pub(crate) clock: &'a ShutdownClock,
    pub(crate) timing: &'a AttemptTiming,
}

/// Borrow the original proof. Only Store can decide to release the hold.
pub(crate) enum CleanupConfirmation<'a> {
    Confirmed(&'a CleanupEvidence),
    NeverLaunched(&'a NeverLaunched),
    Fault(&'static str),
}

/// The controller owns dispatch and settlement. The backend owns one attempt.
pub(crate) trait ExecutionBackend {
    fn launch<'a, L: WorkerLauncher, K: LaunchLedger>(
        &self,
        request: LaunchRequest<'a, L, K>,
    ) -> Running<impl Future<Output = AttemptExit> + Send + 'a>;

    fn monitor(
        &self,
        run: Running<impl Future<Output = AttemptExit> + Send>,
    ) -> impl Future<Output = AttemptExit> + Send;

    fn cancel(&self, handle: &StopHandle, intent: StopIntent);

    fn cleanup<'a>(&self, exit: &'a AttemptExit) -> CleanupConfirmation<'a>;

    fn health(
        &self,
        input: Reclamation<'_>,
        exit: AttemptExit,
    ) -> impl Future<Output = (AttemptExit, Option<CleanupEvidence>)> + Send;
}

pub(crate) struct ManagedPython;

impl ExecutionBackend for ManagedPython {
    fn launch<'a, L: WorkerLauncher, K: LaunchLedger>(
        &self,
        request: LaunchRequest<'a, L, K>,
    ) -> Running<impl Future<Output = AttemptExit> + Send + 'a> {
        #[cfg(feature = "test-support")]
        super::boundary_probe::event("launch");
        Running(WorkerSupervisor::run_until(
            request.record,
            request.plan,
            request.launcher,
            request.ledger,
            request.stop,
            request.observations,
            request.supervision,
        ))
    }

    async fn monitor(&self, run: Running<impl Future<Output = AttemptExit> + Send>) -> AttemptExit {
        #[cfg(feature = "test-support")]
        super::boundary_probe::event("monitor");
        let exit = run.0.await;
        #[cfg(feature = "test-support")]
        if matches!(
            &exit,
            AttemptExit::Ended {
                end: super::types::AttemptEnd::Stopped(StopIntent::UserCancel),
                ..
            }
        ) {
            super::boundary_probe::event("user_stop_observed");
        }
        exit
    }

    fn cancel(&self, handle: &StopHandle, intent: StopIntent) {
        #[cfg(feature = "test-support")]
        super::boundary_probe::event("cancel");

        // A later shutdown must not overwrite an earlier cancellation, or vice versa.
        handle.send_if_modified(|current| {
            if *current != StopIntent::Continue || intent == StopIntent::Continue {
                return false;
            }
            *current = intent;
            true
        });
    }

    fn cleanup<'a>(&self, exit: &'a AttemptExit) -> CleanupConfirmation<'a> {
        #[cfg(feature = "test-support")]
        super::boundary_probe::event("cleanup");
        match exit {
            AttemptExit::Candidate { cleanup, .. }
            | AttemptExit::Ended {
                cleanup: AttemptCleanup::Confirmed(cleanup),
                ..
            } => CleanupConfirmation::Confirmed(cleanup),
            AttemptExit::Ended {
                cleanup: AttemptCleanup::NeverLaunched(proof),
                ..
            } => CleanupConfirmation::NeverLaunched(proof),
            AttemptExit::Ended {
                cleanup: AttemptCleanup::Fault(reason),
                ..
            } => CleanupConfirmation::Fault(reason),
        }
    }

    async fn health(
        &self,
        input: Reclamation<'_>,
        exit: AttemptExit,
    ) -> (AttemptExit, Option<CleanupEvidence>) {
        #[cfg(feature = "test-support")]
        super::boundary_probe::event("health");
        let Reclamation {
            resources,
            reservation,
            occupied,
            clock,
            timing,
        } = input;
        let result = if let Some(grant) = &reservation.allocation {
            reclamation::gate_evidenced_cleanup(resources, grant, occupied, clock, timing, exit)
                .await
        } else {
            let bound = Duration::from_millis(resources.policy().reclamation_timeout_ms);
            (
                reclamation::gate_cleanup(resources, reservation, clock.cap(bound), exit).await,
                None,
            )
        };
        reclamation::mark_device_fault(resources, reservation, &result.0);
        result
    }
}

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;
