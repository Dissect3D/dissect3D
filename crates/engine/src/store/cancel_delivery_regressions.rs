use super::{
    Behavior, Faults, Fixture, OnExecute, Shared, Source, accept, authorize, controller, facts,
    phase, result_rows, terminal_within, until,
};
use crate::execution::control::{ControlStore, cancel};
use crate::{AuthContext, CoreError};
use dissect3d_api::{ExecutionJobSnapshot, JobId};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use tokio::sync::oneshot;

struct CancelReplyGate {
    shared: Arc<Shared>,
    committed: Mutex<Option<oneshot::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl ControlStore for CancelReplyGate {
    fn cancel(&self, auth: AuthContext, job: JobId) -> Result<&'static str, CoreError> {
        let effect = self.shared.cancel(auth, job)?;
        self.committed
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .send(())
            .unwrap();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(15))
            .unwrap();
        Ok(effect)
    }

    fn snapshot(&self, auth: AuthContext, job: JobId) -> Result<ExecutionJobSnapshot, CoreError> {
        self.shared.snapshot(auth, job)
    }

    fn committed_snapshot(
        &self,
        auth: AuthContext,
        job: JobId,
    ) -> Result<ExecutionJobSnapshot, CoreError> {
        self.shared.committed_snapshot(auth, job)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_cancellation_reaches_worker_after_caller_drops() {
    let shared = Shared::new(Fixture::new(), Faults::default());
    let source = Arc::new(Source::new(
        &shared,
        Behavior {
            on_execute: OnExecute::Hang,
            ..Behavior::default()
        },
    ));
    let (job, input) = accept(&shared.f, "ctl-cancel-caller-drop");
    source.input(&job, input);
    let auth = authorize(&shared.f);
    let handle = Arc::new(controller(&shared, &source, 1));
    until("executing", || phase(&shared.f, &job) == "executing").await;

    let (committed, committed_rx) = oneshot::channel();
    let (release, release_rx) = mpsc::sync_channel(1);
    let store = Arc::new(CancelReplyGate {
        shared: Arc::clone(&shared),
        committed: Mutex::new(Some(committed)),
        release: Mutex::new(release_rx),
    });
    let caller_handle = Arc::clone(&handle);
    let caller_job = job.clone();
    let caller = tokio::spawn(async move { cancel(store, caller_handle, auth, caller_job).await });
    tokio::time::timeout(Duration::from_secs(15), committed_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(facts(&shared.f, &job).0, "cancel_requested");
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();

    let (state, _, held, attempts) = terminal_within(&shared.f, &job, Duration::from_secs(5)).await;
    assert_eq!((state.as_str(), held, attempts), ("canceled", 0, 1));
    assert_eq!(result_rows(&shared.f, &job), 0);
    let workers = source.workers.lock().unwrap();
    assert_eq!(workers[0].cancel_reasons(), ["user_cancel"]);
}
