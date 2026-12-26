//! The router can stop waiting for a durable commit before the actor replies.

use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use hyper::service::Service;
use hyper_util::service::TowerToHyperService;
use tokio::sync::mpsc;

const BOUNDARY_WAIT: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_submission_wakes_execution_after_the_request_is_dropped() {
    check_wake_after_drop(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linked_retry_wakes_execution_after_the_request_is_dropped() {
    check_wake_after_drop(true).await;
}

async fn check_wake_after_drop(retry: bool) {
    let prepared = Prepared::new();
    let root = Arc::new(OwnedRoot::open(&prepared.path, RootPurpose::EngineData).unwrap());
    let store = prepared.store.clone();
    let hooks = Arc::new(crate::submission::test_support::Hooks::default());
    crate::submission::test_support::register(root.path(), &hooks);
    let mut fixture = load(&root).unwrap();
    let catalog = Arc::new(std::mem::replace(
        &mut fixture.catalog,
        crate::support::Catalog::empty(),
    ));
    let readiness = fixture.readiness.clone();
    let mut handle = start(ExecutionDependencies {
        store: store.clone(),
        root: root.clone(),
        source: Arc::new(FixtureAttempts::new(fixture, root.clone())),
        limits: ExecutionLimits::CONTROLLED,
    });
    // Park dispatch so a startup turn cannot consume the retry source.
    handle
        .shutdown(std::time::Instant::now() + BOUNDARY_WAIT)
        .await;
    // Observe the normal wake edge independently of the scheduler.
    let (send_wake, mut wakes) = mpsc::channel(1);
    let startup_wake = std::mem::replace(&mut handle.wake, send_wake);
    let server = HttpServer::bind_with_execution(
        &root,
        store.clone(),
        CorePolicy::default(),
        catalog,
        readiness,
        Arc::new(handle),
    )
    .await
    .unwrap();
    let endpoint = server.endpoint().to_string();
    let router = TowerToHyperService::new(server.test_router());
    let (inputs, jobs) = server.test_recovery_states();
    let (ca_der, ca_sha256) = server.trust_anchor();
    let (client_id, secret) = &prepared.clients[0];
    let client = Client::new(
        ConnectionMaterial::new(
            server.base_url(),
            prepared.identity.installation_id.clone(),
            prepared.identity.instance_id.clone(),
            client_id.clone(),
            ca_der.to_vec(),
            *ca_sha256,
            SecretToken::new(secret.to_vec()).unwrap(),
        ),
        ClientLimits::default(),
    )
    .unwrap();
    let (stop, shutdown) = oneshot::channel();
    let serving = tokio::spawn(server.run(shutdown));
    tokio::time::timeout(BOUNDARY_WAIT, async {
        while !inputs.is_reconciled() || !jobs.is_reconciled() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let (path, body) = if retry {
        let (source, _) = submit(&client, "wake-source", serde_json::json!({})).await;
        wakes.try_recv().unwrap();
        client.cancel_execution_job(&source.job_id).await.unwrap();
        (
            format!("/v1/jobs/{}/retry", source.job_id.as_str()),
            serde_json::json!({"api_version": API_VERSION, "required_features": []})
                .to_string()
                .into_bytes(),
        )
    } else {
        let input = upload(&client).await;
        let request = request(&input, serde_json::json!({}));
        (
            "/v1/jobs".into(),
            encode_execution_request(&request).unwrap(),
        )
    };
    let make_request = || {
        Request::post(&path)
            .header("Host", &endpoint)
            .header(
                "Authorization",
                format!("Bearer {}.{}", client_id.as_str(), "21".repeat(32)),
            )
            .header("Content-Type", "application/json")
            .header(JOB_CONTRACT_HEADER, JOB_CONTRACT)
            .header("Idempotency-Key", "without-a-waiting-client")
            .body(Body::from(body.clone()))
            .unwrap()
    };
    let (committed, reply) = hooks.pause_transaction(true);
    let at_commit = tokio::task::spawn_blocking(move || committed.recv_timeout(BOUNDARY_WAIT));
    let mut request = Box::pin(router.call(make_request()));
    tokio::select! {
        entered = at_commit => assert_eq!(entered.unwrap(), Ok(()), "Store did not reach its committed reply boundary"),
        response = &mut request => panic!("response preceded Store commit: {}", response.unwrap().status()),
    }
    assert!(matches!(
        wakes.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(request);
    reply.send(()).unwrap();
    let jobs = client.execution_jobs(JobsQuery::default()).await.unwrap();
    assert_eq!(jobs.items.len(), if retry { 2 } else { 1 });
    let wake = tokio::time::timeout(BOUNDARY_WAIT, wakes.recv()).await;

    if wake.is_ok() {
        let replay = router.call(make_request()).await.unwrap();
        assert_eq!(replay.status(), StatusCode::OK);
        let body = axum::body::to_bytes(replay.into_body(), 65_536)
            .await
            .unwrap();
        let receipt: ExecutionAcceptance = serde_json::from_slice(&body).unwrap();
        assert!(receipt.replayed);
        let accepted = jobs
            .items
            .iter()
            .max_by_key(|job| job.acceptance_sequence)
            .unwrap();
        assert_eq!(receipt.job_id, accepted.job_id);
        assert_eq!(wakes.try_recv(), Ok(()));
        assert_eq!(
            client
                .execution_jobs(JobsQuery::default())
                .await
                .unwrap()
                .items
                .len(),
            jobs.items.len()
        );
    }
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    drop(startup_wake);
    assert!(
        matches!(wake, Ok(Some(()))),
        "durable acceptance lost its wake when the handler was dropped: {wake:?}"
    );
}
