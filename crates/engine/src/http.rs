//! Authenticated HTTPS composition for the implemented core-service routes.
//!
//! This module owns the loopback listener, TLS acceptor, bounded HTTP/1 parser
//! and route composition. The store remains a separate serialized authority;
//! handlers only send typed operations to it.

mod access;
mod discovery;
mod framing;
mod inputs;
mod jobs;
mod operations;
mod publication_recovery;
mod results;
mod storage;

use crate::resources::ResourceMonitor;
#[cfg(feature = "test-support")]
use crate::submission_fixture::PreparedReadiness;
use crate::{AuthContext, CorePolicy, Store, StoreIdentity, support::Catalog, tls::TlsMaterial};
use axum::Router;
#[cfg(feature = "test-support")]
pub(crate) mod polling_conflict_fixture;
#[cfg(feature = "test-support")]
pub(crate) mod polling_fixture;
use dissect3d_api::{DiscoveryCapability, EngineInfo, EnginePhase, PlatformInfo};
use dissect3d_platform::{OwnedRoot, PlatformError};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

const MAX_CONNECTIONS: usize = 32;
const MAX_RESULT_READS: usize = 2;
const RESULT_ERROR_WRITE_GRACE: Duration = Duration::from_millis(100);
const MAX_HEADER_BYTES: usize = 16_384;
const MAX_HEADERS: usize = 32;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY_BYTES: usize = 65_536;
const BODY_TIMEOUT: Duration = Duration::from_secs(4);

/// Ready HTTPS listener and the public trust material carried by discovery.
pub struct HttpServer {
    listener: TcpListener,
    router: Router,
    tls: Arc<ServerConfig>,
    ca_der: Vec<u8>,
    ca_sha256: [u8; 32],
    endpoint: SocketAddr,
    request_timeout: Duration,
    recovery_state: Arc<crate::inputs::InputService>,
    job_recovery_state: Arc<crate::jobs::JobsService>,
    storage_lifecycle: Arc<crate::storage_lifecycle::StorageLifecycleService>,
    publication_recovery: Option<publication_recovery::PublicationRecovery>,
    preparation: Arc<crate::preparation::PreparationService>,
    release_check: Arc<crate::release_check::ReleaseChecker>,
    #[cfg(test)]
    result_read_slots: Arc<Semaphore>,
}

#[derive(Clone)]
struct ServiceState {
    #[cfg(test)]
    test_hooks: Arc<crate::submission::test_support::Hooks>,
    store: Arc<Store>,
    host: String,
    policy: CorePolicy,
    diagnostic_root: Arc<OwnedRoot>,
    diagnostic_permit: Arc<Semaphore>,
    result_read_slots: Arc<Semaphore>,
    inputs: Arc<crate::inputs::InputService>,
    catalog: Arc<Catalog>,
    /// Discovery facts from the host's observation source.
    observations: Arc<dyn crate::support::ObservationSource>,
    submissions: Arc<crate::submission::service::SubmissionService>,
    jobs: Arc<crate::jobs::JobsService>,
    /// Controller for negotiated execution routes when the host enables dispatch.
    execution: Option<Arc<crate::execution::controller::ExecutionHandle>>,
    /// Accelerator inventory served on `GET /v1/info`.
    resources: Arc<ResourceMonitor>,
    /// `models.unload`, present only where resource management is active.
    unload: Option<Arc<crate::execution::unload::UnloadService>>,
    /// Preparation admission and durable operation records.
    preparation: Arc<crate::preparation::PreparationService>,
    /// Explicit result and captured-input deletion service and recovery drain.
    storage_lifecycle: Arc<crate::storage_lifecycle::StorageLifecycleService>,
    /// Non-blocking release update status reader.
    release_check: Arc<crate::release_check::ReleaseChecker>,
    discovery_reads: Arc<Semaphore>,
}

/// Builds the preparation service from the composed store, catalog and
/// accelerator inventory.
pub(crate) type PreparationFactory = Box<
    dyn FnOnce(
            Arc<Store>,
            Arc<Catalog>,
            Arc<ResourceMonitor>,
        ) -> crate::preparation::PreparationService
        + Send,
>;

/// The host's first prepared profile and any additional Python adapter profiles.
#[cfg(feature = "test-support")]
type PreparedReadinessOption = Option<(PreparedReadiness, Vec<PreparedReadiness>)>;
/// A fixture profile's required device and optional required memory bytes.
#[cfg(feature = "test-support")]
pub(crate) type FixtureDevice = (String, Option<u64>);
#[cfg(not(feature = "test-support"))]
type PreparedReadinessOption = ();

/// Authenticated data placed on a request after the access gate succeeds.
#[derive(Clone)]
struct AuthorizedRequest {
    pub(crate) identity: StoreIdentity,
    pub(crate) context: AuthContext,
}

impl HttpServer {
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn test_router(&self) -> Router {
        self.router.clone()
    }

    #[cfg(all(test, feature = "test-support"))]
    pub(crate) fn test_recovery_states(
        &self,
    ) -> (
        Arc<crate::inputs::InputService>,
        Arc<crate::jobs::JobsService>,
    ) {
        (self.recovery_state.clone(), self.job_recovery_state.clone())
    }

    /// Bind exactly numeric IPv4 loopback and prepare installation TLS material.
    pub async fn bind(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
    ) -> Result<Self, HttpError> {
        Self::bind_with_catalog(root, store, policy, Arc::new(Catalog::empty())).await
    }

    pub(crate) async fn bind_with_catalog(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
    ) -> Result<Self, HttpError> {
        Self::bind_with_catalog_and_resources(
            root,
            store,
            policy,
            catalog,
            ResourceMonitor::disabled(),
        )
        .await
    }

    /// [`Self::bind_with_catalog`] serving an explicit accelerator inventory.
    pub(crate) async fn bind_with_catalog_and_resources(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
        resources: Arc<ResourceMonitor>,
    ) -> Result<Self, HttpError> {
        Self::bind_composed(
            root,
            store,
            policy,
            catalog,
            resources,
            Box::new(crate::preparation::PreparationService::live),
        )
        .await
    }

    /// The core host with an explicit preparation composition.
    pub(crate) async fn bind_composed(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
        resources: Arc<ResourceMonitor>,
        preparation: PreparationFactory,
    ) -> Result<Self, HttpError> {
        let preparation = Arc::new(preparation(
            store.clone(),
            catalog.clone(),
            resources.clone(),
        ));
        Self::bind_catalog_execution(root, store, policy, catalog, resources, preparation, None)
            .await
    }

    pub(crate) async fn bind_catalog_execution(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
        resources: Arc<ResourceMonitor>,
        preparation: Arc<crate::preparation::PreparationService>,
        execution: Option<Arc<crate::execution::controller::ExecutionHandle>>,
    ) -> Result<Self, HttpError> {
        #[cfg(feature = "test-support")]
        return Self::bind_inner(
            root,
            store,
            policy,
            catalog,
            None,
            execution,
            resources,
            None,
            preparation,
        )
        .await;
        #[cfg(not(feature = "test-support"))]
        Self::bind_inner(
            root,
            store,
            policy,
            catalog,
            (),
            execution,
            resources,
            preparation,
        )
        .await
    }

    #[cfg(feature = "test-support")]
    pub(crate) async fn bind_with_prepared_catalog(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
        readiness: PreparedReadiness,
    ) -> Result<Self, HttpError> {
        let resources = ResourceMonitor::disabled();
        let preparation = Arc::new(crate::preparation::PreparationService::live(
            store.clone(),
            catalog.clone(),
            resources.clone(),
        ));
        Self::bind_inner(
            root,
            store,
            policy,
            catalog,
            Some((readiness, Vec::new())),
            None,
            resources,
            None,
            preparation,
        )
        .await
    }

    /// The explicit execution host: prepared admission plus the controller,
    /// without a device probe (in-process route tests).
    #[cfg(all(test, feature = "test-support"))]
    pub(crate) async fn bind_with_execution(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
        readiness: PreparedReadiness,
        execution: Arc<crate::execution::controller::ExecutionHandle>,
    ) -> Result<Self, HttpError> {
        Self::bind_with_execution_and_resources(
            root,
            store,
            policy,
            catalog,
            readiness,
            Vec::new(),
            execution,
            ResourceMonitor::disabled(),
            None,
        )
        .await
    }

    /// Bind the execution host with its prepared profiles, dispatch controller
    /// and accelerator inventory. `device` specifies the accelerator and
    /// optional memory budget required by the fixture.
    #[cfg(feature = "test-support")]
    #[expect(
        clippy::too_many_arguments,
        reason = "one composition entry for the explicit execution host"
    )]
    pub(crate) async fn bind_with_execution_and_resources(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
        readiness: PreparedReadiness,
        python: Vec<PreparedReadiness>,
        execution: Arc<crate::execution::controller::ExecutionHandle>,
        resources: Arc<ResourceMonitor>,
        device: Option<FixtureDevice>,
    ) -> Result<Self, HttpError> {
        let preparation = Arc::new(crate::preparation::PreparationService::live(
            store.clone(),
            catalog.clone(),
            resources.clone(),
        ));
        Self::bind_inner(
            root,
            store,
            policy,
            catalog,
            Some((readiness, python)),
            Some(execution),
            resources,
            device,
            preparation,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the single composition point of every host variant"
    )]
    async fn bind_inner(
        root: &OwnedRoot,
        store: Arc<Store>,
        policy: CorePolicy,
        catalog: Arc<Catalog>,
        #[cfg(feature = "test-support")] prepared_readiness: PreparedReadinessOption,
        #[cfg(not(feature = "test-support"))] _prepared_readiness: PreparedReadinessOption,
        execution: Option<Arc<crate::execution::controller::ExecutionHandle>>,
        resources: Arc<ResourceMonitor>,
        #[cfg(feature = "test-support")] device: Option<FixtureDevice>,
        preparation: Arc<crate::preparation::PreparationService>,
    ) -> Result<Self, HttpError> {
        let tls = TlsMaterial::load_or_create(root).map_err(|_| HttpError::Tls)?;
        let request_timeout = Duration::from_millis(u64::from(policy.request_timeout_ms));
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .map_err(|_| HttpError::Bind)?;
        let endpoint = listener.local_addr().map_err(|_| HttpError::Bind)?;
        let host = format!("127.0.0.1:{}", endpoint.port());
        let diagnostic_root =
            OwnedRoot::open(root.path(), dissect3d_platform::RootPurpose::EngineData)
                .map_err(|_| HttpError::Store)?;
        let diagnostic_root = Arc::new(diagnostic_root);
        let inputs = Arc::new(crate::inputs::InputService::new(
            store.clone(),
            diagnostic_root.clone(),
        ));
        #[cfg(feature = "test-support")]
        let prepared: crate::submission::admission::PreparedAdmissionSet = prepared_readiness
            .iter()
            .flat_map(|(first, more)| std::iter::once(first).chain(more))
            .map(crate::submission::admission::PreparedAdmission::from_verified_fixture)
            .collect();
        #[cfg(not(feature = "test-support"))]
        let prepared = Default::default();
        let managed_observations = || -> Arc<dyn crate::support::ObservationSource> {
            let base = preparation.observations(Arc::new(crate::support::PhaseTwoFacts));
            match &execution {
                Some(handle) => Arc::new(crate::execution::production_source::ProductionFacts {
                    base,
                    catalog: catalog.clone(),
                    loaded: handle.loaded(),
                    resources: resources.clone(),
                }),
                None => base,
            }
        };
        #[cfg(feature = "test-support")]
        let observations = match (&execution, &prepared_readiness) {
            (Some(handle), Some((readiness, python))) => preparation.observations(Arc::new(
                crate::execution_fixture::observations::host_facts(
                    readiness,
                    python,
                    handle.loaded(),
                    device.map(|(device_id, required_vram_bytes)| {
                        crate::support::live_facts::DeviceRequirement {
                            resources: resources.clone(),
                            device_id,
                            required_vram_bytes,
                        }
                    }),
                ),
            )),
            _ => managed_observations(),
        };
        #[cfg(not(feature = "test-support"))]
        let observations = managed_observations();
        let jobs = Arc::new(crate::jobs::JobsService::new(
            store.clone(),
            diagnostic_root.clone(),
        ));
        let submissions = Arc::new(
            crate::submission::service::SubmissionService::with_prepared_set(
                store.clone(),
                diagnostic_root.clone(),
                catalog.clone(),
                prepared,
                inputs.clone(),
                jobs.clone(),
                execution.as_ref().map(|handle| handle.wake.clone()),
            )
            .with_preparation_gate(preparation.clone()),
        );
        // Resource management is active only on the explicit execution host.
        #[cfg(feature = "test-support")]
        let unload = execution
            .as_ref()
            .filter(|_| prepared_readiness.is_some())
            .map(|handle| {
                Arc::new(
                    crate::execution::unload::UnloadService::new(
                        store.clone(),
                        catalog.clone(),
                        handle.loaded(),
                        resources.clone(),
                        {
                            let wake = handle.wake.clone();
                            Box::new(move || {
                                let _ = wake.try_send(());
                            })
                        },
                    )
                    .with_recovery(
                        handle.hold_queue(),
                        handle.shutdown_clock(),
                        diagnostic_root.clone(),
                    ),
                )
            });
        #[cfg(not(feature = "test-support"))]
        let unload = None;
        let storage_lifecycle = Arc::new(crate::storage_lifecycle::StorageLifecycleService::new(
            store.clone(),
            diagnostic_root.clone(),
        ));
        let publication_recovery =
            publication_recovery::PublicationRecovery::new(store.clone(), diagnostic_root.clone());
        let release_check = crate::release_check::ReleaseChecker::new(
            diagnostic_root.clone(),
            crate::release_check::ReleaseCheckConfig::production(),
        );
        let state = Arc::new(ServiceState {
            #[cfg(test)]
            test_hooks: crate::submission::test_support::for_root(root.path()),
            store,
            host,
            policy,
            diagnostic_root,
            diagnostic_permit: Arc::new(Semaphore::new(1)),
            result_read_slots: Arc::new(Semaphore::new(MAX_RESULT_READS)),
            inputs,
            catalog,
            observations,
            submissions,
            jobs,
            execution,
            resources,
            unload,
            preparation,
            storage_lifecycle: storage_lifecycle.clone(),
            release_check: release_check.clone(),
            discovery_reads: Arc::new(Semaphore::new(8)),
        });
        let recovery_state = state.inputs.clone();
        let job_recovery_state = state.jobs.clone();
        #[cfg(test)]
        let result_read_slots = state.result_read_slots.clone();
        let preparation = state.preparation.clone();
        let router = access::router(state);
        Ok(Self {
            listener,
            router,
            tls: tls.server,
            ca_der: tls.ca_der,
            ca_sha256: tls.ca_sha256,
            endpoint,
            request_timeout,
            recovery_state,
            job_recovery_state,
            storage_lifecycle,
            publication_recovery: Some(publication_recovery),
            preparation,
            release_check,
            #[cfg(test)]
            result_read_slots,
        })
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn with_polling_fixture(
        mut self,
        fixture: Option<Arc<polling_fixture::PollingFixture>>,
    ) -> Self {
        if let Some(fixture) = fixture {
            self.router = self.router.layer(axum::Extension(fixture));
        }
        self
    }

    /// Attach the polling comparison fixture.
    #[cfg(feature = "test-support")]
    pub(crate) fn with_polling_conflict_fixture(
        mut self,
        fixture: Option<Arc<polling_conflict_fixture::PollingConflictFixture>>,
    ) -> Self {
        if let Some(fixture) = fixture {
            self.router = self.router.layer(axum::Extension(fixture));
        }
        self
    }

    /// Attach the native witness receipt gate for committed submissions.
    #[cfg(feature = "test-support")]
    pub(crate) fn with_receipt_gate(
        mut self,
        gate: Option<Arc<crate::execution::polling_receipt_fixture::ReceiptGate>>,
    ) -> Self {
        if let Some(gate) = gate {
            self.router = self.router.layer(axum::Extension(gate));
        }
        self
    }

    pub fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.endpoint.port())
    }

    pub fn trust_anchor(&self) -> (&[u8], &[u8; 32]) {
        (&self.ca_der, &self.ca_sha256)
    }

    /// Serve bounded connections until the owner requests shutdown.
    pub async fn run(self, shutdown: oneshot::Receiver<()>) -> Result<(), HttpError> {
        let (deadline_tx, deadline_rx) = oneshot::channel();
        tokio::spawn(async move {
            if shutdown.await.is_ok() {
                let _ = deadline_tx.send(Instant::now() + Duration::from_secs(5));
            }
        });
        self.run_with_ready(deadline_rx, None).await
    }

    /// Start accepting HTTPS requests, signal readiness, then serve until stop.
    pub async fn run_with_ready(
        self,
        mut shutdown: oneshot::Receiver<Instant>,
        ready: Option<oneshot::Sender<()>>,
    ) -> Result<(), HttpError> {
        let mut recovery_tasks = JoinSet::new();
        let (recovery_stop, recovery_shutdown) = oneshot::channel();
        recovery_tasks.spawn(async move {
            crate::inputs::recovery::run(self.recovery_state, recovery_shutdown).await;
            Ok(())
        });
        let (job_recovery_stop, job_recovery_shutdown) = oneshot::channel();
        recovery_tasks.spawn(async move {
            self.job_recovery_state
                .run_recovery(job_recovery_shutdown)
                .await;
            Ok(())
        });
        let (storage_recovery_stop, storage_recovery_shutdown) = oneshot::channel::<Instant>();
        let storage_lifecycle = self.storage_lifecycle.clone();
        recovery_tasks.spawn(async move {
            storage_lifecycle
                .run_recovery(storage_recovery_shutdown)
                .await;
            Ok(())
        });
        let (publication_stop, publication_shutdown) = watch::channel(None);
        if let Some(recovery) = self.publication_recovery {
            recovery_tasks.spawn(recovery.run(publication_shutdown));
        }
        let (release_stop, release_shutdown) = oneshot::channel::<()>();
        let release_task =
            tokio::spawn(self.release_check.clone().run_background(release_shutdown));
        let acceptor = TlsAcceptor::from(self.tls);
        let request_timeout = self.request_timeout;
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut connections = JoinSet::new();
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
        let (drain_deadline, mut result) = loop {
            while connections.try_join_next().is_some() {}
            let accepted = tokio::select! {
                deadline = &mut shutdown => {
                    break (deadline.unwrap_or_else(|_| Instant::now()), Ok(()));
                }
                _ = recovery_tasks.join_next() => break (Instant::now(), Err(HttpError::Store)),
                accepted = self.listener.accept() => match accepted {
                    Ok(connection) => connection,
                    Err(_) => break (Instant::now(), Err(HttpError::Accept)),
                },
            };
            let (stream, peer) = accepted;
            let request_deadline = Instant::now() + request_timeout;
            // Binding to 127.0.0.1 is the primary boundary; reject any socket
            // peer that the OS reports outside that numeric loopback address.
            if peer.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
                continue;
            }
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let acceptor = acceptor.clone();
            let router = self.router.clone();
            connections.spawn(async move {
                let _permit = permit;
                let (upload_signal_tx, mut upload_signal_rx) = oneshot::channel();
                let signal = UploadDeadlineSignal(Arc::new(Mutex::new(Some(upload_signal_tx))));
                let deadline = RequestDeadline {
                    at: request_deadline,
                    result_read: Arc::new(AtomicBool::new(false)),
                };
                let router = router
                    .layer(axum::Extension(signal))
                    .layer(axum::Extension(deadline.clone()));
                let serving = serve_connection(stream, acceptor, router);
                tokio::pin!(serving);
                tokio::select! {
                    _ = tokio::time::sleep_until(request_deadline.into()) => {
                        if deadline.result_read.load(Ordering::Acquire) {
                            // Let the handler write its unavailable response. The
                            // original deadline still ends every result read.
                            let _ = tokio::time::timeout(RESULT_ERROR_WRITE_GRACE, serving).await;
                        }
                    }
                    _ = &mut serving => {}
                    signal = &mut upload_signal_rx => {
                        if signal.is_ok() {
                            let _ = serving.await;
                        }
                    }
                }
            });
        };
        // Close admission before awaiting any background task. All services
        // share the shutdown deadline established by the Store.
        self.storage_lifecycle.begin_shutdown(drain_deadline);
        let _ = storage_recovery_stop.send(drain_deadline);
        let _ = publication_stop.send(Some(drain_deadline));
        self.preparation.begin_shutdown(drain_deadline);
        let _ = release_stop.send(());
        let _ = tokio::time::timeout(Duration::from_millis(250), release_task).await;

        // Slow headers or bodies consume the same budget as connection draining.
        while !connections.is_empty() {
            tokio::select! {
                _ = tokio::time::sleep_until(drain_deadline.into()) => {
                    connections.abort_all();
                    break;
                }
                _ = connections.join_next() => {}
            }
        }
        while connections.join_next().await.is_some() {}
        let _ = recovery_stop.send(());
        let _ = job_recovery_stop.send(());
        while let Some(joined) = recovery_tasks.join_next().await {
            result = result.and(joined.unwrap_or(Err(HttpError::Store)));
        }
        // Hold the Store and its authority lease across active live and
        // recovery file work. A blocked native removal can outlive the
        // deadline; clean completion is then withheld by the coordinator's
        // post-return deadline check, but the root cannot be handed to a
        // successor until this wait observes quiescence.
        self.storage_lifecycle.wait_quiescent().await;
        if Instant::now() < drain_deadline {
            // The coordinator checks the shared deadline after this returns.
            let _ = self.preparation.drain(drain_deadline).await;
        }
        result
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpError {
    Catalog,
    Bind,
    Accept,
    Tls,
    Store,
}

/// Per-connection signal for the one authorized route allowed to exceed the
/// short core request deadline.
#[derive(Clone)]
struct RequestDeadline {
    at: Instant,
    result_read: Arc<AtomicBool>,
}

impl RequestDeadline {
    fn for_result_read(&self) -> Instant {
        self.result_read.store(true, Ordering::Release);
        self.at
    }
}

#[derive(Clone)]
struct UploadDeadlineSignal(Arc<Mutex<Option<oneshot::Sender<()>>>>);

impl UploadDeadlineSignal {
    pub(super) fn signal(&self) {
        if let Ok(mut sender) = self.0.lock()
            && let Some(sender) = sender.take()
        {
            let _ = sender.send(());
        }
    }
}

async fn serve_connection(stream: TcpStream, acceptor: TlsAcceptor, router: Router) {
    let Ok(Ok(stream)) =
        tokio::time::timeout(Duration::from_secs(5), acceptor.accept(stream)).await
    else {
        return;
    };
    let framing = framing::WireFraming::default();
    let router = router.layer(axum::Extension(framing.clone()));
    let stream = framing::FramingIo::new(stream, framing);
    let service = TowerToHyperService::new(router);
    let mut builder = http1::Builder::new();
    builder
        .max_header_size(MAX_HEADER_BYTES)
        .max_headers(MAX_HEADERS)
        .header_read_timeout(HEADER_TIMEOUT)
        .keep_alive(false)
        .timer(hyper_util::rt::TokioTimer::new());
    let _ = builder
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

async fn engine_info(
    identity: StoreIdentity,
    context: AuthContext,
    policy: &CorePolicy,
    stopping: bool,
) -> EngineInfo {
    let supported_operations = vec![
        "engine.info".to_owned(),
        "auth.status".to_owned(),
        "auth.revoke_self".to_owned(),
        "engine.shutdown".to_owned(),
        "operation.show_own".to_owned(),
        "inputs.create".to_owned(),
    ];
    let granted_operations = context.granted_operations().to_vec();
    let mut limits = BTreeMap::new();
    limits.insert(
        "store_queue_capacity".to_owned(),
        policy.queue_capacity as u64,
    );
    limits.insert(
        "sqlite_busy_timeout_ms".to_owned(),
        policy.busy_timeout_ms as u64,
    );
    limits.insert(
        "maximum_store_value_bytes".to_owned(),
        policy.maximum_value_bytes as u64,
    );
    limits.insert(
        "control_response_bytes".to_owned(),
        policy.control_response_bytes as u64,
    );
    limits.insert(
        "request_timeout_ms".to_owned(),
        policy.request_timeout_ms as u64,
    );
    limits.insert(
        "shutdown_timeout_ms".to_owned(),
        policy.shutdown_timeout_ms as u64,
    );
    limits.insert("http_header_bytes".to_owned(), MAX_HEADER_BYTES as u64);
    limits.insert("http_header_count".to_owned(), MAX_HEADERS as u64);
    limits.insert("http_body_bytes".to_owned(), MAX_BODY_BYTES as u64);
    limits.insert("http_connections".to_owned(), MAX_CONNECTIONS as u64);
    limits.insert("diagnostic_log_file_bytes".to_owned(), 1_048_576);
    limits.insert("diagnostic_log_files".to_owned(), 3);
    limits.insert(
        "credential_rows".to_owned(),
        crate::store::MAX_CREDENTIAL_ROWS as u64,
    );
    limits.insert(
        "core_operation_rows".to_owned(),
        crate::store::MAX_CORE_OPERATION_ROWS as u64,
    );
    limits.insert("inventory_page_default".to_owned(), 20);
    limits.insert("inventory_page_max".to_owned(), 100);
    limits.insert("catalog_records_max".to_owned(), 1024);
    limits.insert("catalog_bytes_max".to_owned(), 8_388_608);
    limits.insert("inventory_record_bytes_max".to_owned(), 196_608);
    limits.insert("inventory_cursor_bytes_max".to_owned(), 1024);
    limits.insert("inventory_query_bytes_max".to_owned(), 4096);
    limits.insert(
        "recovery_backup_bytes".to_owned(),
        crate::store::RECOVERY_BACKUP_LIMIT_BYTES as u64,
    );
    limits.insert(
        "bootstrap_frame_bytes".to_owned(),
        dissect3d_platform::MAX_BOOTSTRAP_FRAME_BYTES as u64,
    );
    limits.insert(
        "bootstrap_timeout_ms".to_owned(),
        crate::bootstrap::BOOTSTRAP_FRAME_TIMEOUT.as_millis() as u64,
    );
    // The current native server processes one frame at a time, within the
    // accepted admission ceiling. Do not advertise parallel handling it lacks.
    limits.insert("bootstrap_connections".to_owned(), 1);
    let submission = Some(crate::inputs::policy::capability());
    EngineInfo {
        api_version: dissect3d_api::API_VERSION.to_owned(),
        engine_version: env!("CARGO_PKG_VERSION").to_owned(),
        installation_id: identity.installation_id,
        instance_id: identity.instance_id,
        phase: if stopping {
            EnginePhase::Stopping
        } else {
            EnginePhase::Ready
        },
        supported_operations,
        granted_operations,
        required_features: Vec::new(),
        limits,
        limits_source: Some("built_in".to_owned()),
        platform: PlatformInfo {
            os: std::env::consts::OS.to_owned(),
            architecture: std::env::consts::ARCH.to_owned(),
        },
        discovery: Some(DiscoveryCapability {
            version: dissect3d_api::DISCOVERY_CAPABILITY_VERSION.to_owned(),
            operations: vec![
                "models.list".to_owned(),
                "models.show".to_owned(),
                "runtimes.list".to_owned(),
                "runtimes.show".to_owned(),
                "tasks.list".to_owned(),
                "tasks.show".to_owned(),
            ],
            authorization_grant: "engine.info".to_owned(),
        }),
        submission,
        result_publication: None,
        resources: None,
        resource_probe_status: None,
        resource_management: None,
        adapter_platform: None,
        attempt_observations: Some(dissect3d_api::AttemptObservationsAdvertisement::current()),
        preparation: None,
        storage_lifecycle: None,
        has_active_jobs: None,
        update_status: None,
    }
}

impl From<PlatformError> for HttpError {
    fn from(_: PlatformError) -> Self {
        Self::Tls
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    #[tokio::test]
    async fn engine_info_reports_enforced_policy_and_its_source() {
        let identity = StoreIdentity {
            installation_id: dissect3d_api::InstallationId::parse(
                "ins_0123456789abcdef0123456789abcdef",
            )
            .unwrap(),
            instance_id: dissect3d_api::InstanceId::parse("eng_0123456789abcdef0123456789abcdef")
                .unwrap(),
        };
        let context = AuthContext {
            installation_id: identity.installation_id.clone(),
            client_id: dissect3d_api::ClientId::parse("cli_0123456789abcdef0123456789abcdef")
                .unwrap(),
            granted_operations: Vec::new(),
        };
        let info = engine_info(identity, context, &CorePolicy::default(), false).await;
        assert_eq!(info.limits_source.as_deref(), Some("built_in"));
        for (key, expected) in [
            ("credential_rows", 1024),
            ("core_operation_rows", 16384),
            ("recovery_backup_bytes", 268435456),
            ("bootstrap_frame_bytes", 16384),
            ("bootstrap_timeout_ms", 5000),
            ("bootstrap_connections", 1),
            ("maximum_store_value_bytes", 1_048_576),
            ("control_response_bytes", 262_144),
        ] {
            assert_eq!(info.limits[key], expected, "{key}");
        }
    }

    #[tokio::test]
    async fn engine_info_reports_the_authenticated_clients_full_grant_set() {
        let identity = StoreIdentity {
            installation_id: dissect3d_api::InstallationId::parse(
                "ins_0123456789abcdef0123456789abcdef",
            )
            .unwrap(),
            instance_id: dissect3d_api::InstanceId::parse("eng_0123456789abcdef0123456789abcdef")
                .unwrap(),
        };
        let grants = [
            "auth.revoke_self",
            "auth.status",
            "engine.info",
            "engine.shutdown",
            "inputs.create",
            "jobs.list",
            "jobs.show",
            "jobs.submit",
            "operation.show_own",
        ]
        .map(str::to_owned)
        .to_vec();
        let context = AuthContext {
            installation_id: identity.installation_id.clone(),
            client_id: dissect3d_api::ClientId::parse("cli_0123456789abcdef0123456789abcdef")
                .unwrap(),
            granted_operations: grants.clone(),
        };
        let info = engine_info(identity, context, &CorePolicy::default(), false).await;
        assert_eq!(info.granted_operations, grants);
        let submission = info.submission.expect("capture capability");
        assert_eq!(submission.operations, vec!["inputs.create"]);
        assert!(!submission.dispatch_enabled);
        assert_eq!(submission.limits["input_bytes_max"], 268_435_456);
        assert_eq!(submission.limits["upload_concurrency_max"], 2);
        assert!(
            info.supported_operations
                .iter()
                .any(|operation| operation == "inputs.create")
        );
    }
}
