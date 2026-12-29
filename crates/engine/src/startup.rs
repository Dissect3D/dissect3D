//! Engine lifetime composition from protected root through ready publication.
//!
//! Startup establishes one lease and a recovered store before opening either
//! service channel. Discovery appears only after native bootstrap and HTTPS
//! listeners are bound and the HTTPS accept loop acknowledges readiness.

use crate::resources::{ProbeConfig, ResourceMonitor};
use crate::support::{Catalog, DiscoveryLimits, intake};
use crate::{BootstrapServeError, CorePolicy, HttpError, HttpServer, Store};
use dissect3d_api::{
    BootstrapAddress, DiscoveryRecord, MAX_DISCOVERY_BYTES, ProcessReference, decode_json,
};
use dissect3d_platform::{
    AuthorityLease, BootstrapEndpoint, BootstrapListener, DeploymentDir, InstallationLock,
    OwnedRoot, PlatformError, RelativePath, RootPurpose, current_process_identity,
};
#[cfg(feature = "test-support")]
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

const DISCOVERY_FILE: &str = "run/endpoint.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupError {
    Root,
    Authority,
    Store,
    Bootstrap,
    Https,
    Discovery,
    DeploymentMaintenance,
    DeploymentUnavailable,
    Runtime,
    ResourcePolicy,
    OfflineSet,
    ShutdownDeadline,
    #[cfg(feature = "test-support")]
    Fixture(crate::submission_fixture::FixtureError),
}

impl StartupError {
    /// Safe, stable diagnostic category suitable for the process error stream.
    pub const fn safe_code(self) -> &'static str {
        match self {
            Self::Root => "protected_storage_unavailable",
            Self::Authority => "authority_unavailable",
            Self::Store => "persistence_unavailable",
            Self::Bootstrap => "bootstrap_unavailable",
            Self::Https => "https_unavailable",
            Self::Discovery => "discovery_unavailable",
            Self::DeploymentMaintenance => "deployment_maintenance_active",
            Self::DeploymentUnavailable => "deployment_unavailable",
            Self::Runtime => "runtime_unavailable",
            Self::ResourcePolicy => "invalid_resource_policy",
            Self::OfflineSet => "invalid_offline_set",
            Self::ShutdownDeadline => "shutdown_unconfirmed",
            #[cfg(feature = "test-support")]
            Self::Fixture(error) => error.safe_code(),
        }
    }
}

impl From<PlatformError> for StartupError {
    fn from(_: PlatformError) -> Self {
        Self::Root
    }
}

impl From<HttpError> for StartupError {
    fn from(_: HttpError) -> Self {
        Self::Https
    }
}

/// Guard for the running engine image and its deployment. The binary keeps
/// this alive until after the runtime and native cleanup have finished.
pub struct EngineDeployment(InstallationLock);

impl EngineDeployment {
    /// Acquire the startup guard before opening a data root or starting a runtime.
    pub fn acquire() -> Result<Self, StartupError> {
        let lock = InstallationLock::shared_for_current_exe().map_err(|error| match error {
            PlatformError::Busy => StartupError::DeploymentMaintenance,
            _ => StartupError::DeploymentUnavailable,
        })?;
        crate::deployment::validate_install_receipt(&lock)
            .map_err(|_| StartupError::DeploymentUnavailable)?;
        Ok(Self(lock))
    }
}

/// Run one engine instance until its owner asks the process to exit.
///
/// No device probe runs: an in-process caller (such as a `libtest` harness)
/// must never re-execute its own binary as a probe child. The engine binary
/// uses [`run_engine_with_native_probe`].
pub async fn run_engine(data_root: &Path) -> Result<(), StartupError> {
    run_engine_with_deployment(data_root, None, ResourceMonitor::disabled()).await
}

/// [`run_engine`] with crash-isolated native device probing: the current
/// executable must handle [`crate::INTERNAL_DEVICE_PROBE_FLAG`] by calling
/// [`crate::run_internal_device_probe`] before anything else.
pub async fn run_engine_with_native_probe(data_root: &Path) -> Result<(), StartupError> {
    let deployment = EngineDeployment::acquire()?;
    run_engine_with_guard(data_root, &deployment).await
}

/// Run the native engine using the deployment guard held by the process entry point.
pub async fn run_engine_with_guard(
    data_root: &Path,
    deployment: &EngineDeployment,
) -> Result<(), StartupError> {
    let headroom = match std::env::var(dissect3d_platform::VRAM_HEADROOM_ENV) {
        Ok(value) => value.parse().map_err(|_| StartupError::ResourcePolicy)?,
        Err(std::env::VarError::NotPresent) => 0,
        Err(std::env::VarError::NotUnicode(_)) => return Err(StartupError::ResourcePolicy),
    };
    let offline_set = std::env::var_os(dissect3d_platform::OFFLINE_SET_ENV).map(PathBuf::from);
    run_engine_with_deployment_and_set(
        data_root,
        None,
        deployment,
        native_probe_monitor(headroom),
        offline_set,
    )
    .await
}

fn native_probe_monitor(vram_headroom_bytes: u64) -> Arc<ResourceMonitor> {
    Arc::new(ResourceMonitor::new(
        ProbeConfig::NativeSelfExec,
        crate::domain::resources::ResourcePolicy {
            vram_headroom_bytes,
            ..Default::default()
        },
    ))
}

/// Isolated synthetic HTTPS host used by connected support-discovery tests.
/// Its executable must handle [`crate::INTERNAL_DEVICE_PROBE_FLAG`].
#[cfg(feature = "test-support")]
pub async fn run_discovery_test_engine(data_root: &Path) -> Result<(), StartupError> {
    let catalog = crate::support::test_support::catalog().map_err(|_| StartupError::Discovery)?;
    run_engine_with_catalog(
        data_root,
        std::future::ready(Ok(catalog)),
        native_probe_monitor(0),
        None,
    )
    .await
}

/// Supplementary ambiguity/pagination host; has no prepared admission fixture.
#[cfg(feature = "test-support")]
pub async fn run_selection_test_engine(data_root: &Path) -> Result<(), StartupError> {
    let catalog =
        crate::support::test_support::selection_catalog().map_err(|_| StartupError::Discovery)?;
    run_engine_with_catalog(
        data_root,
        std::future::ready(Ok(catalog)),
        ResourceMonitor::disabled(),
        None,
    )
    .await
}

/// `test-support` resource options of the execution host. With
/// no `probe_cmd`, the host probes natively by re-executing itself.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Default)]
pub struct ExecutionResourceConfig {
    /// Absolute probe fixture executable, launched verbatim.
    pub probe_cmd: Option<PathBuf>,
    pub probe_args: Vec<OsString>,
    pub probe_timeout_ms: Option<u64>,
    /// Use the probe fixture's physical identities verbatim, as native
    /// probes do, instead of giving legacy CUDA reports fixed test ones.
    pub strict_probe_identity: bool,
    pub reclamation_timeout_ms: Option<u64>,
    /// The device the fixture profile requires, such as `cuda:0`.
    pub require_device: Option<String>,
    pub required_vram_bytes: Option<u64>,
    /// A worker failure code the fixture reports once (`out_of_memory`, ...).
    pub fail_worker_code_once: Option<String>,
    pub hold_idle_loaded: bool,
    /// Launch a separate controlled CPU tree on the selected synthetic device.
    pub live_idle: bool,
    /// Optional second synthetic device for the overlapping-unload fixture.
    pub idle_peer_device: Option<String>,
}

#[cfg(feature = "test-support")]
impl ExecutionResourceConfig {
    fn monitor(&self) -> Arc<ResourceMonitor> {
        let defaults = crate::domain::resources::ResourcePolicy::default();
        let policy = crate::domain::resources::ResourcePolicy {
            probe_timeout_ms: self.probe_timeout_ms.unwrap_or(defaults.probe_timeout_ms),
            reclamation_timeout_ms: self
                .reclamation_timeout_ms
                .unwrap_or(defaults.reclamation_timeout_ms),
            ..defaults
        };
        let config = match &self.probe_cmd {
            Some(executable) => ProbeConfig::FixtureCommand {
                executable: executable.clone(),
                args: self.probe_args.clone(),
                identity: if self.strict_probe_identity {
                    crate::resources::FixtureIdentity::Strict
                } else {
                    crate::resources::FixtureIdentity::Legacy
                },
            },
            None => ProbeConfig::NativeSelfExec,
        };
        Arc::new(ResourceMonitor::new(config, policy))
    }

    /// The device (and optional memory) the fixture profile requires.
    fn device(&self) -> Option<crate::http::FixtureDevice> {
        self.require_device
            .clone()
            .map(|device_id| (device_id, self.required_vram_bytes))
    }
}

/// Adapter host options for the explicit `test-support` execution host.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug, Default)]
pub struct TestAdapterHostConfig {
    /// Explicit Python 3 interpreter for `dissect3d_adapter_host`; never
    /// discovered.
    pub python_bin: Option<PathBuf>,
    /// Absolute controlled package directories added to the catalog.
    pub catalog_packages: Vec<PathBuf>,
    pub disallow_undeclared_cpu_fallback: bool,
    pub network_denied: bool,
    /// Emit private observations on the explicit test host's stdout.
    pub conformance_evidence: bool,
    /// A deterministic reference-adapter fault name.
    pub inject_adapter_fault: Option<String>,
    /// An extra manifest required feature for fail-closed client checks.
    pub inject_manifest_required_feature: Option<String>,
    /// Drive the managed Python start gate with a synthetic mismatched UUID.
    pub fixture_cuda_mismatch: bool,
}

#[cfg(feature = "test-support")]
impl TestAdapterHostConfig {
    /// Load the packages into the fixture's catalog and prepare every Python
    /// profile. `None` when no package was given.
    fn compose(
        &self,
        fixture: &mut crate::execution_fixture::preparation::PreparedExecutionFixture,
    ) -> Result<Option<crate::execution_fixture::attempts::PythonHost>, StartupError> {
        use crate::execution_fixture::packages;
        if self.catalog_packages.is_empty() {
            return Ok(None);
        }
        let python_bin = self.python_bin.clone().ok_or(StartupError::Fixture(
            crate::submission_fixture::FixtureError::Package,
        ))?;
        let loaded = self
            .catalog_packages
            .iter()
            .map(|dir| packages::load_package(dir))
            .collect::<Result<Vec<_>, _>>()
            .map_err(StartupError::Fixture)?;
        let mut all = vec![fixture.package.clone()];
        all.extend(loaded.iter().map(|package| package.package.clone()));
        fixture.catalog =
            crate::support::Catalog::from_packages(all, crate::support::DiscoveryLimits::default())
                .map_err(|_| StartupError::Discovery)?;
        let repo_root = packages::repo_root();
        let host_sha256 =
            packages::compute_adapter_host_sha256(&repo_root).map_err(StartupError::Fixture)?;
        let launch = packages::HostLaunch {
            python_bin,
            disallow_undeclared_cpu_fallback: self.disallow_undeclared_cpu_fallback,
            network_denied: self.network_denied,
            inject_adapter_fault: self.inject_adapter_fault.clone(),
            inject_manifest_required_feature: self.inject_manifest_required_feature.clone(),
            fixture_cuda_mismatch: self.fixture_cuda_mismatch,
        };
        let profiles = packages::python_profiles(&fixture.catalog, &loaded, &launch, &host_sha256)
            .map_err(StartupError::Fixture)?;
        Ok(Some(crate::execution_fixture::attempts::PythonHost {
            profiles,
            launch,
            host_sha256,
            repo_root,
            evidence: self
                .conformance_evidence
                .then(crate::execution_fixture::conformance_stdout::observe_one_attempt),
        }))
    }
}

/// Isolated host composition backed by an explicitly prepared CPU fixture.
#[cfg(feature = "test-support")]
pub async fn run_submission_test_engine(data_root: &Path) -> Result<(), StartupError> {
    dissect3d_platform::ensure_independent_engine().map_err(|_| StartupError::Runtime)?;
    if !data_root.is_absolute() {
        return Err(StartupError::Root);
    }
    let root = if data_root.exists() {
        OwnedRoot::open(data_root, RootPurpose::EngineData)
    } else {
        OwnedRoot::create_private(data_root, RootPurpose::EngineData)
    }
    .map_err(|_| StartupError::Root)?;
    let diagnostic_path = data_root.to_path_buf();
    let result = async {
        let lease = AuthorityLease::acquire(&root).map_err(|_| StartupError::Authority)?;
        let probe =
            crate::submission_fixture::fixture_probe_sibling().map_err(StartupError::Fixture)?;
        let fixture = crate::submission_fixture::load_prepared_fixture(&root, &probe)
            .map_err(StartupError::Fixture)?;
        run_engine_with_lease(
            data_root,
            root,
            lease,
            Arc::new(fixture.catalog),
            Some(fixture.readiness),
        )
        .await
    }
    .await;
    if let Err(error) = result
        && let Ok(root) = OwnedRoot::open(&diagnostic_path, RootPurpose::EngineData)
    {
        crate::diagnostics::record_startup_failure(&root, error);
    }
    result
}

/// Isolated execution host that admits jobs against the prepared r2 package
/// and dispatches them to the contained r2 worker.
#[cfg(feature = "test-support")]
pub async fn run_execution_test_engine(data_root: &Path) -> Result<(), StartupError> {
    run_execution_test_engine_with_holds(
        data_root,
        crate::execution::controller::ExecutionTestHolds::default(),
    )
    .await
}

/// Isolated execution host with explicit host-side `test-support` holds and
/// the default (native) resource configuration.
#[cfg(feature = "test-support")]
pub async fn run_execution_test_engine_with_holds(
    data_root: &Path,
    holds: crate::execution::controller::ExecutionTestHolds,
) -> Result<(), StartupError> {
    run_execution_test_engine_with_config(data_root, holds, ExecutionResourceConfig::default())
        .await
}

/// Isolated execution host with `test-support` hold and resource options.
#[cfg(feature = "test-support")]
pub async fn run_execution_test_engine_with_config(
    data_root: &Path,
    holds: crate::execution::controller::ExecutionTestHolds,
    resources: ExecutionResourceConfig,
) -> Result<(), StartupError> {
    run_execution_test_engine_with_adapters(
        data_root,
        holds,
        resources,
        TestAdapterHostConfig::default(),
    )
    .await
}

/// Isolated execution host with the r2 fixture and optional catalog packages
/// and Python adapter profiles.
#[cfg(feature = "test-support")]
pub async fn run_execution_test_engine_with_adapters(
    data_root: &Path,
    holds: crate::execution::controller::ExecutionTestHolds,
    resources: ExecutionResourceConfig,
    adapters: TestAdapterHostConfig,
) -> Result<(), StartupError> {
    run_execution_test_engine_with_polling_fixture(data_root, holds, resources, adapters, false)
        .await
}

/// Explicit example-only polling contract script loaded from the private test root.
#[cfg(feature = "test-support")]
pub async fn run_execution_test_engine_with_polling_fixture(
    data_root: &Path,
    holds: crate::execution::controller::ExecutionTestHolds,
    resources: ExecutionResourceConfig,
    adapters: TestAdapterHostConfig,
    polling_contract: bool,
) -> Result<(), StartupError> {
    let kind = if polling_contract {
        PollingFixtureKind::Contract
    } else {
        PollingFixtureKind::None
    };
    run_execution_test_engine_with_http_fixture(data_root, holds, resources, adapters, kind).await
}

/// The native witness host provides the polling-contract
/// trace plus a receipt gate on committed submissions and a worker gate
/// before every attempt, both released by files in the private root.
#[cfg(feature = "test-support")]
pub async fn run_execution_test_engine_with_native_witness_gates(
    data_root: &Path,
    holds: crate::execution::controller::ExecutionTestHolds,
) -> Result<(), StartupError> {
    run_execution_test_engine_with_http_fixture(
        data_root,
        holds,
        ExecutionResourceConfig::default(),
        TestAdapterHostConfig::default(),
        PollingFixtureKind::Witness,
    )
    .await
}

/// The polling comparison host runs the default execution fixture with the
/// `polling_conflict_fixture` script from the private root.
#[cfg(feature = "test-support")]
pub async fn run_execution_test_engine_with_polling_conflict_fixture(
    data_root: &Path,
    holds: crate::execution::controller::ExecutionTestHolds,
) -> Result<(), StartupError> {
    run_execution_test_engine_with_http_fixture(
        data_root,
        holds,
        ExecutionResourceConfig::default(),
        TestAdapterHostConfig::default(),
        PollingFixtureKind::Conflict,
    )
    .await
}

/// Which explicit HTTP polling fixture the execution test host composes.
#[cfg(feature = "test-support")]
#[derive(Clone, Copy)]
enum PollingFixtureKind {
    None,
    Contract,
    Conflict,
    Witness,
}

/// A loaded explicit HTTP polling fixture.
#[cfg(feature = "test-support")]
enum PollingHttpFixture {
    None,
    Contract(Arc<crate::http::polling_fixture::PollingFixture>),
    Conflict(Arc<crate::http::polling_conflict_fixture::PollingConflictFixture>),
    Witness(Arc<crate::http::polling_fixture::PollingFixture>),
}

#[cfg(feature = "test-support")]
async fn run_execution_test_engine_with_http_fixture(
    data_root: &Path,
    holds: crate::execution::controller::ExecutionTestHolds,
    resources: ExecutionResourceConfig,
    adapters: TestAdapterHostConfig,
    kind: PollingFixtureKind,
) -> Result<(), StartupError> {
    if adapters.fixture_cuda_mismatch
        && (resources.probe_cmd.is_none()
            || !resources.strict_probe_identity
            || adapters.catalog_packages.is_empty()
            || !resources
                .require_device
                .as_deref()
                .is_some_and(|id| id.starts_with("cuda:")))
    {
        return Err(StartupError::Runtime);
    }
    dissect3d_platform::ensure_independent_engine().map_err(|_| StartupError::Runtime)?;
    if !data_root.is_absolute() {
        return Err(StartupError::Root);
    }
    let root =
        OwnedRoot::open(data_root, RootPurpose::EngineData).map_err(|_| StartupError::Root)?;
    let diagnostic_path = data_root.to_path_buf();
    let result = async {
        let lease = AuthorityLease::acquire(&root).map_err(|_| StartupError::Authority)?;
        let mut fixture =
            crate::execution_fixture::preparation::load(&root).map_err(StartupError::Fixture)?;
        let python = adapters.compose(&mut fixture)?;
        let invalid = || StartupError::Fixture(crate::submission_fixture::FixtureError::Package);
        let polling = match kind {
            PollingFixtureKind::None => PollingHttpFixture::None,
            PollingFixtureKind::Contract => PollingHttpFixture::Contract(
                crate::http::polling_fixture::PollingFixture::load(&root).ok_or_else(invalid)?,
            ),
            PollingFixtureKind::Conflict => PollingHttpFixture::Conflict(
                crate::http::polling_conflict_fixture::PollingConflictFixture::load(&root)
                    .ok_or_else(invalid)?,
            ),
            PollingFixtureKind::Witness => PollingHttpFixture::Witness(
                crate::http::polling_fixture::PollingFixture::load(&root).ok_or_else(invalid)?,
            ),
        };
        run_engine_inner(
            data_root,
            root,
            lease,
            Composition::Execution(
                Box::new(fixture),
                holds,
                Box::new(resources.clone()),
                python.map(Box::new),
                polling,
            ),
            resources.monitor(),
        )
        .await
    }
    .await;
    if let Err(error) = result
        && let Ok(root) = OwnedRoot::open(&diagnostic_path, RootPurpose::EngineData)
    {
        crate::diagnostics::record_startup_failure(&root, error);
    }
    result
}

async fn run_engine_with_deployment(
    data_root: &Path,
    deploy_dir: Option<&Path>,
    resources: Arc<ResourceMonitor>,
) -> Result<(), StartupError> {
    let deployment = EngineDeployment::acquire()?;
    run_engine_with_deployment_and_set(data_root, deploy_dir, &deployment, resources, None).await
}

async fn run_engine_with_deployment_and_set(
    data_root: &Path,
    deploy_dir: Option<&Path>,
    deployment: &EngineDeployment,
    resources: Arc<ResourceMonitor>,
    offline_set: Option<PathBuf>,
) -> Result<(), StartupError> {
    let catalog = async {
        let deploy_dir = deploy_dir.map(Path::to_path_buf);
        let managed = deployment.0.install_root().map(Path::to_path_buf);
        tokio::task::spawn_blocking(move || {
            let limits = DiscoveryLimits::default();
            match (deploy_dir, managed) {
                (Some(dir), _) => intake::load_deployment_catalog(&dir, limits),
                (None, Some(root)) => {
                    use crate::support::CatalogError;
                    let directory = DeploymentDir::open(&root.join("bin"))
                        .map_err(|_| CatalogError::InvalidPackage)?;
                    intake::read_deployment_catalog(&directory, limits)?
                        .ok_or(CatalogError::InvalidPackage)
                }
                (None, None) => intake::load_startup_catalog(limits),
            }
        })
        .await
        .map_err(|_| StartupError::Discovery)?
        .map_err(|_| StartupError::Discovery)
    };
    run_engine_with_catalog(data_root, catalog, resources, offline_set).await
}

async fn run_engine_with_catalog(
    data_root: &Path,
    catalog: impl Future<Output = Result<Catalog, StartupError>>,
    resources: Arc<ResourceMonitor>,
    offline_set: Option<PathBuf>,
) -> Result<(), StartupError> {
    dissect3d_platform::ensure_independent_engine().map_err(|_| StartupError::Runtime)?;
    if !data_root.is_absolute() {
        return Err(StartupError::Root);
    }
    let root = if data_root.exists() {
        OwnedRoot::open(data_root, RootPurpose::EngineData)
    } else {
        OwnedRoot::create_private(data_root, RootPurpose::EngineData)
    }
    .map_err(|_| StartupError::Root)?;
    let result = async {
        let lease = AuthorityLease::acquire(&root).map_err(|_| StartupError::Authority)?;
        let catalog = Arc::new(catalog.await?);
        let composition = match offline_set {
            Some(path) => {
                let set = DeploymentDir::open_external_local(&path, &root)
                    .map_err(|_| StartupError::OfflineSet)?;
                Composition::OfflineCatalog(catalog, Arc::new(set))
            }
            None => Composition::Catalog(catalog),
        };
        run_engine_inner(data_root, root, lease, composition, resources).await
    }
    .await;
    if let Err(error) = result
        && let Ok(root) = OwnedRoot::open(data_root, RootPurpose::EngineData)
    {
        crate::diagnostics::record_startup_failure(&root, error);
    }
    result
}

/// What the HTTP host is composed with.
enum Composition {
    Catalog(Arc<crate::support::Catalog>),
    OfflineCatalog(Arc<crate::support::Catalog>, Arc<DeploymentDir>),
    #[cfg(feature = "test-support")]
    Prepared(
        Arc<crate::support::Catalog>,
        Box<crate::submission_fixture::PreparedReadiness>,
    ),
    #[cfg(feature = "test-support")]
    Execution(
        Box<crate::execution_fixture::preparation::PreparedExecutionFixture>,
        crate::execution::controller::ExecutionTestHolds,
        Box<ExecutionResourceConfig>,
        Option<Box<crate::execution_fixture::attempts::PythonHost>>,
        PollingHttpFixture,
    ),
}

/// In-process hosts over an already acquired lease; no device probe runs.
#[cfg(feature = "test-support")]
pub(crate) async fn run_engine_with_lease(
    data_root: &Path,
    root: OwnedRoot,
    lease: AuthorityLease,
    catalog: Arc<crate::support::Catalog>,
    #[cfg(feature = "test-support")] prepared_readiness: Option<
        crate::submission_fixture::PreparedReadiness,
    >,
) -> Result<(), StartupError> {
    #[cfg(feature = "test-support")]
    let composition = match prepared_readiness {
        Some(readiness) => Composition::Prepared(catalog, Box::new(readiness)),
        None => Composition::Catalog(catalog),
    };
    #[cfg(not(feature = "test-support"))]
    let composition = Composition::Catalog(catalog);
    run_engine_inner(
        data_root,
        root,
        lease,
        composition,
        ResourceMonitor::disabled(),
    )
    .await
}

async fn run_engine_inner(
    data_root: &Path,
    root: OwnedRoot,
    lease: AuthorityLease,
    composition: Composition,
    resources: Arc<ResourceMonitor>,
) -> Result<(), StartupError> {
    // Register before publishing readiness so an immediate interrupt is queued.
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|_| StartupError::Runtime)?;
    #[cfg(windows)]
    let mut interrupt = tokio::signal::windows::ctrl_c().map_err(|_| StartupError::Runtime)?;
    let (shutdown_intent, mut shutdown_requested) = mpsc::unbounded_channel();
    let policy = CorePolicy {
        vram_headroom_bytes: resources.policy().vram_headroom_bytes,
        ..CorePolicy::default()
    };
    let store = Arc::new(
        Store::open_with_shutdown(root, lease, &policy, Some(shutdown_intent))
            .map_err(|_| StartupError::Store)?,
    );
    // Store start interrupted old preparation rows in its session transaction.
    // Sweep their private trees while this instance has no preparation writers.
    crate::preparation::recovery::sweep_before_readiness(store.preparation_root())
        .await
        .map_err(|_| StartupError::Root)?;
    let identity = store.identity().map_err(|_| StartupError::Store)?;
    #[cfg(feature = "test-support")]
    let live_idle_fixture =
        matches!(&composition, Composition::Execution(_, _, config, ..) if config.live_idle);
    #[cfg(not(feature = "test-support"))]
    let live_idle_fixture = false;
    let initial_probe = if live_idle_fixture {
        // This explicit fixture installs a contained worker and its verified
        // allocation before serving. Its initial observation qualifies the fixture.
        resources.refresh().await;
        None
    } else {
        resources.prepare_initial_probe()
    };
    let service_root =
        OwnedRoot::open(data_root, RootPurpose::EngineData).map_err(|_| StartupError::Root)?;
    let bootstrap = BootstrapListener::bind(&service_root, identity.instance_id.as_str())
        .map_err(|_| StartupError::Bootstrap)?;
    let bootstrap_endpoint = discovery_bootstrap(bootstrap.endpoint())?;
    // Only an explicit execution test host may withhold acknowledgements.
    #[cfg(feature = "test-support")]
    let ack = match &composition {
        Composition::Execution(_, holds, ..) if holds.drop_authorization_acks > 0 => {
            crate::bootstrap::AckPolicy::DropAuthorization(Arc::new(
                std::sync::atomic::AtomicU32::new(holds.drop_authorization_acks),
            ))
        }
        _ => crate::bootstrap::AckPolicy::Deliver,
    };
    #[cfg(not(feature = "test-support"))]
    let ack = crate::bootstrap::AckPolicy::Deliver;
    // Resource-management reauthorization is offered only where
    // `models.unload` is served: the explicit execution host.
    #[cfg(feature = "test-support")]
    let resource_management = matches!(composition, Composition::Execution(..));
    #[cfg(not(feature = "test-support"))]
    let resource_management = false;
    // The execution controller, when this host composes one.
    let mut execution: Option<Arc<crate::execution::controller::ExecutionHandle>> = None;
    let offline_set = match &composition {
        Composition::OfflineCatalog(_, set) => Some(set.clone()),
        _ => None,
    };
    let server = match composition {
        Composition::Catalog(catalog) | Composition::OfflineCatalog(catalog, _) => {
            let preparation = Arc::new(crate::preparation::PreparationService::live_with_set(
                store.clone(),
                catalog.clone(),
                resources.clone(),
                offline_set,
            ));
            if catalog
                .models
                .values()
                .any(|model| !model.test_only && model.adapter_entrypoint.is_some())
                && catalog
                    .runtimes
                    .values()
                    .any(|runtime| !runtime.test_only && runtime.realization.is_some())
            {
                execution = Some(
                    start_catalog_execution(
                        store.clone(),
                        catalog.clone(),
                        preparation.clone(),
                        resources.clone(),
                    )
                    .await?,
                );
            }
            HttpServer::bind_catalog_execution(
                &service_root,
                store.clone(),
                CorePolicy::default(),
                catalog,
                resources,
                preparation,
                execution.clone(),
            )
            .await
        }
        #[cfg(feature = "test-support")]
        Composition::Prepared(catalog, readiness) => {
            HttpServer::bind_with_prepared_catalog(
                &service_root,
                store.clone(),
                CorePolicy::default(),
                catalog,
                *readiness,
            )
            .await
        }
        #[cfg(feature = "test-support")]
        Composition::Execution(mut fixture, holds, config, python, polling) => {
            let device = config.device();
            let catalog = Arc::new(std::mem::replace(
                &mut fixture.catalog,
                crate::support::Catalog::empty(),
            ));
            let readiness = fixture.readiness.clone();
            let python_readiness: Vec<_> = python
                .iter()
                .flat_map(|host| {
                    host.profiles
                        .iter()
                        .map(|profile| profile.readiness.clone())
                })
                .collect();
            let attempts_root = Arc::new(
                OwnedRoot::open(data_root, RootPurpose::EngineData)
                    .map_err(|_| StartupError::Root)?,
            );
            // Earlier workers are reconciled before any dispatch.
            let recovery_store = store.clone();
            let recovery_root = Arc::clone(&attempts_root);
            let recovered = tokio::task::spawn_blocking(move || {
                crate::execution::recovery::reconcile_all(&recovery_store, &recovery_root)
            })
            .await
            .map_err(|_| StartupError::Runtime)?
            .map_err(|_| StartupError::Store)?;
            // The controller and the device gate share one tracked view.
            let loaded = Arc::new(if config.hold_idle_loaded {
                crate::execution::loaded::LoadedWorkers::holding_idle()
            } else {
                crate::execution::loaded::LoadedWorkers::default()
            });
            // Unresolved discrete holds stay tracked, at the
            // current ordinal of their own GPU, and blocked until released.
            bind_recovered_devices(&resources, &loaded);
            restore_holds(&recovered, &loaded, &resources);
            let idle_profile = crate::execution_fixture::idle_tree::profile(&fixture);
            for row in &recovered.standalone {
                let grant = &row.grant;
                restore_device_fault(grant, row.reason.as_deref(), &resources);
                let profile = row
                    .profile_ref
                    .as_deref()
                    .filter(|name| {
                        *name == idle_profile.support_ref || name.starts_with("accounting:")
                    })
                    .map(|_| idle_profile.clone());
                if let Some(profile) = profile {
                    restore_hold(
                        row.allocation_id.as_str(),
                        profile,
                        grant,
                        &loaded,
                        &resources,
                    );
                }
            }
            if config.live_idle {
                let idle_device = device.clone().ok_or(StartupError::Runtime)?;
                if config.probe_cmd.is_none() || !config.strict_probe_identity {
                    return Err(StartupError::Runtime);
                }
                crate::execution_fixture::idle_tree::install(
                    &fixture,
                    store.clone(),
                    attempts_root.clone(),
                    loaded.clone(),
                    &resources,
                    idle_device,
                    false,
                )
                .await
                .map_err(|_| StartupError::Store)?;
                if let Some(peer) = config.idle_peer_device.clone() {
                    crate::execution_fixture::idle_tree::install(
                        &fixture,
                        store.clone(),
                        attempts_root.clone(),
                        loaded.clone(),
                        &resources,
                        (peer, None),
                        true,
                    )
                    .await
                    .map_err(|_| StartupError::Store)?;
                }
            }
            let refresh_root = Arc::clone(&attempts_root);
            // Only the native witness host gates attempts.
            let gates = matches!(polling, PollingHttpFixture::Witness(_))
                .then(|| Arc::clone(&attempts_root));
            let gate = device.clone().map(|(device_id, required_vram_bytes)| {
                crate::execution_fixture::attempts::DeviceGate {
                    resources: Arc::clone(&resources),
                    loaded: Arc::clone(&loaded),
                    device_id,
                    required_vram_bytes,
                }
            });
            let handle = crate::execution::controller::start_with_resources(
                crate::execution::controller::ExecutionDependencies {
                    store: store.clone(),
                    root: Arc::clone(&attempts_root),
                    source: Arc::new(crate::execution::polling_receipt_fixture::WorkerGated::new(
                        crate::execution_fixture::attempts::FixtureAttempts::new(
                            *fixture,
                            attempts_root,
                        )
                        .with_device(gate)
                        .with_fail_code_once(config.fail_worker_code_once.clone())
                        .with_python(python.map(|host| *host)),
                        gates.clone(),
                    )),
                    limits: crate::execution::controller::ExecutionLimits::CONTROLLED,
                },
                holds,
                loaded,
                Some(Arc::clone(&resources)),
            );
            handle.adopt_holds(recovered.holds);
            let handle = Arc::new(handle);
            execution = Some(Arc::clone(&handle));
            // Only a polling-contract host with a probe serves
            // the one-shot refresh request.
            if matches!(polling, PollingHttpFixture::Contract(_)) && config.probe_cmd.is_some() {
                let _ = crate::execution::polling_refresh::spawn(
                    refresh_root,
                    Arc::clone(&resources),
                    Arc::downgrade(&handle),
                );
            }
            HttpServer::bind_with_execution_and_resources(
                &service_root,
                store.clone(),
                CorePolicy::default(),
                catalog,
                readiness,
                python_readiness,
                handle,
                resources,
                device,
            )
            .await
            .map(|server| match polling {
                PollingHttpFixture::None => server,
                PollingHttpFixture::Contract(fixture) => server.with_polling_fixture(Some(fixture)),
                PollingHttpFixture::Conflict(fixture) => {
                    server.with_polling_conflict_fixture(Some(fixture))
                }
                PollingHttpFixture::Witness(fixture) => server
                    .with_polling_fixture(Some(fixture))
                    .with_receipt_gate(gates.map(|root| {
                        Arc::new(crate::execution::polling_receipt_fixture::ReceiptGate::new(
                            root,
                        ))
                    })),
            })
        }
    }
    .map_err(|_| StartupError::Https)?;
    let process = current_process_identity().map_err(|_| StartupError::Runtime)?;
    let service_instance_id = identity.instance_id.clone();
    let (ca_der, ca_sha256) = server.trust_anchor();
    let discovery = DiscoveryRecord {
        discovery_version: "1.0".to_owned(),
        installation_id: identity.installation_id,
        instance_id: identity.instance_id,
        base_url: server.base_url(),
        bootstrap_endpoint,
        process: ProcessReference {
            pid: process.pid,
            start_marker: process.start_marker,
        },
        trust_anchor_der: ca_der.to_vec(),
        trust_anchor_sha256: ca_sha256.to_vec(),
    };
    let encoded = serde_json::to_vec(&discovery).map_err(|_| StartupError::Discovery)?;
    // Validate the discovery record before publishing it so clients can connect.
    if encoded.len() > MAX_DISCOVERY_BYTES {
        return Err(StartupError::Discovery);
    }
    let discovery_path =
        RelativePath::parse(DISCOVERY_FILE).map_err(|_| StartupError::Discovery)?;

    let running = Arc::new(AtomicBool::new(true));
    let bootstrap_running = running.clone();
    let native_cancelled = Arc::new(AtomicBool::new(false));
    let bootstrap_cancelled = native_cancelled.clone();
    let bootstrap_store = store.clone();
    let bootstrap_thread = std::thread::Builder::new()
        .name("dissect3d-bootstrap".to_owned())
        .spawn(move || {
            while bootstrap_running.load(Ordering::Acquire) {
                match crate::bootstrap::serve_bootstrap_once_with_options(
                    &bootstrap,
                    &bootstrap_store,
                    Duration::from_millis(250),
                    Some(bootstrap_cancelled.clone()),
                    &ack,
                    resource_management,
                ) {
                    Ok(())
                    | Err(BootstrapServeError::Accept | BootstrapServeError::Read)
                    | Err(BootstrapServeError::Encode | BootstrapServeError::Write) => {}
                }
            }
        })
        .map_err(|_| StartupError::Bootstrap)?;

    let (stop_http, stop_http_rx) = oneshot::channel();
    let (http_ready, http_ready_rx) = oneshot::channel();
    let mut http_task = tokio::spawn(server.run_with_ready(stop_http_rx, Some(http_ready)));
    if http_ready_rx.await.is_err() {
        running.store(false, Ordering::Release);
        native_cancelled.store(true, Ordering::Release);
        let _ = stop_http.send(Instant::now());
        let _ = tokio::task::spawn_blocking(move || bootstrap_thread.join()).await;
        let _ = http_task.await;
        return Err(StartupError::Https);
    }
    if service_root
        .write_atomic(&discovery_path, &encoded)
        .is_err()
    {
        running.store(false, Ordering::Release);
        native_cancelled.store(true, Ordering::Release);
        let _ = stop_http.send(Instant::now());
        let _ = tokio::task::spawn_blocking(move || bootstrap_thread.join()).await;
        let _ = http_task.await;
        return Err(StartupError::Discovery);
    }
    let initial_probe = initial_probe.map(|probe| {
        let execution = execution.as_ref().map(Arc::downgrade);
        let authority = Arc::clone(&store);
        probe.start(move || {
            // The probe task retains the Store and its lease until the native
            // runner returns, even if shutdown stops waiting for its join.
            let _authority = authority;
            if let Some(execution) = execution.and_then(|execution| execution.upgrade()) {
                execution.wake();
            }
        })
    });

    let shutdown_request = async {
        tokio::select! {
            signal = interrupt.recv() => {
                signal.ok_or(StartupError::Runtime)?;
                let signal_store = store.clone();
                tokio::task::spawn_blocking(move || signal_store.signal_shutdown(
                    service_instance_id, CorePolicy::default().shutdown_timeout_ms,
                )).await.map_err(|_| StartupError::Runtime)?.map_err(|_| StartupError::Store)
            },
            deadline = shutdown_requested.recv() => deadline.ok_or(StartupError::Store),
        }
    };
    let service = supervise_http(shutdown_request, &mut http_task);
    let end = if let Some(probe) = &initial_probe {
        tokio::pin!(service);
        tokio::select! {
            biased;
            end = &mut service => end,
            expired = probe.expire_observation() => {
                if expired && let Some(execution) = &execution {
                    execution.wake();
                }
                service.await
            }
        }
    } else {
        service.await
    };
    running.store(false, Ordering::Release);
    native_cancelled.store(true, Ordering::Release);
    let drain_deadline = match &end {
        LifetimeEnd::Shutdown(Ok(deadline)) => *deadline,
        _ => Instant::now(),
    };
    let _ = stop_http.send(drain_deadline);
    // On an unexpected service failure give native cleanup the same bounded
    // budget as execution. Normal shutdown shares the one Store deadline.
    let cleanup_deadline = match &end {
        LifetimeEnd::Shutdown(Ok(deadline)) => *deadline,
        _ => {
            Instant::now()
                + Duration::from_millis(u64::from(CorePolicy::default().shutdown_timeout_ms))
        }
    };
    let probe_stop = async {
        if let Some(probe) = initial_probe {
            let cleanup_confirmed = probe
                .cancel_and_join(cleanup_deadline)
                .await
                .map_err(|_| StartupError::Runtime)?;
            if !cleanup_confirmed {
                return Err(StartupError::ShutdownDeadline);
            }
        }
        Ok(())
    };
    // Running attempts stop within the same core deadline, before
    // the final store/session completion. An early end (HTTP failure) still
    // stops them, with a fresh bounded deadline; its result is an error anyway.
    let execution_stop = async {
        match &execution {
            Some(handle) => handle.shutdown(cleanup_deadline).await,
            None => crate::execution::controller::ShutdownOutcome::Clean,
        }
    };
    let (execution_stop, probe_stop) = tokio::join!(execution_stop, probe_stop);
    // Always stop both channels, including signal/storage and HTTP-task errors.
    let bootstrap_result = tokio::task::spawn_blocking(move || bootstrap_thread.join()).await;
    let result = match end {
        LifetimeEnd::HttpEnded => Err(StartupError::Https),
        LifetimeEnd::Shutdown(result) => match http_task.await {
            Ok(Ok(())) => result.and_then(|deadline| {
                if Instant::now() >= deadline {
                    Err(StartupError::ShutdownDeadline)
                } else {
                    Ok(())
                }
            }),
            Ok(Err(_)) => Err(StartupError::Https),
            Err(_) => Err(StartupError::Runtime),
        },
    };
    let result = result.and(probe_stop).and({
        if matches!(bootstrap_result, Ok(Ok(()))) {
            Ok(())
        } else {
            Err(StartupError::Runtime)
        }
    });
    // Uncertain worker cleanup is never a clean shutdown.
    let result = result.and(
        if execution_stop == crate::execution::controller::ShutdownOutcome::Clean {
            Ok(())
        } else {
            Err(StartupError::ShutdownDeadline)
        },
    );
    let result = match result {
        Ok(()) => {
            let completion_store = store.clone();
            let instance = discovery.instance_id.clone();
            tokio::task::spawn_blocking(move || completion_store.complete_shutdown(instance))
                .await
                .map_err(|_| StartupError::Runtime)
                .and_then(|result| match result {
                    Ok(()) => Ok(()),
                    // The Store refused a clean commit because the actor reached
                    // it after the shared deadline: report the unconfirmed
                    // shutdown outcome and leave the session unclean.
                    Err(crate::CoreError::Busy) => Err(StartupError::ShutdownDeadline),
                    Err(_) => Err(StartupError::Store),
                })
        }
        Err(error) => Err(error),
    };
    retire_discovery(&service_root, &discovery_path, &discovery);
    result
}

pub(crate) async fn start_catalog_execution(
    store: Arc<Store>,
    catalog: Arc<crate::support::Catalog>,
    preparation: Arc<crate::preparation::PreparationService>,
    resources: Arc<ResourceMonitor>,
) -> Result<Arc<crate::execution::controller::ExecutionHandle>, StartupError> {
    use crate::execution::{
        controller, loaded::LoadedWorkers, production_source::ProductionAttemptSource,
    };
    let root = store.preparation_root();
    let recover_from = Arc::clone(&root);
    let recovery_store = Arc::clone(&store);
    let recovered = tokio::task::spawn_blocking(move || {
        crate::execution::recovery::reconcile_all(&recovery_store, &recover_from)
    })
    .await
    .map_err(|_| StartupError::Runtime)?
    .map_err(|_| StartupError::Store)?;
    let loaded = Arc::new(LoadedWorkers::default());
    bind_recovered_devices(&resources, &loaded);
    restore_holds(&recovered, &loaded, &resources);
    let source = Arc::new(ProductionAttemptSource::new(
        store.clone(),
        catalog,
        preparation,
        resources.clone(),
        loaded.clone(),
    ));
    let handle = controller::start_prepared(
        controller::ExecutionDependencies {
            store,
            root,
            source,
            limits: controller::ExecutionLimits::CONTROLLED,
        },
        loaded,
        resources,
    );
    handle.adopt_holds(recovered.holds);
    Ok(Arc::new(handle))
}

fn bind_recovered_devices(
    resources: &ResourceMonitor,
    loaded: &Arc<crate::execution::loaded::LoadedWorkers>,
) {
    let loaded = Arc::downgrade(loaded);
    resources.bind_recovered_devices(move |devices| {
        if let Some(loaded) = loaded.upgrade() {
            loaded.bind_recovered_devices(devices);
        }
    });
}

enum LifetimeEnd {
    Shutdown(Result<Instant, StartupError>),
    HttpEnded,
}

/// Reconstruct the projection of holds restart reconciliation left
/// unresolved. Track memory at the GPU's current ordinal, unconfirmed cleanup
/// (unattributed if the GPU is absent), and the GPU's reclamation fault.
/// The Store excludes held devices independently of this view.
fn restore_holds(
    recovered: &crate::execution::recovery::Recovered,
    loaded: &crate::execution::loaded::LoadedWorkers,
    resources: &ResourceMonitor,
) {
    use crate::execution::recovery::HoldTarget;
    for hold in &recovered.holds {
        let (HoldTarget::Job(attempt), Some(profile)) = (&hold.target, &hold.profile) else {
            continue;
        };
        restore_hold(
            &attempt.attempt_id,
            profile.clone(),
            &hold.grant,
            loaded,
            resources,
        );
        restore_device_fault(&hold.grant, hold.reason.as_deref(), resources);
    }
    for hold in &recovered.faulted_jobs {
        restore_hold(
            &hold.attempt_id,
            hold.profile.clone(),
            &hold.grant,
            loaded,
            resources,
        );
    }
}

fn restore_device_fault(
    grant: &crate::store::allocations::AllocationGrant,
    reason: Option<&str>,
    resources: &ResourceMonitor,
) {
    let reason = match reason {
        Some("reclamation_timeout") => "reclamation_timeout",
        Some("reclamation_probe_failed") => "reclamation_probe_failed",
        _ => return,
    };
    if let Some(physical) = &grant.physical_id {
        resources.mark_physical_unhealthy(physical, reason);
    } else {
        resources.mark_unhealthy(&grant.device_id, reason);
    }
}

fn restore_hold(
    key: &str,
    profile: crate::execution::loaded::LoadedProfile,
    grant: &crate::store::allocations::AllocationGrant,
    loaded: &crate::execution::loaded::LoadedWorkers,
    resources: &ResourceMonitor,
) {
    // An absent physical GPU keeps its hold without charging the device
    // currently occupying its old ordinal.
    let device_id = match &grant.physical_id {
        Some(physical) => resources.ordinal_of(physical),
        None => Some(grant.device_id.clone()),
    };
    loaded.restore_unconfirmed(
        key,
        profile,
        crate::execution::loaded::Reservation {
            allocation: Some(grant.clone()),
            device_id,
            memory_bytes: grant.tracked_bytes.unwrap_or(0),
            baseline_free_bytes: grant.baseline.map(|(_, free)| free),
            memory_model: Some(grant.memory_model),
        },
    );
}

async fn supervise_http(
    shutdown: impl std::future::Future<Output = Result<Instant, StartupError>>,
    http: &mut tokio::task::JoinHandle<Result<(), HttpError>>,
) -> LifetimeEnd {
    tokio::select! {
        result = shutdown => LifetimeEnd::Shutdown(result),
        _ = http => LifetimeEnd::HttpEnded,
    }
}

fn retire_discovery(
    service_root: &OwnedRoot,
    discovery_path: &RelativePath,
    discovery: &DiscoveryRecord,
) {
    if let Ok(bytes) = service_root.read_file(discovery_path, MAX_DISCOVERY_BYTES)
        && let Ok(published) = decode_json::<DiscoveryRecord>(&bytes)
        && published.instance_id == discovery.instance_id
        && published.process.pid == discovery.process.pid
        && published.process.start_marker == discovery.process.start_marker
    {
        let _ = service_root.remove_file(discovery_path);
    }
}

fn discovery_bootstrap(endpoint: &BootstrapEndpoint) -> Result<BootstrapAddress, StartupError> {
    match endpoint {
        BootstrapEndpoint::Unix { path } => Ok(BootstrapAddress::Unix {
            path: path.to_str().ok_or(StartupError::Discovery)?.to_owned(),
        }),
        BootstrapEndpoint::WindowsPipe { name } => {
            Ok(BootstrapAddress::WindowsPipe { name: name.clone() })
        }
    }
}

#[cfg(test)]
#[path = "startup_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "startup_probe_regressions.rs"]
mod startup_probe_regressions;
