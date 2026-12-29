//! Core engine authority and durable metadata.
//!
//! The public surface exposes validated authorization records and the bounded
//! store handle; the SQLite schema and actor protocol remain implementation
//! details of this crate.

mod bootstrap;
mod credentials;
mod deployment;
mod diagnostics;
mod domain;
#[expect(
    dead_code,
    reason = "The shipped empty catalog leaves worker dispatch inactive"
)]
mod execution;
#[cfg(any(test, feature = "test-support"))]
#[expect(
    dead_code,
    reason = "The explicit test host supplies fixture workers and launch controls"
)]
mod execution_fixture;
mod http;
mod inputs;
mod jobs;
mod policy;
mod preparation;
#[expect(
    dead_code,
    reason = "Candidate capture and publication run through a configured controller"
)]
mod publication;
mod queued_admission;
mod release_check;
mod resources;
mod startup;
mod storage_lifecycle;
mod store;
mod submission;
#[cfg(feature = "test-support")]
mod submission_fixture;
#[expect(
    dead_code,
    reason = "The shipped empty catalog leaves worker dispatch inactive"
)]
mod supervision;
use supervision::cleanup_proof;
pub(crate) mod support;
mod tls;
#[expect(
    dead_code,
    reason = "Only supervised workers use the private frame codec"
)]
mod worker_protocol;

pub use bootstrap::{BootstrapServeError, serve_bootstrap_once};
pub use credentials::{AuthContext, VerifiedEnrollment};
pub use deployment::{
    DeploymentVerifyError, verify_current_packaged_deployment, verify_deployment,
};
#[cfg(feature = "test-support")]
pub use execution::boundary_probe::observe_execution_boundary;
#[cfg(feature = "test-support")]
pub use execution::controller::ExecutionTestHolds;
#[cfg(feature = "test-support")]
pub use execution::polling_refresh::{
    POLLING_REFRESH_ACK, POLLING_REFRESH_NONCE_BYTES, POLLING_REFRESH_REQUEST,
};
#[cfg(feature = "test-support")]
pub use execution_fixture::preparation::prepare_execution_fixture;
#[cfg(feature = "test-support")]
pub use execution_fixture::provider_export::{
    enroll_and_export_execution_fixture, write_execution_provider_fixture,
};
#[cfg(feature = "test-support")]
pub use execution_fixture::run_execution_fixture_worker;
pub use http::{HttpError, HttpServer};
pub use policy::CorePolicy;
pub use resources::probe::{INTERNAL_DEVICE_PROBE_FLAG, run_internal_device_probe};
#[cfg(feature = "test-support")]
pub use startup::run_discovery_test_engine;
#[cfg(feature = "test-support")]
pub use startup::run_selection_test_engine;
#[cfg(feature = "test-support")]
pub use startup::run_submission_test_engine;
pub use startup::{
    EngineDeployment, StartupError, run_engine, run_engine_with_guard, run_engine_with_native_probe,
};
#[cfg(feature = "test-support")]
pub use startup::{
    ExecutionResourceConfig, TestAdapterHostConfig, run_execution_test_engine,
    run_execution_test_engine_with_adapters, run_execution_test_engine_with_config,
    run_execution_test_engine_with_holds, run_execution_test_engine_with_native_witness_gates,
    run_execution_test_engine_with_polling_conflict_fixture,
    run_execution_test_engine_with_polling_fixture,
};
pub use store::preparation::remove_installation;
pub use store::uninstall::uninstall_data;
pub use store::{CoreError, InputRetention, InputRetentionPreview, Store, StoreIdentity};
#[cfg(feature = "test-support")]
pub use store::{observe_migration, probe::observe_store};
#[cfg(feature = "test-support")]
pub use submission_fixture::{
    FixtureError, prepare_submission_fixture, probe_submission_fixture,
    write_submission_provider_manifest,
};
pub use support::{
    CatalogCheck, CatalogCheckError, ClosureCheck, ModelCheck, RuntimeCheck,
    check_controlled_packages,
};
