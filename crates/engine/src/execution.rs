//! Supervised worker execution. Prepared catalog selections
//! can dispatch through the controller. The empty normal catalog stays idle.
//!
//! `legality` is the pure session state machine, `progress` the pure
//! coalescer, `supervisor` owns one process and its timers, `launcher` is the
//! native contained launch, and `types` holds the supervisor's results.
//! `scheduler` is one dispatch turn, `controller` the single owner of
//! turns, attempt launch and outcome routing, `loaded` the workers it holds
//! loaded, `shutdown` the shared shutdown deadline, `reclamation` the
//! post-exit accelerator memory gate, and `control` job cancellation. Store
//! finalization lives in `store::finalize`.

pub(crate) mod attempt_files;
pub(crate) mod backend;
#[cfg(feature = "test-support")]
pub(crate) mod boundary_probe;
pub(crate) mod control;
pub(crate) mod holds;
pub(crate) mod launcher;
pub(crate) mod legality;
pub(crate) mod loaded;
#[cfg(feature = "test-support")]
mod resolution_probe;
// Inventory refresh request for the polling-contract host.
#[cfg(feature = "test-support")]
pub(crate) mod polling_refresh;
// Receipt and worker gates for the native witness host.
#[cfg(feature = "test-support")]
pub(crate) mod polling_receipt_fixture;
pub(crate) mod production_source;
pub(crate) mod reclamation;
pub(crate) mod recovery;
pub(crate) mod scheduler;
pub(crate) mod shutdown;
pub(crate) mod types;
pub(crate) mod unload;
pub(crate) use crate::supervision::{controller, progress, supervisor};

#[cfg(test)]
#[path = "execution/fake_worker.rs"]
pub(crate) mod fake_worker;
#[cfg(test)]
#[path = "execution/legality_tests.rs"]
mod legality_tests;
#[cfg(all(test, windows))]
#[path = "execution/managed_load_regressions.rs"]
mod managed_load_regressions;
#[cfg(test)]
#[path = "execution/process_fixture_tests.rs"]
mod process_fixture_tests;
#[cfg(test)]
#[path = "execution/r2_worker_tests.rs"]
mod r2_worker_tests;
#[cfg(test)]
#[path = "execution/scheduler_tests.rs"]
mod scheduler_tests;
#[cfg(test)]
#[path = "execution/supervisor_tests.rs"]
pub(crate) mod supervisor_tests;
#[cfg(test)]
#[path = "execution/worker_resolution_pair_tests.rs"]
mod worker_resolution_pair_tests;
