//! Privacy boundary for the only code that can attest a worker never started.

pub(crate) mod cleanup_proof;

#[path = "execution/controller.rs"]
pub(crate) mod controller;
#[path = "execution/progress.rs"]
pub(crate) mod progress;
#[path = "execution/stops.rs"]
mod stops;
#[path = "execution/supervisor.rs"]
pub(crate) mod supervisor;
