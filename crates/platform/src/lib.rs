//! Native owner identity, protected roots, atomic files and authority lifetime.
//!
//! This crate centralizes operating-system checks so higher layers can request
//! protected operations without duplicating path, permission, or lock rules.

mod artifact_files;
mod client_output;
mod console;
mod deployment_files;
mod files;
mod identity;
mod input_files;
mod install_paths;
mod installation_image;
mod installation_lock;
mod ipc;
mod lease;
mod managed_inventory_scan;
#[cfg(feature = "native-test-hooks")]
pub mod native_test_hooks;
#[cfg(feature = "native-test-hooks")]
pub mod native_witness;
pub mod preparation_files;
mod probe;
mod process;
mod root;
pub mod secret_file;
mod stdout_pipe;
#[cfg(test)]
mod survivor_tests;
mod uninstall;
#[cfg(windows)]
mod windows;
mod worker;

pub use artifact_files::{
    ATTEMPT_ENTRIES_MAX, AttemptRoot, ClosedEntries, DurableArtifact, PrivateArtifact,
};
pub use client_output::{
    ClientOutputDirectory, ClientOutputError, OutputFilename, StagedOutputFile,
};
pub use console::{
    EscAvailability, EscUnavailableReason, InteractiveEscGuard, TerminalKey, enable_console_ctrl_c,
};
pub use deployment_files::{DeploymentDir, current_executable_dir};
pub use files::{
    RelativePath, SafeFileMetadata, open_absolute_regular_file, open_config_lock, open_regular_file,
};
pub use identity::{OwnerIdentity, current_owner_identity};
pub use input_files::{
    DurableFile, OwnedFileBatch, OwnedInputScan, PrivateInputReader, PrivateInputWriter,
};
pub use install_paths::{canonical_bin_dir, canonical_install_root};
pub use installation_lock::{INSTALLATION_LOCK_FILE, InstallationLock};
pub use ipc::connect as connect_bootstrap;
#[cfg(unix)]
pub use ipc::{BOOTSTRAP_SOCKET_PATH, remove_stale_bootstrap_socket};
pub use ipc::{BootstrapEndpoint, BootstrapListener, MAX_BOOTSTRAP_FRAME_BYTES, PeerChannel};
pub use lease::AuthorityLease;
pub use managed_inventory_scan::{remove_empty_managed_directory, scan_managed_root};
pub use probe::{
    DEFAULT_PROBE_MAX_OUTPUT_BYTES, NativeDeviceSnapshot, NativeHardwareClass, NativeProbeSnapshot,
    ProbeCommand, ProbeError, ProbeExitStatus, ProbeOutput, ProbeRunError,
    detect_native_accelerators, run_probe_process, run_probe_process_cancellable,
};
pub use process::{
    AdapterWorkerCensus, AdapterWorkerSelector, CensusCounts, MANAGED_HOST_BOOTSTRAP,
    OFFLINE_SET_ENV, ProcessIdentity, ProcessWatcher, VRAM_HEADROOM_ENV, current_process_identity,
    ensure_independent_engine, launch_engine, launch_engine_with_options, process_matches,
    run_engine_maintenance, wait_for_process_exit,
};
pub use root::{OwnedRoot, PlatformError, RootPurpose};
pub use stdout_pipe::stdout_is_pipe;
pub use uninstall::RemovalGuard;
pub use worker::{
    CleanupConfirmed, CleanupFault, GUARDIAN_VERDICT_ENV, MAX_WORKER_INPUTS, START_GATE_OPEN,
    StartGateOpened, SurvivorsAbsent, WORKER_CONTROL_ENV, WORKER_GATE_ENV, WORKER_INPUTS_ENV,
    WorkerChannels, WorkerCommand, WorkerDiagnosticPipe, WorkerIdentity, WorkerProcess,
    reconcile_survivors, worker_control_channels, worker_inherited_input, worker_wait_start_gate,
};
#[cfg(target_os = "macos")]
pub use worker::{
    GUARDIAN_VERDICT_BYTES_MAX, GUARDIAN_VERDICT_FILE, GuardianCleanVerdict, GuardianVerdictKind,
    GuardianVerdictRecord, VerdictRejection, confirm_guardian_verdict, parse_guardian_verdict_env,
    write_guardian_verdict,
};
#[cfg(unix)]
pub use worker::{SPLIT_WORKER_DIAGNOSTICS, child_exit_reaping_unclaimed};
