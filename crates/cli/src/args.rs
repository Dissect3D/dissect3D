//! Closed command grammar for implemented client-owned operations.
//!
//! Keeping this parser limited to implemented local commands makes unsupported
//! service actions fail at the CLI boundary instead of appearing accepted.

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "dissect3d",
    version,
    about = "Local 3D model engine client",
    disable_version_flag = true
)]
pub(crate) struct Cli {
    // Global output selection is parsed before configuration so malformed
    // arguments can still honor a caller's request for machine-readable errors.
    #[arg(long, global = true, help = "Write one structured JSON response")]
    pub(crate) json: bool,
    #[arg(long, global = true, help = "Never prompt for a missing choice")]
    pub(crate) non_interactive: bool,
    #[arg(long, global = true, help = "Show the CLI version")]
    pub(crate) version: bool,
    #[arg(long, global = true, value_name = "MS")]
    pub(crate) connect_timeout_ms: Option<u64>,
    #[arg(long, global = true, value_name = "MS")]
    pub(crate) read_timeout_ms: Option<u64>,
    #[arg(long, global = true, value_name = "COUNT")]
    pub(crate) read_attempts: Option<u64>,
    #[arg(long, global = true, value_name = "MS")]
    pub(crate) start_timeout_ms: Option<u64>,
    #[arg(long, global = true, value_name = "MS")]
    pub(crate) stop_timeout_ms: Option<u64>,
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Inspect and change local client preferences.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Start, inspect, or stop the selected engine.
    Engine {
        #[command(subcommand)]
        command: EngineCommand,
    },
    /// Manage this profile's engine credential.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Inspect declared models and their current non-inference state.
    Models {
        #[command(subcommand)]
        command: ModelsCommand,
    },
    /// Inspect declared runtime profiles.
    Runtimes {
        #[command(subcommand)]
        command: RuntimesCommand,
    },
    /// Inspect versioned support-specific tasks.
    Tasks {
        #[command(subcommand)]
        command: TasksCommand,
    },
    /// Submit and inspect durable queued work.
    Jobs {
        #[command(subcommand)]
        command: JobsCommand,
    },
    /// Inspect and safely download committed results.
    Results {
        #[command(subcommand)]
        command: ResultsCommand,
    },
    /// Inspect creator-scoped storage usage and engine capacity constraints.
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
    /// List, inspect and observe this profile's durable engine operations.
    Operations {
        #[command(subcommand)]
        command: OperationsCommand,
    },
    /// Submit a durable job without waiting for execution.
    Run(Box<RunArgs>),
}

/// Engine-owned operations. Stopping observation never stops the operation.
#[derive(Debug, Subcommand)]
pub(crate) enum OperationsCommand {
    /// List this profile's operations, newest first.
    List {
        /// Only operations of this kind, for example `models.prepare`.
        #[arg(long)]
        kind: Option<String>,
        /// Only operations in this state.
        #[arg(long, value_parser = ["queued", "running", "succeeded", "failed", "interrupted"])]
        state: Option<String>,
        #[arg(long)]
        limit: Option<u16>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show one operation this profile created.
    Show { operation_id: String },
    /// Follow one operation until it ends; leaving early keeps it running in the engine.
    Watch {
        operation_id: String,
        /// Stop observing after MS milliseconds; the operation keeps running (1,000..=86,400,000).
        #[arg(long = "observe-timeout-ms", value_name = "MS")]
        observe_timeout_ms: Option<String>,
    },
}

/// How a preparation command reads an upstream acquisition credential. The
/// secret is never accepted as a command-line value.
#[derive(Debug, Args)]
pub(crate) struct AcquisitionCredentialArgs {
    /// Read the upstream acquisition credential from an owner-private file (at most 4,096 bytes).
    #[arg(
        long = "acquisition-credentials-file",
        value_name = "PATH",
        conflicts_with = "acquisition_credentials_stdin"
    )]
    pub(crate) acquisition_credentials_file: Option<std::path::PathBuf>,
    /// Read the upstream acquisition credential as one line from standard input.
    #[arg(long = "acquisition-credentials-stdin")]
    pub(crate) acquisition_credentials_stdin: bool,
}

/// Options shared by every preparation and verification command.
#[derive(Debug, Args)]
pub(crate) struct PreparationRunArgs {
    /// Consent to qualification of a profile without tested support evidence.
    #[arg(long = "allow-evaluation")]
    pub(crate) allow_evaluation: bool,
    /// Return the accepted operation ID without observing it.
    #[arg(long, conflicts_with = "observe_timeout_ms")]
    pub(crate) detach: bool,
    /// Stop observing after MS milliseconds; the operation keeps running (1,000..=86,400,000).
    #[arg(long = "observe-timeout-ms", value_name = "MS")]
    pub(crate) observe_timeout_ms: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct ModelPreparationArgs {
    /// Accept the selected integration's current license terms and confirm permitted use.
    #[arg(long)]
    pub(crate) accept_license: bool,
    /// The model to prepare.
    pub(crate) selector: String,
    /// Select the runtime profile.
    #[arg(long)]
    pub(crate) runtime: Option<String>,
    /// Select the declared variant.
    #[arg(long)]
    pub(crate) variant: Option<String>,
    #[command(flatten)]
    pub(crate) run: PreparationRunArgs,
    #[command(flatten)]
    pub(crate) credentials: AcquisitionCredentialArgs,
}

#[derive(Debug, Args)]
pub(crate) struct ModelVerificationArgs {
    /// The model to verify.
    pub(crate) selector: String,
    /// Select the runtime profile.
    #[arg(long)]
    pub(crate) runtime: Option<String>,
    /// Select the declared variant.
    #[arg(long)]
    pub(crate) variant: Option<String>,
    #[command(flatten)]
    pub(crate) run: PreparationRunArgs,
}

#[derive(Debug, Args)]
pub(crate) struct RuntimePreparationArgs {
    /// Accept the selected integration's current license terms and confirm permitted use.
    #[arg(long)]
    pub(crate) accept_license: bool,
    /// The runtime profile to prepare.
    pub(crate) selector: String,
    #[command(flatten)]
    pub(crate) run: PreparationRunArgs,
    #[command(flatten)]
    pub(crate) credentials: AcquisitionCredentialArgs,
}

#[derive(Debug, Args)]
pub(crate) struct RuntimeVerificationArgs {
    /// The runtime profile to verify.
    pub(crate) selector: String,
    #[command(flatten)]
    pub(crate) run: PreparationRunArgs,
}

#[derive(Debug, Args)]
pub(crate) struct RemovalArgs {
    /// Exact installed identifier. Stop the local engine first.
    pub(crate) id: String,
    /// Apply the removal. Without this flag, preview only.
    #[arg(long)]
    pub(crate) yes: bool,
}

/// Arguments for unavailable model and runtime lifecycle commands.
#[derive(Debug, Args)]
pub(crate) struct DeferredLifecycleArgs {
    /// Any arguments are accepted and ignored; the command is unavailable.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
    pub(crate) rest: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Explicitly prepare the selected model before submitting the foreground job.
    #[arg(long, conflicts_with = "detach")]
    pub(crate) prepare: bool,
    /// Authorize declared network acquisition during preparation.
    #[arg(long, requires = "prepare")]
    pub(crate) allow_network_prepare: bool,
    /// Submit the job and return its durable job ID.
    #[arg(long)]
    pub(crate) detach: bool,
    /// Save completed foreground outputs to an explicit local directory.
    #[arg(long, value_name = "DIR", conflicts_with = "detach")]
    pub(crate) output: Option<std::path::PathBuf>,
    /// Stop observing after MS milliseconds without canceling the job (1,000..=86,400,000).
    #[arg(long = "observe-timeout-ms", value_name = "MS")]
    pub(crate) observe_timeout_ms: Option<String>,
    #[command(flatten)]
    pub(crate) definition: JobDefinitionArgs,
}

#[derive(Debug, Args)]
pub(crate) struct JobDefinitionArgs {
    /// Read the complete local job definition from a JSON file.
    #[arg(long, conflicts_with_all = ["model", "task", "task_version", "runtime", "variant", "input", "typed_input", "parameters_json"])]
    pub(crate) request: Option<std::path::PathBuf>,
    /// Select a support reference for the job.
    #[arg(long)]
    pub(crate) model: Option<String>,
    /// Select a task ID; pair with --task-version.
    #[arg(long, requires = "task_version", requires = "model")]
    pub(crate) task: Option<String>,
    /// Select the task version.
    #[arg(long = "task-version", requires = "task", requires = "model")]
    pub(crate) task_version: Option<String>,
    /// Select a runtime profile.
    #[arg(long, requires = "model")]
    pub(crate) runtime: Option<String>,
    /// Select a declared variant.
    #[arg(long, requires = "model")]
    pub(crate) variant: Option<String>,
    /// Capture an input as ROLE=PATH; may be repeated.
    #[arg(long = "input", value_name = "ROLE=PATH", requires = "model")]
    pub(crate) input: Vec<String>,
    /// Capture an input with a declared bare media type; may be repeated.
    #[arg(long, value_name = "ROLE=MEDIA_TYPE=PATH", requires = "model")]
    pub(crate) typed_input: Vec<String>,
    #[arg(skip)]
    pub(crate) input_positions: Vec<usize>,
    #[arg(skip)]
    pub(crate) typed_input_positions: Vec<usize>,
    /// Supply request parameters as a JSON object.
    #[arg(long = "parameters-json", value_name = "OBJECT", requires = "model")]
    pub(crate) parameters_json: Option<String>,
    /// Use this stable key to recover the same submission.
    #[arg(long = "idempotency-key", value_name = "KEY")]
    pub(crate) idempotency_key: Option<String>,
    /// Bound execution attempt duration in milliseconds (1..=86,400,000).
    #[arg(long = "execution-timeout-ms", value_name = "MS")]
    pub(crate) execution_timeout_ms: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum JobsCommand {
    /// Submit one durable job definition.
    Submit(Box<JobDefinitionArgs>),
    /// Recover the same request and key; the first attempt may already have been accepted.
    Recover {
        sub_id: String,
        /// Look up a retained submission from the selected profile using owner-read access.
        #[arg(long, value_name = "CONFIG")]
        from_profile: Option<std::path::PathBuf>,
    },
    /// List this credential's accepted jobs.
    List {
        #[arg(long)]
        limit: Option<u8>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Inspect one accepted job.
    Show { job_id: String },
    /// Inspect the retained launch observation for one accepted job.
    Observation { job_id: String },
    /// Observe an accepted job until it ends (observation-only; Ctrl+C never cancels).
    Watch {
        job_id: String,
        /// Stop observing after MS milliseconds without canceling the job (1,000..=86,400,000).
        #[arg(long = "observe-timeout-ms", value_name = "MS")]
        observe_timeout_ms: Option<String>,
    },
    /// Wait for an accepted job to finish and reflect its terminal outcome in the exit code.
    Wait {
        job_id: String,
        /// Stop waiting after MS milliseconds without canceling the job (1,000..=86,400,000).
        #[arg(long = "observe-timeout-ms", value_name = "MS")]
        observe_timeout_ms: Option<String>,
    },
    /// Request cancellation of an accepted job without fabricating cleanup completion.
    Cancel { job_id: String },
    /// Explicitly create a new linked job retrying a terminal job's exact inputs and configuration.
    Retry {
        job_id: String,
        /// Use this stable key to recover the same retry request.
        #[arg(long = "idempotency-key", value_name = "KEY")]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ResultsCommand {
    /// List this credential's committed results.
    List {
        #[arg(long)]
        limit: Option<u8>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Show the exact immutable manifest for one committed result.
    Show { result_id: String },
    /// Verify and save one committed result's files and manifest into DIR.
    Download {
        result_id: String,
        #[arg(long, value_name = "DIR")]
        output: std::path::PathBuf,
    },
    /// Explicitly delete one published result and its manifest and artifact files.
    Delete(ResultDeleteArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ResultDeleteArgs {
    /// The published result to delete.
    pub(crate) result_id: String,
    /// Confirm deletion without prompting.
    #[arg(long)]
    pub(crate) yes: bool,
    /// Stop observing after MS milliseconds; the engine keeps the operation (1,000..=86,400,000).
    #[arg(long = "observe-timeout-ms", value_name = "MS")]
    pub(crate) observe_timeout_ms: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct InputDeleteArgs {
    /// The captured input to delete.
    pub(crate) input_id: String,
    /// Confirm deletion without prompting.
    #[arg(long)]
    pub(crate) yes: bool,
    /// Stop observing after MS milliseconds; the engine keeps the operation (1,000..=86,400,000).
    #[arg(long = "observe-timeout-ms", value_name = "MS")]
    pub(crate) observe_timeout_ms: Option<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum StorageInputsCommand {
    /// Explicitly delete one captured input file.
    Delete(InputDeleteArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum StorageCommand {
    /// Show or change retention of completed jobs' captured inputs. Expiry prevents reuse.
    #[command(group(clap::ArgGroup::new("change").args(["days", "keep"])))]
    Retention {
        /// Expire eligible copies after this many days.
        #[arg(long, conflicts_with = "keep", value_parser = clap::value_parser!(u32).range(1..=3650))]
        days: Option<u32>,
        /// Disable automatic expiry for these copies.
        #[arg(long)]
        keep: bool,
        /// Apply the change with the local engine stopped.
        #[arg(long, requires = "change")]
        yes: bool,
    },
    /// Show creator-scoped storage usage, limits, and measurement status.
    Show,
    /// Inspect and explicitly manage captured inputs.
    Inputs {
        #[command(subcommand)]
        command: StorageInputsCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ModelsCommand {
    /// List support records.
    List {
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        task_version: Option<String>,
        #[arg(long)]
        limit: Option<u8>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Inspect one support record.
    Show {
        selector: String,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        task_version: Option<String>,
        #[arg(long)]
        runtime: Option<String>,
        #[arg(long)]
        variant: Option<String>,
    },
    /// List loaded models (currently empty until worker support exists).
    Loaded {
        #[arg(long)]
        limit: Option<u8>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Acquire, verify and activate a model installation in the engine.
    Prepare(Box<ModelPreparationArgs>),
    /// Check a model installation and record its readiness.
    Verify(Box<ModelVerificationArgs>),
    /// Not available yet.
    Update(DeferredLifecycleArgs),
    /// Not available yet.
    Repair(DeferredLifecycleArgs),
    /// Preview or remove a local installation and its unshared files.
    Remove(RemovalArgs),
    /// Release loaded model memory, keeping installed files.
    #[command(group(
        clap::ArgGroup::new("target")
            .required(true)
            .args(["selector", "all"])
    ))]
    Unload {
        /// The model to unload.
        selector: Option<String>,
        /// Unload every loaded model.
        #[arg(long)]
        all: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RuntimesCommand {
    /// List runtime profiles.
    List {
        #[arg(long)]
        limit: Option<u8>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Inspect one runtime profile.
    Show { selector: String },
    /// Acquire, verify and activate a runtime realization in the engine.
    Prepare(Box<RuntimePreparationArgs>),
    /// Check a runtime realization and record its readiness.
    Verify(Box<RuntimeVerificationArgs>),
    /// Not available yet.
    Update(DeferredLifecycleArgs),
    /// Not available yet.
    Repair(DeferredLifecycleArgs),
    /// Preview or remove a local installation and its unshared files.
    Remove(RemovalArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum TasksCommand {
    /// List support-specific task bindings.
    List {
        #[arg(long)]
        support: Option<String>,
        #[arg(long)]
        limit: Option<u8>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Inspect one task key or binding ID.
    Show {
        selector: String,
        #[arg(long = "task-version")]
        task_version: Option<String>,
        #[arg(long)]
        support: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum EngineCommand {
    /// Start the configured engine and wait for its native readiness probe.
    Start,
    /// Inspect the selected engine without starting it.
    Status,
    /// Read authenticated engine capabilities.
    Info,
    /// Stop the selected engine after the durable stop operation is available.
    Stop,
    /// Check for a newer Dissect3D release without modifying the installation.
    CheckUpdates {
        /// Bypass the 24-hour cache and 15-minute failure backoff (never bypasses opt-out or -dev).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuthCommand {
    /// Enroll this profile with the selected engine.
    Setup {
        /// Request the four queued-submission grants for a new empty profile.
        #[arg(long, conflicts_with = "execution_access")]
        submission_access: bool,
        /// Request the execution-v1 grants for a new empty profile.
        #[arg(long, conflicts_with = "submission_access")]
        execution_access: bool,
    },
    /// Explicitly reauthorize this profile's existing client identity.
    #[command(group(
        clap::ArgGroup::new("access")
            .required(true)
            .args([
                "execution_access",
                "resource_access",
                "preparation_access",
                "storage_delete_access",
                "owner_read"
            ])
    ))]
    Authorize {
        /// Upgrade this profile's existing credential to execution-v1 grants.
        #[arg(long)]
        execution_access: bool,
        /// Add the resource-management-v1 `models.unload` grant, keeping the
        /// client identity and its existing grants.
        #[arg(long)]
        resource_access: bool,
        /// Add the preparation-v1 grants (prepare and verify models and runtimes).
        #[arg(long)]
        preparation_access: bool,
        /// Also add the separate `evaluation.qualify` grant; requires --preparation-access.
        #[arg(long, requires = "preparation_access")]
        qualification_access: bool,
        /// Add the separate `storage.delete.v1` bundle granting result and input deletion.
        #[arg(long)]
        storage_delete_access: bool,
        /// Read all jobs and outputs on this owner's installation until credential revocation.
        #[arg(long)]
        owner_read: bool,
        /// Approve owner-wide read authority for the selected client.
        #[arg(long, requires = "owner_read")]
        yes: bool,
    },
    /// Read this profile's authentication status.
    Status,
    /// Export the bearer secret of the enrolled DISSECT3D_CONFIG_FILE profile to a trusted app.
    Connection {
        /// Confirm that the calling application exclusively owns the receiving pipe.
        #[arg(long, required = true)]
        pipe: bool,
    },
    /// Confirm the selected installation's first trust pin for this profile.
    VerifyTrust {
        /// Approve saving the trust pin verified through native local discovery.
        #[arg(long)]
        yes: bool,
    },
    /// Revoke this profile's own credential.
    Revoke,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Show effective preferences and their sources.
    Show,
    /// Read one preference or connection reference.
    Get { key: String },
    /// Store a preference or connection reference override.
    Set { key: String, value: String },
    /// Remove a stored override.
    Unset { key: String },
}
