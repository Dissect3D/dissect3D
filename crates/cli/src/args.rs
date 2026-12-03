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
    /// Submit a durable job without waiting for execution.
    Run(RunArgs),
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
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
    #[arg(long, conflicts_with_all = ["model", "task", "task_version", "runtime", "variant", "input", "parameters_json"])]
    pub(crate) request: Option<std::path::PathBuf>,
    /// Select a support reference for the job.
    #[arg(long, requires = "input")]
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
    Recover { sub_id: String },
    /// List this credential's accepted jobs.
    List {
        #[arg(long)]
        limit: Option<u8>,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Inspect one accepted job.
    Show { job_id: String },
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
}

#[derive(Debug, Subcommand)]
pub(crate) enum StorageCommand {
    /// Show creator-scoped storage usage, limits, and measurement status.
    Show,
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
            .args(["execution_access", "resource_access"])
    ))]
    Authorize {
        /// Upgrade this profile's existing credential to execution-v1 grants.
        #[arg(long)]
        execution_access: bool,
        /// Add the resource-management-v1 `models.unload` grant, keeping the
        /// client identity and its existing grants.
        #[arg(long)]
        resource_access: bool,
    },
    /// Read this profile's authentication status.
    Status,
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
