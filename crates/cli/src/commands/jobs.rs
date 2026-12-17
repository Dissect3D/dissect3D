//! One-page private inspection through the shared engine client.

use super::execution::{ExecutionMode, detect_mode, execution_client_error};
use crate::args::JobsCommand;
use crate::config::ConfigFile;
use crate::output::CommandOutcome;
use dissect3d_api::{ClientError, ClientLimits, ErrorCode, JobId, JobsQuery};
use std::path::Path;

pub(crate) fn inspect(
    command: JobsCommand,
    config: &ConfigFile,
    path: &Path,
    limits: ClientLimits,
) -> Result<Box<serde_json::value::RawValue>, super::CommandError> {
    super::discovery::connected(config, path, limits, |client| {
        let runtime = super::tokio_runtime();
        let mode = runtime.block_on(detect_mode(&client))?;
        let raw = match (mode, command) {
            (
                ExecutionMode::Negotiated {
                    capability,
                    granted_operations,
                },
                JobsCommand::List { limit, cursor },
            ) => {
                super::execution::require_execution_ops(
                    &capability,
                    &granted_operations,
                    &["jobs.list"],
                )?;
                let page = runtime
                    .block_on(client.execution_jobs_with(&capability, JobsQuery { limit, cursor }))
                    .map_err(execution_client_error)?;
                serde_json::value::to_raw_value(&page)
            }
            (
                ExecutionMode::Negotiated {
                    capability,
                    granted_operations,
                },
                JobsCommand::Show { job_id },
            ) => {
                super::execution::require_execution_ops(
                    &capability,
                    &granted_operations,
                    &["jobs.show"],
                )?;
                let id = JobId::parse(job_id)
                    .map_err(|_| super::execution::usage_error("Job ID is invalid"))?;
                let job = runtime
                    .block_on(client.execution_job_with(&capability, &id))
                    .map_err(execution_client_error)?;
                serde_json::value::to_raw_value(&job)
            }
            (ExecutionMode::Stage3, JobsCommand::List { limit, cursor }) => {
                let page = runtime
                    .block_on(client.jobs(JobsQuery { limit, cursor }))
                    .map_err(error)?;
                serde_json::value::to_raw_value(&page)
            }
            (ExecutionMode::Stage3, JobsCommand::Show { job_id }) => {
                let id = JobId::parse(job_id).map_err(|_| super::invalid_error())?;
                let job = runtime.block_on(client.job(&id)).map_err(error)?;
                serde_json::value::to_raw_value(&job)
            }
            _ => return Err(super::invalid_error()),
        };
        raw.map_err(|_| super::invalid_error())
    })
}

fn error(problem: dissect3d_api::ClientError) -> super::CommandError {
    let mut problem = super::submission::before_client_error(problem);
    if let Some(context) = &mut problem.context {
        context.accepted = None;
    }
    problem
}

pub(crate) fn observation(
    job_id: String,
    config: &ConfigFile,
    path: &Path,
    limits: ClientLimits,
) -> Result<CommandOutcome, super::CommandError> {
    let id =
        JobId::parse(job_id).map_err(|_| super::execution::usage_error("Job ID is invalid"))?;
    super::discovery::connected(config, path, limits, |client| {
        let raw = super::tokio_runtime()
            .block_on(client.execution_job_observation(&id))
            .map_err(observation_client_error)?;
        let summary = crate::output::attempt_observation_summary(&raw, id.as_str());
        Ok(CommandOutcome::success_raw("jobs observation", raw)
            .with_job_id(id.as_str())
            .with_human_summary(summary))
    })
    .map_err(|error| match error.exit_code {
        2 | 3 | 4 | 5 | 19 => error,
        _ => super::CommandError {
            exit_code: 19,
            ..error
        },
    })
}

fn observation_client_error(problem: ClientError) -> super::CommandError {
    let exit_code = match problem {
        ClientError::Transport => 3,
        ClientError::Rejected(ErrorCode::Unauthorized | ErrorCode::Forbidden) => 4,
        ClientError::Incompatible
        | ClientError::InvalidMaterial
        | ClientError::Rejected(
            ErrorCode::OperationUnavailable | ErrorCode::IncompatibleContract,
        ) => 5,
        _ => 19,
    };
    super::CommandError {
        exit_code,
        ..execution_client_error(problem)
    }
}
