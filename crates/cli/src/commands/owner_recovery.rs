//! Owner-read recovery from one selected protected profile record.

use super::execution::submit::ExecutionSubmissionSuccess;
use super::execution::{execution_client_error, usage_error};
use super::{CommandError, data_root, read_unconfigured, tokio_runtime};
use crate::config::ConfigFile;
use crate::connection::Profile;
use crate::submissions::{AnyPendingRecord, SubmissionRecords};
use dissect3d_api::{
    ClientError, ClientLimits, ErrorCode, JobId, SubmissionClientError, SubmissionId,
};
use std::path::Path;

pub(crate) fn recover(
    id: &str,
    source_config: &Path,
    config: &ConfigFile,
    config_path: &Path,
    limits: ClientLimits,
) -> Result<serde_json::Value, CommandError> {
    let sub_id = SubmissionId::parse(id).map_err(|_| usage_error("Submission ID is invalid"))?;
    if !source_config.is_absolute() {
        return Err(usage_error("Source configuration path must be absolute"));
    }
    #[cfg(windows)]
    let canonical_source = std::fs::canonicalize(source_config).ok();
    #[cfg(windows)]
    let source_config = canonical_source.as_deref().unwrap_or(source_config);
    let root = data_root(config, config_path).ok_or_else(read_unconfigured("unavailable"))?;
    let source_state = Profile::state_key(source_config, &root);
    let source_profile =
        SubmissionRecords::open_existing(&source_state).map_err(super::submission::record_error)?;
    let record = SubmissionRecords::lock(&source_profile)
        .and_then(|records| records.load_any(&sub_id))
        .map_err(super::submission::record_error)?;
    let (installation, original_client, key, source, known_job) = match record {
        AnyPendingRecord::Stage3(record) => (
            record.installation_id,
            record.client_id,
            record.key,
            None,
            record.receipt.map(|receipt| receipt.job_id),
        ),
        AnyPendingRecord::Execution(record) => (
            record.installation_id,
            record.client_id,
            record.key,
            record.source_job_id,
            record.receipt.map(|receipt| receipt.job_id),
        ),
    };
    let preserve = |error| preserve_acceptance(error, &sub_id, known_job.as_ref());
    let profile = Profile::open(config_path)
        .map_err(CommandError::connection)
        .map_err(preserve)?;
    let engine = profile
        .connection(&root, limits.connect_timeout, limits)
        .map_err(CommandError::connection)
        .map_err(preserve)?;
    if installation != engine.discovery.installation_id {
        return Err(preserve(CommandError {
            category: "recovery_identity_mismatch",
            message: "The source record belongs to a different installation",
            exit_code: 5,
            context: None,
        }));
    }
    let credential = profile
        .credential_snapshot(config, &engine)
        .map_err(CommandError::connection)
        .map_err(preserve)?;
    let client = engine
        .client(credential)
        .map_err(CommandError::connection)
        .map_err(preserve)?;
    let receipt = tokio_runtime()
        .block_on(client.lookup_job_recovery(original_client, key, source))
        .map_err(lookup_error)
        .map_err(preserve)?;
    if known_job
        .as_ref()
        .is_some_and(|saved| *saved != receipt.job_id)
    {
        return Err(preserve(super::invalid_error()));
    }
    serde_json::to_value(ExecutionSubmissionSuccess {
        sub_id: Some(sub_id),
        receipt,
    })
    .map_err(|_| super::invalid_error())
}

fn preserve_acceptance(
    mut error: CommandError,
    sub_id: &SubmissionId,
    known_job: Option<&JobId>,
) -> CommandError {
    let context = error.context.get_or_insert_with(Default::default);
    context.accepted =
        Some(known_job.map_or(serde_json::Value::Null, |_| serde_json::Value::Bool(true)));
    let data = context.data.get_or_insert_with(|| serde_json::json!({}));
    data["sub_id"] = serde_json::json!(sub_id);
    if let Some(job_id) = known_job {
        data["job_id"] = serde_json::json!(job_id);
        if error.category == "submission_uncertain" {
            error.category = "recovery_lookup_unavailable";
            error.message = "The local record confirms acceptance. The engine lookup did not confirm the saved job.";
            error.exit_code = 19;
        }
    }
    error
}

fn lookup_error(error: SubmissionClientError) -> CommandError {
    match error {
        SubmissionClientError::BeforeSend(error) => execution_client_error(error),
        SubmissionClientError::Rejected(error)
            if error.error.code != ErrorCode::RetryPrerequisiteUnavailable =>
        {
            execution_client_error(ClientError::Rejected(error.error.code))
        }
        _ => CommandError {
            category: "submission_uncertain",
            message: "The original acceptance is unresolved. Repeat the owner-read lookup to check again.",
            exit_code: 15,
            context: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_preserves_only_the_local_acceptance_identity() {
        let sub_id = SubmissionId::parse("sub_11111111111111111111111111111111").unwrap();
        let job_id = JobId::parse("job_11111111111111111111111111111111").unwrap();
        let deny = || execution_client_error(ClientError::Rejected(ErrorCode::Forbidden));
        let unknown = preserve_acceptance(deny(), &sub_id, None).context.unwrap();
        assert_eq!(unknown.accepted, Some(serde_json::Value::Null));
        assert_eq!(unknown.data.unwrap(), serde_json::json!({"sub_id":sub_id}));
        let known = preserve_acceptance(deny(), &sub_id, Some(&job_id))
            .context
            .unwrap();
        assert_eq!(known.accepted, Some(serde_json::Value::Bool(true)));
        assert_eq!(
            known.data.unwrap(),
            serde_json::json!({"sub_id":sub_id,"job_id":job_id})
        );
        let uncertain = lookup_error(SubmissionClientError::Uncertain {
            correlation_id: None,
        });
        let known = preserve_acceptance(uncertain, &sub_id, Some(&job_id));
        assert_eq!(known.exit_code, 19);
        assert_eq!(known.category, "recovery_lookup_unavailable");
    }
}
