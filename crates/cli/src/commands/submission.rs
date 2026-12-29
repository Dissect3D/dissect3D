//! Durable queued-submission records and submission/recovery.

mod control;
use control::SubmissionControl;

use super::execution::request::ExecutionRequest;
use dissect3d_api::{EngineInfo, IdempotencyKey, InputRef, encode_job_request};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, serde::Serialize)]
pub(crate) struct SubmissionSuccess {
    pub(crate) sub_id: Option<dissect3d_api::SubmissionId>,
    #[serde(flatten)]
    pub(crate) receipt: dissect3d_api::AcceptanceReceipt,
}

async fn submit_inner(
    definition: &ExecutionRequest,
    key: IdempotencyKey,
    config: &crate::config::ConfigFile,
    config_path: &Path,
    limits: dissect3d_api::ClientLimits,
    control: &SubmissionControl,
    info: EngineInfo,
) -> Result<SubmissionSuccess, super::CommandError> {
    use crate::submissions::{PendingSubmission, SubmissionRecords};
    use dissect3d_api::{
        ModelLookup, ObservationScope, PageQuery, SubmissionId, SubmittedTask, TaskKey,
        TaskListQuery,
    };

    let root = super::data_root(config, config_path).ok_or_else(|| {
        failure(
            "engine_unavailable",
            "Configure an engine connection before submitting",
            3,
            Some(false),
            None,
        )
    })?;
    let profile = crate::connection::Profile::open(config_path).map_err(before_connection_error)?;
    let engine = profile
        .connection(&root, limits.connect_timeout, limits)
        .map_err(before_connection_error)?;
    let credential = profile
        .credential_snapshot(config, &engine)
        .map_err(before_connection_error)?;
    let installation_id = credential.installation_id.clone();
    let client_id = credential.client_id.clone();
    let client = engine.client(credential).map_err(before_connection_error)?;
    {
        control.checkpoint().await?;
        require_operations(&info)?;
        let mut model_selector = definition.model.clone();
        let declared = if definition.task.is_none() {
            let model = client
                .model(ModelLookup {
                    selector: definition.model.clone(),
                    ..Default::default()
                })
                .await
                .map_err(before_client_error)?;
            // Discover the complete task identity before applying selection selectors.
            model_selector = model.item.summary.support_ref;
            let tasks = client
                .tasks(TaskListQuery {
                    page: PageQuery {
                        limit: Some(2),
                        cursor: None,
                    },
                    support_ref: Some(model_selector.clone()),
                })
                .await
                .map_err(before_client_error)?;
            if tasks.next_cursor.is_some() {
                return Err(definition_error());
            }
            tasks
                .items
                .into_iter()
                .map(|task| SubmittedTask {
                    id: task.task.id().to_owned(),
                    version: task.task.version().to_owned(),
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let task = definition
            .select_task(&declared)
            .map_err(|_| definition_error())?;
        definition
            .validate_selected_task(task.clone())
            .map_err(|_| definition_error())?;
        let selected = client
            .model(ModelLookup {
                selector: model_selector.clone(),
                task: Some(TaskKey::new(&task.id, &task.version).map_err(|_| definition_error())?),
                runtime_ref: definition.runtime.clone(),
                variant: definition.variant.clone(),
            })
            .await
            .map_err(before_client_error)?;
        let summary = selected.item.summary;
        let [observation] = summary.observations.as_slice() else {
            return Err(before_client_error(
                dissect3d_api::ClientError::InvalidResponse,
            ));
        };
        let selection = &observation.selection;
        if observation.scope != ObservationScope::Selection
            || (definition.task.is_none() && summary.support_ref != model_selector)
            || selection["support_ref"] != summary.support_ref
            || selection["task"] != serde_json::json!(task)
            || selection["runtime_ref"].as_str().is_none_or(str::is_empty)
            || selection["variant"].as_str().is_none_or(str::is_empty)
            || definition
                .variant
                .as_ref()
                .is_some_and(|variant| selection["variant"] != *variant)
        {
            return Err(before_client_error(
                dissect3d_api::ClientError::InvalidResponse,
            ));
        }
        // Open and validate every selected regular file before the first upload.
        let inputs = definition.open_inputs().map_err(|_| definition_error())?;
        let mut references: BTreeMap<String, Vec<InputRef>> = BTreeMap::new();
        let mut identities = Vec::new();
        for input in inputs {
            control.checkpoint().await?;
            let receipt = client
                .create_input(
                    tokio::fs::File::from_std(input.file),
                    input.length,
                    input.media_type,
                )
                .await
                .map_err(before_client_error)?;
            references.entry(input.role).or_default().push(InputRef {
                input_id: receipt.identity.input_id.clone(),
            });
            identities.push(receipt.identity);
        }
        let request = definition.to_job_request(task, references);
        let body = encode_job_request(&request).map_err(|_| definition_error())?;
        let record = PendingSubmission {
            record_version: "1.0".into(),
            sub_id: SubmissionId::parse(format!("sub_{}", random_hex()?))
                .map_err(|_| definition_error())?,
            installation_id,
            client_id,
            operation: "jobs.submit".into(),
            key,
            request_body_utf8: String::from_utf8(body).map_err(|_| definition_error())?,
            input_identities: identities,
            receipt: None,
        };
        control.local_id(record.sub_id.clone());
        control.checkpoint().await?;
        let record_lease = {
            let records = SubmissionRecords::lock(&profile).map_err(record_error)?;
            records.save_new(&record).map_err(record_error)?;
            records.coordinate(&record).map_err(record_error)?
        };
        send_record(&client, &record_lease, &record, control).await
    }
}

pub(crate) fn submit_with_info(
    definition: &ExecutionRequest,
    key: IdempotencyKey,
    config: &crate::config::ConfigFile,
    path: &Path,
    limits: dissect3d_api::ClientLimits,
    info: EngineInfo,
) -> Result<SubmissionSuccess, super::CommandError> {
    let runtime = super::tokio_runtime();
    let (control, signal) = SubmissionControl::new(&runtime)?;
    runtime.block_on(control.run(
        signal,
        submit_inner(definition, key, config, path, limits, &control, info),
    ))
}

pub(crate) fn recover(
    id: &str,
    config: &crate::config::ConfigFile,
    path: &Path,
    limits: dissect3d_api::ClientLimits,
) -> Result<SubmissionSuccess, super::CommandError> {
    use crate::submissions::SubmissionRecords;
    let runtime = super::tokio_runtime();
    let (control, signal) = SubmissionControl::new(&runtime)?;
    runtime.block_on(control.run(signal, async {
        let id = dissect3d_api::SubmissionId::parse(id).map_err(|_| definition_error())?;
        let profile = SubmissionRecords::open_existing(path).map_err(record_error)?;
        let (record, record_lease) = {
            let records = SubmissionRecords::lock(&profile).map_err(|error| {
                let mut failure = record_error(error);
                if error == crate::submissions::RecordError::Busy {
                    failure.context.get_or_insert_with(Default::default).accepted = Some(serde_json::Value::Null);
                }
                failure
            })?;
            let record = records.load(&id).map_err(record_error)?;
            control.local_id(id);
            if let Some(receipt) = &record.receipt {
                control.accepted(receipt.clone());
            } else {
                control.recovering_unknown();
            }
            let record_lease = records.coordinate(&record).map_err(record_error)?;
            (record, record_lease)
        };
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "Explicit recovery may FIRST accept a job; it repeats the stored request and key without reading or uploading source files."
        );
        let root = super::data_root(config, path).ok_or_else(|| failure(
            "engine_unavailable", "Configure the original engine connection before recovery",
            3, Some(false), None,
        ))?;
        let engine = profile.connection(&root, limits.connect_timeout, limits).map_err(before_connection_error)?;
        let credential = profile.credential_snapshot(config, &engine).map_err(before_connection_error)?;
        if credential.installation_id != record.installation_id || credential.client_id != record.client_id {
            return Err(failure(
                "recovery_identity_mismatch", "Recovery requires the original installation and credential",
                5, Some(false), None,
            ));
        }
        let client = engine.client(credential).map_err(before_connection_error)?;
        send_record(&client, &record_lease, &record, &control).await
    }))
}

async fn send_record(
    client: &dissect3d_api::Client,
    records: &crate::submissions::SubmissionRecordLease<'_>,
    record: &crate::submissions::PendingSubmission,
    control: &SubmissionControl,
) -> Result<SubmissionSuccess, super::CommandError> {
    let request = dissect3d_api::decode_job_request(record.request_body_utf8.as_bytes())
        .map_err(|_| record_error(crate::submissions::RecordError::Invalid))?;
    let receipt = match client
        .submit_job_observed(&record.key, &request, || control.begin_send())
        .await
    {
        Ok(receipt) => receipt,
        Err(dissect3d_api::SubmissionClientError::CancelledBeforeSend) => {
            return control.interrupt_outcome();
        }
        Err(error) => {
            if let dissect3d_api::SubmissionClientError::Rejected(rejection) = &error {
                control.rejected_by(rejection.error.code);
            }
            return Err(send_error(error, &record.sub_id));
        }
    };
    control.accepted(receipt.clone());
    let data = SubmissionSuccess {
        sub_id: Some(record.sub_id.clone()),
        receipt: receipt.clone(),
    };
    if records.save_receipt(record, receipt).is_err() {
        return Err(unsaved_receipt_error(&data));
    }
    Ok(data)
}

/// Report a failed local receipt save after engine acceptance, including
/// the known `sub_id` and `job_id`.
fn unsaved_receipt_error(data: &SubmissionSuccess) -> super::CommandError {
    super::CommandError::recovery_save_failure(
        super::RequestAcceptance::Accepted { operation_id: None },
        "The job was accepted, but its local receipt could not be saved",
        serde_json::json!({"sub_id": data.sub_id, "job_id": data.receipt.job_id}),
    )
}

fn random_hex() -> Result<String, super::CommandError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| definition_error())?;
    Ok(super::hex(&bytes))
}

fn require_operations(info: &dissect3d_api::EngineInfo) -> Result<(), super::CommandError> {
    let Some(capability) = &info.submission else {
        return Err(failure(
            "operation_unavailable",
            "Durable submission is unavailable on this engine",
            5,
            Some(false),
            None,
        ));
    };
    if capability.version != dissect3d_api::SUBMISSION_CAPABILITY_VERSION
        || capability.dispatch_enabled
    {
        return Err(failure(
            "incompatible",
            "The engine submission capability is incompatible",
            5,
            Some(false),
            None,
        ));
    }
    for operation in ["inputs.create", "jobs.submit"] {
        if !capability.operations.iter().any(|value| value == operation) {
            return Err(failure(
                "operation_unavailable",
                "Durable submission is unavailable on this engine",
                5,
                Some(false),
                None,
            ));
        }
        if !info
            .granted_operations
            .iter()
            .any(|value| value == operation)
        {
            return Err(failure(
                "unauthorized",
                "This credential lacks submission access",
                4,
                Some(false),
                None,
            ));
        }
    }
    Ok(())
}

pub(crate) fn record_error(error: crate::submissions::RecordError) -> super::CommandError {
    use crate::submissions::RecordError;
    if error == RecordError::RecordBusy {
        return failure(
            "profile_busy",
            "This submission is in use by another process; retry the same record",
            2,
            None,
            None,
        );
    }
    let (category, message) = match error {
        RecordError::Missing => (
            "recovery_record_unavailable",
            "No local recovery record exists for this submission ID",
        ),
        RecordError::Invalid => (
            "recovery_record_invalid",
            "The local recovery record is malformed or inconsistent",
        ),
        RecordError::Capacity => (
            "local_capacity_rejected",
            "The protected recovery record budget is exhausted",
        ),
        RecordError::Storage => (
            "local_storage_unavailable",
            "Protected recovery storage is unavailable",
        ),
        RecordError::Busy => (
            "profile_busy",
            "The selected profile is busy; retry the command",
        ),
        RecordError::RecordBusy => unreachable!("handled above"),
    };
    failure(category, message, 2, Some(false), None)
}

fn definition_error() -> super::CommandError {
    failure(
        "usage_error",
        "The local job definition, task choice or selected input is invalid",
        2,
        Some(false),
        None,
    )
}

fn before_connection_error(error: crate::connection::ConnectionError) -> super::CommandError {
    let mut error = super::CommandError::connection(error);
    error.context.get_or_insert_with(Default::default).accepted =
        Some(serde_json::Value::Bool(false));
    error
}

pub(super) fn before_client_error(error: dissect3d_api::ClientError) -> super::CommandError {
    if let dissect3d_api::ClientError::Rejected(code) = error {
        return rejected_error(code, None);
    }
    let mut error = super::api_error(error);
    error.context.get_or_insert_with(Default::default).accepted =
        Some(serde_json::Value::Bool(false));
    error
}

fn send_error(
    error: dissect3d_api::SubmissionClientError,
    id: &dissect3d_api::SubmissionId,
) -> super::CommandError {
    use dissect3d_api::SubmissionClientError;
    let (mut result, correlation_id) = match error {
        SubmissionClientError::BeforeSend(error) => (before_client_error(error), None),
        SubmissionClientError::CancelledBeforeSend => (
            failure(
                "interrupted_not_submitted",
                "Interrupted before submitting a job",
                18,
                Some(false),
                None,
            ),
            None,
        ),
        SubmissionClientError::Uncertain { correlation_id } => (
            failure(
                "submission_uncertain",
                "Submission may have been accepted; use explicit jobs recover with this submission ID",
                15,
                None,
                None,
            ),
            correlation_id,
        ),
        SubmissionClientError::Rejected(error) => (
            rejected_error(error.error.code, Some(id)),
            Some(error.error.correlation_id),
        ),
    };
    result.context.get_or_insert_with(Default::default).data = Some(serde_json::json!({
        "sub_id": id, "correlation_id": correlation_id,
    }));
    result
}

fn failure(
    category: &'static str,
    message: &'static str,
    exit_code: i32,
    accepted: Option<bool>,
    data: Option<serde_json::Value>,
) -> super::CommandError {
    super::CommandError {
        category,
        message,
        exit_code,
        context: Some(Box::new(super::CommandErrorContext {
            accepted: accepted.map(serde_json::Value::Bool),
            data,
            operation_id: None,
            raw_data: None,
            ..Default::default()
        })),
    }
}

fn rejected_error(
    code: dissect3d_api::ErrorCode,
    id: Option<&dissect3d_api::SubmissionId>,
) -> super::CommandError {
    use dissect3d_api::ErrorCode;
    let category = match code {
        ErrorCode::Unauthorized => "unauthorized",
        ErrorCode::Forbidden => "forbidden",
        ErrorCode::OriginDenied => "origin_denied",
        ErrorCode::HostDenied => "host_denied",
        ErrorCode::InvalidRequest => "invalid_request",
        ErrorCode::IdempotencyConflict => "idempotency_conflict",
        ErrorCode::StoreIncompatible => "store_incompatible",
        ErrorCode::TransferLimit => "transfer_limit",
        ErrorCode::EngineRecovering => "engine_recovering",
        ErrorCode::PersistenceUnavailable => "persistence_unavailable",
        ErrorCode::StorageUnavailable => "storage_unavailable",
        ErrorCode::RequiredFeatureUnsupported => "required_feature_unsupported",
        ErrorCode::IncompatibleContract => "incompatible_contract",
        ErrorCode::OperationUnavailable => "operation_unavailable",
        ErrorCode::NotFound => "not_found",
        ErrorCode::AmbiguousSelection => "ambiguous_selection",
        ErrorCode::InventoryCursorExpired => "inventory_cursor_expired",
        ErrorCode::Busy => "busy",
        ErrorCode::InputUnavailable => "input_unavailable",
        ErrorCode::NotPrepared => "not_prepared",
        ErrorCode::IncompatibleProfile => "incompatible_profile",
        ErrorCode::JobCursorExpired => "job_cursor_expired",
        ErrorCode::DataDeleted => "data_deleted",
        ErrorCode::LengthRequired => "length_required",
        ErrorCode::PayloadTooLarge => "payload_too_large",
        ErrorCode::UnsupportedMediaType => "unsupported_media_type",
        ErrorCode::InvalidInput => "invalid_input",
        ErrorCode::UnsupportedParameter => "unsupported_parameter",
        ErrorCode::CapacityExceeded => "capacity_exceeded",
        ErrorCode::EngineStopping => "engine_stopping",
        ErrorCode::StoreUnavailable => "store_unavailable",
        ErrorCode::StorageIntegrityFault => "storage_integrity_fault",
        ErrorCode::ExecutionDeadlineExceeded => "execution_deadline_exceeded",
        ErrorCode::WorkerProtocolError => "worker_protocol_error",
        ErrorCode::WorkerLaunchFailed => "worker_launch_failed",
        ErrorCode::WorkerFailed => "worker_failed",
        ErrorCode::CleanupUnconfirmed => "cleanup_unconfirmed",
        ErrorCode::JobNotTerminal => "job_not_terminal",
        ErrorCode::RetryPrerequisiteUnavailable => "retry_prerequisite_unavailable",
        ErrorCode::ArtifactUnavailable => "artifact_unavailable",
        ErrorCode::OperationCursorExpired => "operation_cursor_expired",
        ErrorCode::LicenseAcceptanceRequired => "license_acceptance_required",
        ErrorCode::EvaluationConsentRequired => "evaluation_consent_required",
        ErrorCode::AcquisitionPrerequisiteMissing => "acquisition_prerequisite_missing",
        ErrorCode::AlreadyPrepared => "already_prepared",
        ErrorCode::IntegrityCheckFailed => "integrity_check_failed",
        ErrorCode::ActiveExecutionProtected => "active_execution_protected",
        ErrorCode::ReferenceProtected => "reference_protected",
    };
    let exit = match code {
        ErrorCode::Unauthorized
        | ErrorCode::Forbidden
        | ErrorCode::HostDenied
        | ErrorCode::OriginDenied => 4,
        ErrorCode::OperationUnavailable | ErrorCode::IncompatibleContract => 5,
        ErrorCode::NotPrepared => 6,
        ErrorCode::Busy
        | ErrorCode::CapacityExceeded
        | ErrorCode::StorageUnavailable
        | ErrorCode::StoreUnavailable
        | ErrorCode::PersistenceUnavailable => 7,
        _ => 19,
    };
    failure(
        category,
        "The engine rejected this submission",
        exit,
        Some(false),
        id.map(|id| serde_json::json!({"sub_id": id})),
    )
}
