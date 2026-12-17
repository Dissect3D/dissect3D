//! Local write-failure tests for execution recovery records and receipts.
//!
//! Real profiles on temporary roots; the `#[cfg(test)]` write seam injects a
//! failed file `fsync` (`BeforeRename`) or a failed directory `fsync` after a
//! visible rename (`AfterRename`). A fresh profile and lock stand in for a
//! restarted CLI.

use crate::commands::execution::submit::{
    persist_fresh_execution_record, save_execution_receipt_or_cr_cs_01,
};
use crate::connection::Profile;
use crate::submissions::execution::PendingExecutionRecord;
use crate::submissions::write_faults::{RecordWriteFault, arm};
use crate::submissions::{AnyPendingRecord, RecordError, SubmissionRecords};
use dissect3d_api::{
    ClientId, ExecutionAcceptance, ExecutionJobSnapshot, IdempotencyKey, InstallationId,
    JOB_CONTRACT, JobId, SubmissionId, decode_execution_json, decode_execution_request,
    encode_execution_request,
};
use std::path::Path;

const SUBMIT_REQUEST: &str = r#"{"api_version":"1.0","support_ref":"test.mesh-copy@fixture-r2","task":{"id":"dissect3d.test.mesh-copy","version":"1.0"},"inputs":{"mesh":[{"input_id":"inp_11111111111111111111111111111111"}]},"parameters":{},"required_features":["job_execution.we-0.1"],"evaluation_consent":false}"#;

fn fixture_snapshot() -> ExecutionJobSnapshot {
    decode_execution_json(
        include_bytes!("../../../../api/tests/fixtures/execution-snapshot.json"),
        262_144,
    )
    .unwrap()
}

fn source_job_id() -> JobId {
    JobId::parse("job_00000000000000000000000000000001").unwrap()
}

fn submit_record() -> PendingExecutionRecord {
    let request = decode_execution_request(SUBMIT_REQUEST.as_bytes()).unwrap();
    let body = String::from_utf8(encode_execution_request(&request).unwrap()).unwrap();
    PendingExecutionRecord {
        record_version: "1.1".into(),
        sub_id: SubmissionId::parse("sub_51515151515151515151515151515151").unwrap(),
        installation_id: InstallationId::parse("ins_11111111111111111111111111111111").unwrap(),
        client_id: ClientId::parse("cli_11111111111111111111111111111111").unwrap(),
        operation: "jobs.submit".into(),
        key: IdempotencyKey::parse("submit-fault-key-1").unwrap(),
        job_contract: JOB_CONTRACT.into(),
        request_body_utf8: Some(body),
        source_job_id: None,
        // The resolved fixture input is the identity the engine would bind.
        input_identities: fixture_snapshot().resolved.inputs["mesh"].clone(),
        receipt: None,
    }
}

fn retry_record() -> PendingExecutionRecord {
    PendingExecutionRecord {
        record_version: "1.1".into(),
        sub_id: SubmissionId::parse("sub_52525252525252525252525252525252").unwrap(),
        installation_id: InstallationId::parse("ins_11111111111111111111111111111111").unwrap(),
        client_id: ClientId::parse("cli_11111111111111111111111111111111").unwrap(),
        operation: "jobs.retry".into(),
        key: IdempotencyKey::parse("retry-fault-key-1").unwrap(),
        job_contract: JOB_CONTRACT.into(),
        request_body_utf8: None,
        source_job_id: Some(source_job_id()),
        input_identities: Vec::new(),
        receipt: None,
    }
}

fn acceptance_for(record: &PendingExecutionRecord) -> ExecutionAcceptance {
    ExecutionAcceptance {
        api_version: "1.0".into(),
        accepted: true,
        job_id: JobId::parse("job_00000000000000000000000000000002").unwrap(),
        replayed: false,
        acceptance_sequence: 2,
        snapshot_revision: 1,
        resolved: fixture_snapshot().resolved,
        job_contract: JOB_CONTRACT.into(),
        retry_of: record.source_job_id.clone(),
    }
}

/// Load the record the way a restarted CLI would: a new profile handle and lock.
fn reload(config: &Path, sub_id: &SubmissionId) -> Result<PendingExecutionRecord, RecordError> {
    let profile = Profile::open(config).unwrap();
    let records = SubmissionRecords::lock(&profile)?;
    match records.load_any(sub_id)? {
        AnyPendingRecord::Execution(record) => Ok(record),
        _ => panic!("expected a 1.1 execution record"),
    }
}

fn assert_same_identity(loaded: &PendingExecutionRecord, record: &PendingExecutionRecord) {
    assert_eq!(loaded.sub_id, record.sub_id);
    assert_eq!(loaded.operation, record.operation);
    assert_eq!(loaded.key, record.key);
    assert_eq!(
        loaded.request_body_utf8.as_deref().map(str::as_bytes),
        record.request_body_utf8.as_deref().map(str::as_bytes)
    );
    assert_eq!(loaded.input_identities, record.input_identities);
    assert_eq!(loaded.source_job_id, record.source_job_id);
}

/// Accept `record`, inject `fault` into the receipt write, and return the
/// record a restarted CLI loads afterwards.
fn receipt_write_with_fault(
    record: &PendingExecutionRecord,
    fault: RecordWriteFault,
) -> PendingExecutionRecord {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("profile.json");
    let profile = Profile::open(&config).unwrap();
    let lease = persist_fresh_execution_record(&profile, record)
        .ok()
        .unwrap();
    let acceptance = acceptance_for(record);

    arm(fault, 1);
    let error = save_execution_receipt_or_cr_cs_01(record, &acceptance, |record, receipt| {
        lease.save_receipt(record, receipt)
    })
    .err()
    .unwrap();
    drop(lease);
    drop(profile);

    assert_eq!(error.exit_code, 19, "{fault:?}");
    assert_eq!(error.category, "recovery_storage_failed");
    let context = error.context.as_deref().unwrap();
    assert_eq!(context.accepted, Some(serde_json::Value::Bool(true)));
    let data = context.data.as_ref().unwrap();
    assert_eq!(data["receipt_confirmed"], true);
    assert_eq!(data["sub_id"], record.sub_id.as_str());
    assert_eq!(data["job_id"], acceptance.job_id.as_str());

    let loaded = reload(&config, &record.sub_id).unwrap();
    assert_same_identity(&loaded, record);
    loaded
}

#[test]
fn f1_fresh_record_write_failure_exits_6_and_leaves_no_record() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("profile.json");
    let profile = Profile::open(&config).unwrap();
    let record = submit_record();

    arm(RecordWriteFault::BeforeRename, 1);
    let error = persist_fresh_execution_record(&profile, &record)
        .err()
        .unwrap();
    drop(profile);

    assert_eq!(error.exit_code, 6);
    assert!(matches!(
        reload(&config, &record.sub_id),
        Err(RecordError::Missing)
    ));
}

#[test]
fn f2_receipt_write_failure_before_rename_keeps_the_receiptless_record() {
    let record = submit_record();
    let loaded = receipt_write_with_fault(&record, RecordWriteFault::BeforeRename);
    assert!(loaded.receipt.is_none());
}

#[test]
fn f3_receipt_write_failure_after_rename_keeps_the_visible_receipt() {
    let record = submit_record();
    let loaded = receipt_write_with_fault(&record, RecordWriteFault::AfterRename);
    assert_eq!(loaded.receipt, Some(acceptance_for(&record)));
}

#[test]
fn f4_retry_record_keeps_source_and_retry_of_through_both_faults() {
    let record = retry_record();

    let before = receipt_write_with_fault(&record, RecordWriteFault::BeforeRename);
    assert!(before.receipt.is_none());
    assert_eq!(before.source_job_id, Some(source_job_id()));

    let after = receipt_write_with_fault(&record, RecordWriteFault::AfterRename);
    let receipt = after.receipt.unwrap();
    assert_eq!(receipt.retry_of, Some(source_job_id()));
    assert_eq!(after.source_job_id, Some(source_job_id()));
}
