//! Storage-lifecycle deletion operations: `results.delete` and `storage.inputs.delete`.

use super::*;
use crate::{
    EngineInfo, STORAGE_LIFECYCLE_CONTRACT, StorageDeleteOperationReceipt,
    StorageDeleteOperationRequest, StorageDeleteOperationSnapshot, StorageDeleteOptions,
    StorageDeleteTarget,
};

/// Require a compatible `sl-0.1` capability that advertises `kind`.
///
/// An absent capability or a capability that does not advertise the requested
/// delete kind is `operation_unavailable`; a different contract version is an
/// incompatible contract. Callers must use this before any destructive POST.
pub(super) fn validate_storage_lifecycle_capability(
    info: &EngineInfo,
    kind: &str,
) -> Result<(), ClientError> {
    let capability = info
        .storage_lifecycle
        .as_ref()
        .ok_or(ClientError::Rejected(ErrorCode::OperationUnavailable))?;
    if capability.contract_version != STORAGE_LIFECYCLE_CONTRACT {
        return Err(ClientError::Rejected(ErrorCode::IncompatibleContract));
    }
    if !capability.supported_kinds.iter().any(|item| item == kind) {
        return Err(ClientError::Rejected(ErrorCode::OperationUnavailable));
    }
    Ok(())
}

impl Client {
    /// Verify that the connected engine advertises `storage_lifecycle` (`sl-0.1`)
    /// and supports the requested deletion `kind`.
    pub async fn require_storage_lifecycle_capability(
        &self,
        kind: &str,
    ) -> Result<EngineInfo, ClientError> {
        let info = self.info().await?;
        validate_storage_lifecycle_capability(&info, kind)?;
        Ok(info)
    }

    /// Submit a durable `results.delete` operation under one idempotency key.
    pub async fn delete_result(
        &self,
        result_id: String,
        key: IdempotencyKey,
    ) -> Result<StorageDeleteOperationReceipt, ClientError> {
        self.submit_storage_delete(StorageDeleteTarget::Result { result_id }, key)
            .await
    }

    /// Submit a durable `storage.inputs.delete` operation under one idempotency key.
    pub async fn delete_input(
        &self,
        input_id: String,
        key: IdempotencyKey,
    ) -> Result<StorageDeleteOperationReceipt, ClientError> {
        self.submit_storage_delete(StorageDeleteTarget::Input { input_id }, key)
            .await
    }

    async fn submit_storage_delete(
        &self,
        target: StorageDeleteTarget,
        key: IdempotencyKey,
    ) -> Result<StorageDeleteOperationReceipt, ClientError> {
        // The capability is a precondition of the destructive POST itself, not
        // only of an optional caller-side preflight. A missing, incompatible, or
        // kind-limited capability must never reach the mutation route.
        let kind = target.operation_kind();
        self.require_storage_lifecycle_capability(kind).await?;
        let body = StorageDeleteOperationRequest {
            api_version: API_VERSION.to_owned(),
            kind: kind.to_owned(),
            target: target.clone(),
            options: StorageDeleteOptions::default(),
            required_features: Vec::new(),
        };
        let response = self
            .http
            .post(format!("{}/v1/operations", self.base_url))
            .header(AUTHORIZATION, self.authorization()?)
            .header("Idempotency-Key", key.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&body)
            .send()
            .await
            .map_err(|_| ClientError::Transport)?;
        let status = response.status();
        let receipt: StorageDeleteOperationReceipt = self.decode_response(response).await?;
        let status_ok = if receipt.replayed {
            status == reqwest::StatusCode::OK
        } else {
            status == reqwest::StatusCode::CREATED
        };
        if !status_ok
            || receipt.api_version != API_VERSION
            || !receipt.accepted
            || receipt.kind != kind
            || receipt.target != target
        {
            return Err(ClientError::Incompatible);
        }
        Ok(receipt)
    }

    /// Read one `results.delete` or `storage.inputs.delete` operation created by this credential.
    pub async fn storage_delete_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<StorageDeleteOperationSnapshot, ClientError> {
        let snapshot: StorageDeleteOperationSnapshot = self
            .get(&format!("/v1/operations/{}", operation_id.as_str()))
            .await?;
        if snapshot.api_version != API_VERSION
            || snapshot.operation_id != operation_id
            || snapshot.kind != snapshot.target.operation_kind()
        {
            return Err(ClientError::Incompatible);
        }
        Ok(snapshot)
    }
}
