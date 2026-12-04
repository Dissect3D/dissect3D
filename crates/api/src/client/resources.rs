//! Resource-management operations: `models.unload` submission and reads.

use super::*;
use crate::{
    MODELS_UNLOAD_KIND, MaintenanceOperationReceipt, MaintenanceOperationSnapshot,
    MaintenanceOperationTarget, ModelsUnloadOptions, ModelsUnloadRequest,
};

impl Client {
    /// Ask the engine to release loaded memory for `target` under one durable
    /// idempotency key. Installed files and published results are never
    /// affected.
    pub async fn unload_models(
        &self,
        target: MaintenanceOperationTarget,
        key: IdempotencyKey,
    ) -> Result<MaintenanceOperationReceipt, ClientError> {
        let body = ModelsUnloadRequest {
            api_version: API_VERSION.to_owned(),
            kind: MODELS_UNLOAD_KIND.to_owned(),
            target: target.clone(),
            options: ModelsUnloadOptions::default(),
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
        let receipt: MaintenanceOperationReceipt = self.decode_response(response).await?;
        if receipt.api_version != API_VERSION || !receipt.accepted || receipt.target != target {
            return Err(ClientError::Incompatible);
        }
        Ok(receipt)
    }

    /// Read one `models.unload` operation created by this credential.
    pub async fn maintenance_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<MaintenanceOperationSnapshot, ClientError> {
        let snapshot: MaintenanceOperationSnapshot = self
            .get(&format!("/v1/operations/{}", operation_id.as_str()))
            .await?;
        if snapshot.api_version != API_VERSION
            || snapshot.operation_id != operation_id
            || snapshot.kind != MODELS_UNLOAD_KIND
        {
            return Err(ClientError::Incompatible);
        }
        Ok(snapshot)
    }
}
