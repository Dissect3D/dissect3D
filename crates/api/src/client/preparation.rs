//! Preparation and shared durable-operation observation over pinned HTTPS.

use super::*;
use crate::{
    ACQUISITION_AUTH_HEADER, MODELS_UNLOAD_KIND, OperationListItem, OperationListQuery,
    OperationPage, OperationState, PREPARATION_CONTRACT_VERSION, PreparationCapability,
    PreparationOperationKind, PreparationOperationReceipt, PreparationOperationRequest,
    PreparationOperationSnapshot, RedactedString,
};

impl Client {
    /// Start a preparation or verification operation under one idempotency key.
    /// Acquisition authentication, when supplied for prepare, is sent only
    /// in a sensitive header on this client’s pinned engine connection.
    pub async fn create_preparation_operation(
        &self,
        body: &PreparationOperationRequest,
        key: IdempotencyKey,
        acquisition_auth: Option<(&str, &RedactedString)>,
    ) -> Result<PreparationOperationReceipt, ClientError> {
        let request = self.preparation_request(body, key, acquisition_auth)?;
        let info = self.info().await?;
        validate_preparation_capability(
            info.preparation.as_ref(),
            &info.granted_operations,
            body.kind,
        )?;
        let response = self
            .http
            .execute(request)
            .await
            .map_err(|_| ClientError::Transport)?;
        let status = response.status();
        let receipt: PreparationOperationReceipt = self.decode_response(response).await?;
        if receipt.api_version != API_VERSION
            || !receipt.accepted
            || !body.kind.matches_target(&receipt.target)
            || !matches!(
                status,
                reqwest::StatusCode::CREATED | reqwest::StatusCode::OK
            )
            || receipt.replayed != (status == reqwest::StatusCode::OK)
        {
            return Err(ClientError::Incompatible);
        }
        Ok(receipt)
    }

    pub(super) fn preparation_request(
        &self,
        body: &PreparationOperationRequest,
        key: IdempotencyKey,
        acquisition_auth: Option<(&str, &RedactedString)>,
    ) -> Result<reqwest::Request, ClientError> {
        if body.api_version != API_VERSION || !body.required_features.is_empty() {
            return Err(ClientError::Incompatible);
        }
        if !body.kind.matches_target(&body.target) {
            return Err(ClientError::Rejected(ErrorCode::InvalidRequest));
        }
        let mut request = self
            .http
            .post(format!("{}/v1/operations", self.base_url))
            .header(AUTHORIZATION, self.authorization()?)
            .header("Idempotency-Key", key.as_str())
            .json(body);
        if let Some((provider_id, secret)) = acquisition_auth {
            if !body.kind.is_prepare() {
                return Err(ClientError::Rejected(ErrorCode::InvalidRequest));
            }
            request = request.header(
                ACQUISITION_AUTH_HEADER,
                acquisition_header(provider_id, secret)?,
            );
        }
        request.build().map_err(|_| ClientError::InvalidMaterial)
    }

    /// List this client's operations using the shared creator-private route.
    pub async fn list_operations(
        &self,
        query: &OperationListQuery,
    ) -> Result<OperationPage, ClientError> {
        let page: OperationPage = self.get(&operations_path(query)?).await?;
        if page.items.iter().any(|item| !valid_list_item(item)) {
            return Err(ClientError::Incompatible);
        }
        Ok(page)
    }

    /// Read one creator-private operation, using its wire kind to select the snapshot.
    pub async fn show_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationListItem, ClientError> {
        let snapshot: OperationListItem = self
            .get(&format!("/v1/operations/{}", operation_id.as_str()))
            .await?;
        let received_id = match &snapshot {
            OperationListItem::Preparation(item) => &item.operation_id,
            OperationListItem::Shutdown(item) => &item.operation_id,
            OperationListItem::Unload(item) => &item.operation_id,
            OperationListItem::StorageDelete(item) => &item.operation_id,
        };
        if received_id != &operation_id || !valid_list_item(&snapshot) {
            return Err(ClientError::Incompatible);
        }
        Ok(snapshot)
    }

    /// Read one preparation or verification operation created by this client.
    pub async fn show_preparation_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<PreparationOperationSnapshot, ClientError> {
        let snapshot: PreparationOperationSnapshot = self
            .get(&format!("/v1/operations/{}", operation_id.as_str()))
            .await?;
        if snapshot.operation_id != operation_id || !valid_preparation_snapshot(&snapshot) {
            return Err(ClientError::Incompatible);
        }
        Ok(snapshot)
    }
}

fn valid_preparation_snapshot(snapshot: &PreparationOperationSnapshot) -> bool {
    snapshot.api_version == API_VERSION
}

fn valid_list_item(item: &OperationListItem) -> bool {
    match item {
        OperationListItem::Preparation(snapshot) => valid_preparation_snapshot(snapshot),
        OperationListItem::Shutdown(snapshot) => {
            snapshot.api_version == API_VERSION
                && snapshot.kind == "engine.shutdown"
                && snapshot.target.kind == "engine"
        }
        OperationListItem::Unload(snapshot) => {
            snapshot.api_version == API_VERSION && snapshot.kind == MODELS_UNLOAD_KIND
        }
        OperationListItem::StorageDelete(snapshot) => {
            snapshot.api_version == API_VERSION && snapshot.kind == snapshot.target.operation_kind()
        }
    }
}

pub(super) fn validate_preparation_capability(
    capability: Option<&PreparationCapability>,
    grants: &[String],
    kind: PreparationOperationKind,
) -> Result<(), ClientError> {
    let capability = capability.ok_or(ClientError::Rejected(ErrorCode::OperationUnavailable))?;
    if capability.contract_version != PREPARATION_CONTRACT_VERSION {
        return Err(ClientError::Rejected(ErrorCode::IncompatibleContract));
    }
    let grant = kind.as_str();
    if !capability.supported_kinds.iter().any(|s| s == grant) {
        return Err(ClientError::Rejected(ErrorCode::OperationUnavailable));
    }
    if !grants.iter().any(|s| s == grant) {
        return Err(ClientError::Rejected(ErrorCode::Forbidden));
    }
    Ok(())
}

pub(super) fn operations_path(query: &OperationListQuery) -> Result<String, ClientError> {
    let mut path = "/v1/operations".to_owned();
    let mut first = true;
    if let Some(kind) = &query.kind {
        push_query(&mut path, &mut first, "kind", kind);
    }
    if let Some(state) = query.state {
        let token = match state {
            OperationState::Queued => "queued",
            OperationState::Running => "running",
            OperationState::Succeeded => "succeeded",
            OperationState::Failed => "failed",
            OperationState::Interrupted => "interrupted",
        };
        push_query(&mut path, &mut first, "state", token);
    }
    if let Some(limit) = query.limit {
        if !(1..=100).contains(&limit) {
            return Err(ClientError::Rejected(ErrorCode::InvalidRequest));
        }
        push_query(&mut path, &mut first, "limit", &limit.to_string());
    }
    if let Some(cursor) = &query.cursor {
        push_query(&mut path, &mut first, "cursor", cursor);
    }
    Ok(path)
}

pub(super) fn acquisition_header(
    provider_id: &str,
    secret: &RedactedString,
) -> Result<HeaderValue, ClientError> {
    #[derive(serde::Serialize)]
    struct WireAcquisitionAuth<'a> {
        provider_id: &'a str,
        secret: &'a str,
    }

    let mut encoded = serde_json::to_vec(&WireAcquisitionAuth {
        provider_id,
        secret: secret.expose_secret(),
    })
    .map_err(|_| ClientError::InvalidMaterial)?;
    let header = if encoded.len() <= 4096 {
        HeaderValue::from_bytes(&encoded).map_err(|_| ClientError::InvalidMaterial)
    } else {
        Err(ClientError::Rejected(ErrorCode::InvalidRequest))
    };
    encoded.fill(0);
    let mut header = header?;
    header.set_sensitive(true);
    Ok(header)
}
