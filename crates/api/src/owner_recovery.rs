//! Read-only lookup of a submission binding by its original protected identity.

use crate::{ClientId, IdempotencyKey, JobId};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecoveryRequest {
    pub api_version: String,
    pub required_features: Vec<String>,
    pub client_id: ClientId,
    pub key: IdempotencyKey,
    pub source: Option<JobId>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_wire_carries_only_the_original_binding_identity() {
        let mut request = serde_json::json!({
            "api_version": "1.0",
            "required_features": [],
            "client_id": "cli_11111111111111111111111111111111",
            "key": "owner-recovery-test",
            "source": null,
        });
        let parsed: JobRecoveryRequest = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), request);
        request["action"] = serde_json::json!("continue");
        assert!(serde_json::from_value::<JobRecoveryRequest>(request).is_err());
    }
}
