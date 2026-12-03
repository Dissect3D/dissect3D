//! Native `resource-management-v1` reauthorization (FEAT-07a C-03): the same
//! client proves its secret over the native bootstrap channel and gains
//! `models.unload`. The client identity, secret and earlier grants are kept.
//!
//! As for execution authorization, a durable pending record keeps the
//! authorization ID across retries, so an uncertain reply is recovered by
//! repeating the command rather than by minting another authority.
use super::execution::ExchangeFailure;
use super::*;
use dissect3d_api::{RESOURCE_MANAGEMENT_CONTRACT, ResourceManagementAuthorizationReceipt};

const PENDING_FILE: &str = "resource-authorization.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingResourceAuthorization {
    record_version: String,
    installation_id: InstallationId,
    client_id: ClientId,
    authorization_id: String,
    grant_policy: String,
    state: String,
}

impl PendingResourceAuthorization {
    fn validate(&self) -> Result<(), ConnectionError> {
        let valid = self.authorization_id.strip_prefix("aut_").is_some_and(|s| {
            s.len() == 32
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !valid
            || self.record_version != "1.0"
            || self.grant_policy != RESOURCE_MANAGEMENT_CONTRACT
            || !matches!(self.state.as_str(), "pending" | "complete")
        {
            return Err(ConnectionError::Invalid);
        }
        Ok(())
    }
}

/// Failure classification at the native resource-authorization boundary,
/// split like execution authorization at the bootstrap frame write.
#[derive(Debug)]
pub(crate) enum ResourceAuthorizationFailure {
    BeforeSend(ConnectionError),
    RecordRewrite {
        client_id: ClientId,
        authorization_id: String,
    },
    AfterWrite {
        error: ConnectionError,
        client_id: ClientId,
        authorization_id: String,
    },
    ReceiptUnsaved(Box<ResourceManagementAuthorizationReceipt>),
}

/// The native capability a resource-management host offers.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceCapabilities {
    bootstrap_version: String,
    contract_version: String,
    installation_id: InstallationId,
    instance_id: InstanceId,
    authorization_operations: Vec<String>,
    granted_operations: Vec<String>,
}

#[derive(Serialize)]
struct ResourceAuthorizationRequest<'a> {
    kind: &'static str,
    bootstrap_version: &'static str,
    resource_contract: &'static str,
    installation_id: &'a InstallationId,
    instance_id: &'a InstanceId,
    client_id: &'a ClientId,
    authorization_id: &'a str,
    secret_hex: &'a str,
}

impl Profile {
    fn read_resource_authorization(
        &self,
    ) -> Result<Option<PendingResourceAuthorization>, ConnectionError> {
        let path = RelativePath::parse(PENDING_FILE).map_err(|_| ConnectionError::Storage)?;
        let bytes = match self.root.read_file(&path, 4096) {
            Ok(bytes) => bytes,
            Err(PlatformError::NotFound) => return Ok(None),
            Err(_) => return Err(ConnectionError::Storage),
        };
        let pending: PendingResourceAuthorization =
            decode_json(&bytes).map_err(|_| ConnectionError::Invalid)?;
        pending.validate()?;
        Ok(Some(pending))
    }

    fn write_resource_authorization(
        &self,
        pending: &PendingResourceAuthorization,
    ) -> Result<(), ConnectionError> {
        pending.validate()?;
        let bytes = serde_json::to_vec(pending).map_err(|_| ConnectionError::Invalid)?;
        self.root
            .write_recovery_record(
                &RelativePath::parse(PENDING_FILE).map_err(|_| ConnectionError::Storage)?,
                &bytes,
            )
            .map_err(|_| ConnectionError::Storage)
    }

    /// The pending record for this credential: an existing same-client
    /// record is re-made durable and reused; otherwise an active credential
    /// gets a fresh record before anything is sent.
    fn begin_resource_authorization(
        &self,
        credential: &ProfileCredential,
    ) -> Result<PendingResourceAuthorization, ResourceAuthorizationFailure> {
        if let Some(pending) = self
            .read_resource_authorization()
            .map_err(ResourceAuthorizationFailure::BeforeSend)?
        {
            if pending.installation_id == credential.installation_id
                && pending.client_id == credential.client_id
            {
                self.write_resource_authorization(&pending).map_err(|_| {
                    ResourceAuthorizationFailure::RecordRewrite {
                        client_id: pending.client_id.clone(),
                        authorization_id: pending.authorization_id.clone(),
                    }
                })?;
                return Ok(pending);
            }
            if credential.state != "active" {
                return Err(ResourceAuthorizationFailure::BeforeSend(
                    ConnectionError::Conflict,
                ));
            }
        }
        if credential.state != "active" {
            return Err(ResourceAuthorizationFailure::BeforeSend(
                ConnectionError::Unauthorized,
            ));
        }
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| ResourceAuthorizationFailure::BeforeSend(ConnectionError::Storage))?;
        let pending = PendingResourceAuthorization {
            record_version: "1.0".into(),
            installation_id: credential.installation_id.clone(),
            client_id: credential.client_id.clone(),
            authorization_id: format!(
                "aut_{}",
                random
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
            grant_policy: RESOURCE_MANAGEMENT_CONTRACT.into(),
            state: "pending".into(),
        };
        self.write_resource_authorization(&pending)
            .map_err(ResourceAuthorizationFailure::BeforeSend)?;
        Ok(pending)
    }

    /// Under this profile's control lease: load the credential, prepare the
    /// durable pending record, send, and mark the record complete.
    pub(crate) fn with_resource_authorization(
        &self,
        lease: &ControlLease<'_>,
        engine: &DiscoveredEngine,
    ) -> Result<ResourceManagementAuthorizationReceipt, ResourceAuthorizationFailure> {
        lease
            .require(self)
            .map_err(ResourceAuthorizationFailure::BeforeSend)?;
        let credential = self
            .load()
            .map_err(ResourceAuthorizationFailure::BeforeSend)?
            .ok_or(ResourceAuthorizationFailure::BeforeSend(
                ConnectionError::Unauthorized,
            ))?;
        let pending = self.begin_resource_authorization(&credential)?;
        let receipt = match engine.authorize_resource_management(&credential, &pending) {
            Ok(receipt) => receipt,
            Err(ExchangeFailure::BeforeSend(error)) => {
                return Err(ResourceAuthorizationFailure::BeforeSend(error));
            }
            Err(ExchangeFailure::AfterWrite(error)) => {
                return Err(ResourceAuthorizationFailure::AfterWrite {
                    error,
                    client_id: pending.client_id,
                    authorization_id: pending.authorization_id,
                });
            }
        };
        let mut complete = pending;
        complete.state = "complete".into();
        if lease.require(self).is_err() || self.write_resource_authorization(&complete).is_err() {
            return Err(ResourceAuthorizationFailure::ReceiptUnsaved(Box::new(
                receipt,
            )));
        }
        Ok(receipt)
    }
}

impl DiscoveredEngine {
    /// Whether this engine offers resource-management reauthorization; a
    /// host without it rejects the request as `Incompatible`.
    pub(crate) fn supports_resource_access(&self) -> Result<(), ConnectionError> {
        let offered: ResourceCapabilities = self
            .execution_exchange_classified(&serde_json::json!({
                "kind": "resource_capabilities",
                "bootstrap_version": "1.0",
                "installation_id": self.discovery.installation_id,
                "instance_id": self.discovery.instance_id,
            }))
            .map_err(|failure| match failure {
                ExchangeFailure::BeforeSend(ConnectionError::EnrollmentRejected)
                | ExchangeFailure::AfterWrite(ConnectionError::EnrollmentRejected) => {
                    ConnectionError::Incompatible
                }
                ExchangeFailure::BeforeSend(error) | ExchangeFailure::AfterWrite(error) => error,
            })?;
        if offered.bootstrap_version != "1.0"
            || offered.contract_version != RESOURCE_MANAGEMENT_CONTRACT
            || offered.installation_id != self.discovery.installation_id
            || offered.instance_id != self.discovery.instance_id
            || offered.authorization_operations != ["authorize_resource_management"]
            || offered.granted_operations != [dissect3d_api::RESOURCE_MANAGEMENT_GRANT]
        {
            return Err(ConnectionError::Incompatible);
        }
        Ok(())
    }

    fn authorize_resource_management(
        &self,
        credential: &ProfileCredential,
        pending: &PendingResourceAuthorization,
    ) -> Result<ResourceManagementAuthorizationReceipt, ExchangeFailure> {
        if credential.installation_id != self.discovery.installation_id
            || credential.state != "active"
        {
            return Err(ExchangeFailure::BeforeSend(ConnectionError::Unauthorized));
        }
        let receipt: ResourceManagementAuthorizationReceipt =
            self.execution_exchange_classified(&ResourceAuthorizationRequest {
                kind: "authorize_resource_management",
                bootstrap_version: "1.0",
                resource_contract: RESOURCE_MANAGEMENT_CONTRACT,
                installation_id: &credential.installation_id,
                instance_id: &self.discovery.instance_id,
                client_id: &credential.client_id,
                authorization_id: &pending.authorization_id,
                secret_hex: &credential.secret_hex,
            })?;
        receipt
            .validate()
            .map_err(|_| ExchangeFailure::AfterWrite(ConnectionError::Invalid))?;
        if receipt.installation_id != credential.installation_id
            || receipt.client_id != credential.client_id
            || receipt.authorization_id != pending.authorization_id
        {
            return Err(ExchangeFailure::AfterWrite(ConnectionError::Invalid));
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(
        installation: &InstallationId,
        client: &ClientId,
        state: &str,
    ) -> ProfileCredential {
        ProfileCredential {
            installation_id: installation.clone(),
            instance_id: InstanceId::parse("eng_33333333333333333333333333333333").unwrap(),
            client_id: client.clone(),
            enrollment_id: EnrollmentId::parse("enr_44444444444444444444444444444444").unwrap(),
            secret_hex: "5".repeat(64),
            state: state.into(),
            submission_access: false,
            execution_access: true,
        }
    }

    #[test]
    fn a_resource_authorization_keeps_its_id_and_never_touches_the_credential() {
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::open(&temp.path().join("profile.json")).unwrap();
        let installation = InstallationId::parse("ins_11111111111111111111111111111111").unwrap();
        let client = ClientId::parse("cli_22222222222222222222222222222222").unwrap();
        let active = credential(&installation, &client, "active");
        let pending = profile.begin_resource_authorization(&active).unwrap();
        assert_eq!(pending.state, "pending");
        assert_eq!(pending.grant_policy, RESOURCE_MANAGEMENT_CONTRACT);
        let again = profile.begin_resource_authorization(&active).unwrap();
        assert_eq!(again.authorization_id, pending.authorization_id);
        assert!(
            profile.load().unwrap().is_none(),
            "the credential is untouched"
        );
        let other = ClientId::parse("cli_33333333333333333333333333333333").unwrap();
        for state in ["pending", "revoked"] {
            assert!(matches!(
                profile.begin_resource_authorization(&credential(&installation, &other, state)),
                Err(ResourceAuthorizationFailure::BeforeSend(
                    ConnectionError::Conflict
                ))
            ));
        }
        // An active credential for another client supersedes the record.
        let superseded = profile
            .begin_resource_authorization(&credential(&installation, &other, "active"))
            .unwrap();
        assert_ne!(superseded.authorization_id, pending.authorization_id);
    }
}
