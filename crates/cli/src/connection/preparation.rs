//! Native scope reauthorization for `preparation.v1` and the separate
//! `evaluation.qualify` grant.
//!
//! Like resource-management authorization, a durable pending record keeps the
//! authorization ID and requested scopes across retries: it is written before
//! the native frame is sent, so an uncertain reply is recovered by repeating
//! the command rather than by minting another authority.
use super::execution::ExchangeFailure;
use super::*;
use dissect3d_api::AuthorizeScopesReceipt;

const PENDING_FILE: &str = "preparation-authorization.json";
const STORAGE_DELETE_PENDING_FILE: &str = "storage-delete-authorization.json";
const OWNER_READ_PENDING_FILE: &str = "owner-read-authorization.json";
pub(crate) const PREPARATION_SCOPE: &str = "preparation.v1";
pub(crate) const QUALIFICATION_SCOPE: &str = "evaluation.qualify";
/// The operation grants added by `preparation.v1`.
pub(crate) const PREPARATION_GRANTS: [&str; 4] = [
    "models.prepare",
    "models.verify",
    "runtimes.prepare",
    "runtimes.verify",
];
const STORAGE_DELETE_GRANTS: [&str; 2] = [
    dissect3d_api::RESULTS_DELETE_GRANT,
    dissect3d_api::INPUTS_DELETE_GRANT,
];

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingScopeAuthorization {
    record_version: String,
    installation_id: InstallationId,
    pub(crate) client_id: ClientId,
    pub(crate) authorization_id: String,
    scopes: Vec<String>,
    state: String,
}

impl PendingScopeAuthorization {
    fn validate(&self) -> Result<(), ConnectionError> {
        let valid_id = self.authorization_id.strip_prefix("aut_").is_some_and(|s| {
            s.len() == 32
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !valid_id
            || self.record_version != "1.0"
            || canonical_scopes(&self.scopes).is_none()
            || !matches!(self.state.as_str(), "pending" | "complete")
        {
            return Err(ConnectionError::Invalid);
        }
        Ok(())
    }
}

/// The only scope sets a client may request, in the native canonical order.
pub(crate) fn canonical_scopes(scopes: &[String]) -> Option<Vec<String>> {
    let preparation = PREPARATION_SCOPE;
    let qualification = QUALIFICATION_SCOPE;
    let storage_delete = dissect3d_api::STORAGE_DELETE_SCOPE;
    match scopes {
        [one] if one == preparation => Some(vec![preparation.into()]),
        [one, two] if one == preparation && two == qualification => {
            Some(vec![preparation.into(), qualification.into()])
        }
        [one] if one == storage_delete => Some(vec![storage_delete.into()]),
        [one] if one == dissect3d_api::OWNER_READ_GRANT => Some(vec![one.clone()]),
        [one, two] if one == preparation && two == storage_delete => {
            Some(vec![preparation.into(), storage_delete.into()])
        }
        [one, two, three]
            if one == preparation && two == qualification && three == storage_delete =>
        {
            Some(vec![
                preparation.into(),
                qualification.into(),
                storage_delete.into(),
            ])
        }
        _ => None,
    }
}

fn pending_file(scopes: &[String]) -> &'static str {
    match scopes {
        [one] if one == dissect3d_api::OWNER_READ_GRANT => OWNER_READ_PENDING_FILE,
        [one] if one == dissect3d_api::STORAGE_DELETE_SCOPE => STORAGE_DELETE_PENDING_FILE,
        _ => PENDING_FILE,
    }
}

fn required_grants(scope: &str) -> Option<&'static [&'static str]> {
    if scope == PREPARATION_SCOPE {
        Some(&PREPARATION_GRANTS)
    } else if scope == QUALIFICATION_SCOPE {
        Some(&[QUALIFICATION_SCOPE])
    } else if scope == dissect3d_api::STORAGE_DELETE_SCOPE {
        Some(&STORAGE_DELETE_GRANTS)
    } else if scope == dissect3d_api::OWNER_READ_GRANT {
        Some(&dissect3d_api::OWNER_READ_OPERATIONS)
    } else {
        None
    }
}

/// Failure classification split at the native frame write.
#[derive(Debug)]
pub(crate) enum ScopeAuthorizationFailure {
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
    ReceiptUnsaved(Box<AuthorizeScopesReceipt>),
}

#[derive(Serialize)]
struct ScopeAuthorizationRequest<'a> {
    kind: &'static str,
    bootstrap_version: &'static str,
    installation_id: &'a InstallationId,
    instance_id: &'a InstanceId,
    client_id: &'a ClientId,
    authorization_id: &'a str,
    secret_hex: &'a str,
    scopes: &'a [String],
}

impl Profile {
    fn read_scope_authorization(
        &self,
        file: &str,
    ) -> Result<Option<PendingScopeAuthorization>, ConnectionError> {
        let path = RelativePath::parse(file).map_err(|_| ConnectionError::Storage)?;
        let bytes = match self.root.read_file(&path, 4096) {
            Ok(bytes) => bytes,
            Err(PlatformError::NotFound) => return Ok(None),
            Err(_) => return Err(ConnectionError::Storage),
        };
        let pending: PendingScopeAuthorization =
            decode_json(&bytes).map_err(|_| ConnectionError::Invalid)?;
        pending.validate()?;
        Ok(Some(pending))
    }

    fn write_scope_authorization(
        &self,
        file: &str,
        pending: &PendingScopeAuthorization,
    ) -> Result<(), ConnectionError> {
        pending.validate()?;
        let bytes = serde_json::to_vec(pending).map_err(|_| ConnectionError::Invalid)?;
        self.root
            .write_recovery_record(
                &RelativePath::parse(file).map_err(|_| ConnectionError::Storage)?,
                &bytes,
            )
            .map_err(|_| ConnectionError::Storage)
    }

    /// The pending record for this credential and scope set. A same-client,
    /// same-scope record is re-made durable and reused, so a retry after an
    /// uncertain reply carries the same authorization ID. Anything else gets
    /// a fresh record before any frame is sent.
    pub(crate) fn begin_scope_authorization(
        &self,
        credential: &ProfileCredential,
        scopes: &[String],
    ) -> Result<PendingScopeAuthorization, ScopeAuthorizationFailure> {
        let scopes = canonical_scopes(scopes).ok_or(ScopeAuthorizationFailure::BeforeSend(
            ConnectionError::EnrollmentRejected,
        ))?;
        let file = pending_file(&scopes);
        if let Some(pending) = self
            .read_scope_authorization(file)
            .map_err(ScopeAuthorizationFailure::BeforeSend)?
        {
            if pending.installation_id == credential.installation_id
                && pending.client_id == credential.client_id
                && pending.scopes == scopes
            {
                self.write_scope_authorization(file, &pending)
                    .map_err(|_| ScopeAuthorizationFailure::RecordRewrite {
                        client_id: pending.client_id.clone(),
                        authorization_id: pending.authorization_id.clone(),
                    })?;
                return Ok(pending);
            }
            if credential.state != "active" {
                return Err(ScopeAuthorizationFailure::BeforeSend(
                    ConnectionError::Conflict,
                ));
            }
        }
        if credential.state != "active" {
            return Err(ScopeAuthorizationFailure::BeforeSend(
                ConnectionError::Unauthorized,
            ));
        }
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)
            .map_err(|_| ScopeAuthorizationFailure::BeforeSend(ConnectionError::Storage))?;
        let pending = PendingScopeAuthorization {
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
            scopes,
            state: "pending".into(),
        };
        self.write_scope_authorization(file, &pending)
            .map_err(ScopeAuthorizationFailure::BeforeSend)?;
        Ok(pending)
    }

    /// Under this profile's control lease: load the credential, make the
    /// pending record durable, send, and mark the record complete.
    pub(crate) fn with_scope_authorization(
        &self,
        lease: &ControlLease<'_>,
        engine: &DiscoveredEngine,
        scopes: &[String],
    ) -> Result<AuthorizeScopesReceipt, ScopeAuthorizationFailure> {
        lease
            .require(self)
            .map_err(ScopeAuthorizationFailure::BeforeSend)?;
        let credential = self
            .load()
            .map_err(ScopeAuthorizationFailure::BeforeSend)?
            .ok_or(ScopeAuthorizationFailure::BeforeSend(
                ConnectionError::Unauthorized,
            ))?;
        let pending = self.begin_scope_authorization(&credential, scopes)?;
        let receipt = match engine.authorize_scopes(&credential, &pending) {
            Ok(receipt) => receipt,
            Err(ExchangeFailure::BeforeSend(error)) => {
                return Err(ScopeAuthorizationFailure::BeforeSend(error));
            }
            Err(ExchangeFailure::AfterWrite(error)) => {
                return Err(ScopeAuthorizationFailure::AfterWrite {
                    error,
                    client_id: pending.client_id,
                    authorization_id: pending.authorization_id,
                });
            }
        };
        let mut complete = pending;
        complete.state = "complete".into();
        let file = pending_file(&complete.scopes);
        if lease.require(self).is_err() || self.write_scope_authorization(file, &complete).is_err()
        {
            return Err(ScopeAuthorizationFailure::ReceiptUnsaved(Box::new(receipt)));
        }
        Ok(receipt)
    }
}

impl DiscoveredEngine {
    fn authorize_scopes(
        &self,
        credential: &ProfileCredential,
        pending: &PendingScopeAuthorization,
    ) -> Result<AuthorizeScopesReceipt, ExchangeFailure> {
        if credential.installation_id != self.discovery.installation_id
            || credential.state != "active"
        {
            return Err(ExchangeFailure::BeforeSend(ConnectionError::Unauthorized));
        }
        let receipt: AuthorizeScopesReceipt = self
            .execution_exchange_classified(&ScopeAuthorizationRequest {
                kind: "authorize_scopes",
                bootstrap_version: "1.0",
                installation_id: &credential.installation_id,
                instance_id: &self.discovery.instance_id,
                client_id: &credential.client_id,
                authorization_id: &pending.authorization_id,
                secret_hex: &credential.secret_hex,
                scopes: &pending.scopes,
            })
            .map_err(|failure| match failure {
                // An engine without scope authorization refuses the frame kind.
                ExchangeFailure::BeforeSend(ConnectionError::EnrollmentRejected) => {
                    ExchangeFailure::BeforeSend(ConnectionError::Incompatible)
                }
                other => other,
            })?;
        let granted_all = pending.scopes.iter().all(|scope| {
            required_grants(scope).is_some_and(|grants| {
                grants
                    .iter()
                    .all(|grant| receipt.granted_operations.iter().any(|g| g == grant))
            })
        });
        if receipt.authorization_id != pending.authorization_id
            || receipt.scopes != pending.scopes
            || !granted_all
            || (pending.scopes == [dissect3d_api::OWNER_READ_GRANT]
                && receipt.granted_operations != dissect3d_api::OWNER_READ_OPERATIONS)
        {
            return Err(ExchangeFailure::AfterWrite(ConnectionError::Invalid));
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(client: &ClientId, state: &str) -> ProfileCredential {
        ProfileCredential {
            installation_id: InstallationId::parse("ins_11111111111111111111111111111111").unwrap(),
            instance_id: InstanceId::parse("eng_33333333333333333333333333333333").unwrap(),
            client_id: client.clone(),
            enrollment_id: EnrollmentId::parse("enr_44444444444444444444444444444444").unwrap(),
            secret_hex: "5".repeat(64),
            state: state.into(),
            submission_access: false,
            execution_access: true,
        }
    }

    fn scopes(qualify: bool) -> Vec<String> {
        let mut scopes = vec![PREPARATION_SCOPE.to_owned()];
        if qualify {
            scopes.push(QUALIFICATION_SCOPE.to_owned());
        }
        scopes
    }

    #[test]
    fn the_pending_record_is_durable_before_send_and_reused_for_the_same_scopes() {
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::open(&temp.path().join("profile.json")).unwrap();
        let client = ClientId::parse("cli_22222222222222222222222222222222").unwrap();
        let active = credential(&client, "active");
        let pending = profile
            .begin_scope_authorization(&active, &scopes(false))
            .unwrap();
        assert_eq!(pending.state, "pending");
        assert_eq!(
            profile
                .read_scope_authorization(PENDING_FILE)
                .unwrap()
                .unwrap()
                .authorization_id,
            pending.authorization_id,
            "the record is on disk before any frame is sent"
        );
        let again = profile
            .begin_scope_authorization(&active, &scopes(false))
            .unwrap();
        assert_eq!(again.authorization_id, pending.authorization_id);
        // A different scope set is a different request.
        let widened = profile
            .begin_scope_authorization(&active, &scopes(true))
            .unwrap();
        assert_ne!(widened.authorization_id, pending.authorization_id);
        assert!(
            profile.load().unwrap().is_none(),
            "the credential is untouched"
        );
    }

    #[test]
    fn qualification_never_stands_alone_and_unknown_scopes_are_refused() {
        for bad in [
            vec![QUALIFICATION_SCOPE.to_owned()],
            vec![],
            vec!["jobs.submit".to_owned()],
            vec![PREPARATION_SCOPE.to_owned(), PREPARATION_SCOPE.to_owned()],
        ] {
            assert!(canonical_scopes(&bad).is_none(), "{bad:?}");
        }
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::open(&temp.path().join("profile.json")).unwrap();
        let client = ClientId::parse("cli_22222222222222222222222222222222").unwrap();
        assert!(matches!(
            profile.begin_scope_authorization(
                &credential(&client, "active"),
                &[QUALIFICATION_SCOPE.to_owned()]
            ),
            Err(ScopeAuthorizationFailure::BeforeSend(
                ConnectionError::EnrollmentRejected
            ))
        ));
        assert!(
            profile
                .read_scope_authorization(PENDING_FILE)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn an_inactive_credential_never_mints_a_record() {
        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::open(&temp.path().join("profile.json")).unwrap();
        let client = ClientId::parse("cli_22222222222222222222222222222222").unwrap();
        for state in ["pending", "revoked"] {
            assert!(matches!(
                profile.begin_scope_authorization(&credential(&client, state), &scopes(false)),
                Err(ScopeAuthorizationFailure::BeforeSend(
                    ConnectionError::Unauthorized
                ))
            ));
        }
        assert!(
            profile
                .read_scope_authorization(PENDING_FILE)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn storage_delete_scope_is_canonical_and_keeps_its_own_pending_record() {
        let preparation = PREPARATION_SCOPE.to_owned();
        let qualification = QUALIFICATION_SCOPE.to_owned();
        let storage = dissect3d_api::STORAGE_DELETE_SCOPE.to_owned();
        for good in [
            vec![storage.clone()],
            vec![preparation.clone(), storage.clone()],
            vec![preparation.clone(), qualification.clone(), storage.clone()],
        ] {
            assert_eq!(canonical_scopes(&good), Some(good.clone()), "{good:?}");
        }
        for bad in [
            vec![storage.clone(), preparation.clone()],
            vec![qualification.clone(), storage.clone()],
            vec![storage.clone(), storage.clone()],
        ] {
            assert!(canonical_scopes(&bad).is_none(), "{bad:?}");
        }

        let temp = tempfile::tempdir().unwrap();
        let profile = Profile::open(&temp.path().join("profile.json")).unwrap();
        let client = ClientId::parse("cli_22222222222222222222222222222222").unwrap();
        let active = credential(&client, "active");
        let preparation_pending = profile
            .begin_scope_authorization(&active, &[preparation])
            .unwrap();
        let storage_pending = profile
            .begin_scope_authorization(&active, &[storage])
            .unwrap();
        assert_ne!(
            preparation_pending.authorization_id,
            storage_pending.authorization_id
        );
        assert_eq!(
            profile
                .read_scope_authorization(PENDING_FILE)
                .unwrap()
                .unwrap()
                .authorization_id,
            preparation_pending.authorization_id
        );
        assert_eq!(
            profile
                .read_scope_authorization(STORAGE_DELETE_PENDING_FILE)
                .unwrap()
                .unwrap()
                .authorization_id,
            storage_pending.authorization_id
        );
    }
}
