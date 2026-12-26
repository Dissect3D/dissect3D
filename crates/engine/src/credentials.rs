//! Internal credential records passed into the serialized store actor.
//!
//! These types mark the trust boundary between native transport verification
//! and durable authorization. Raw enrollment tokens are intentionally absent:
//! only the fixed-size digest crosses into the persistence layer.

use dissect3d_api::{ClientId, EnrollmentId, InstallationId, InstanceId, TokenDigest};
use dissect3d_platform::OwnerIdentity;

/// Enrollment after native peer verification and raw-token removal.
///
/// Fields are crate-private so external callers cannot claim a verified owner
/// or choose the engine identity to which a credential should be bound.
pub struct VerifiedEnrollment {
    pub(crate) owner: OwnerIdentity,
    pub(crate) installation_id: InstallationId,
    pub(crate) instance_id: InstanceId,
    pub(crate) enrollment_id: EnrollmentId,
    pub(crate) client_id: ClientId,
    pub(crate) token_digest: TokenDigest,
    pub(crate) grant_policy: GrantPolicy,
}

/// Closed set of enrollment policies accepted by this engine version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrantPolicy {
    CoreV1,
    SubmissionV1,
    ExecutionV1,
}

impl GrantPolicy {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::CoreV1 => "core-v1",
            Self::SubmissionV1 => "submission-v1",
            Self::ExecutionV1 => "execution-v1",
        }
    }

    pub(crate) const fn grants(self) -> &'static [&'static str] {
        match self {
            Self::CoreV1 => &INITIAL_GRANTS,
            Self::SubmissionV1 => &SUBMISSION_GRANTS,
            Self::ExecutionV1 => &EXECUTION_GRANTS,
        }
    }

    pub(crate) const fn storage_policy(self) -> Self {
        match self {
            Self::ExecutionV1 => Self::SubmissionV1,
            other => other,
        }
    }
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "core-v1" => Some(Self::CoreV1),
            "submission-v1" => Some(Self::SubmissionV1),
            _ => None,
        }
    }
}

impl VerifiedEnrollment {
    pub fn new(
        owner: OwnerIdentity,
        installation_id: InstallationId,
        instance_id: InstanceId,
        enrollment_id: EnrollmentId,
        client_id: ClientId,
        token_digest: TokenDigest,
    ) -> Self {
        Self {
            owner,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            token_digest,
            grant_policy: GrantPolicy::CoreV1,
        }
    }

    /// Native bootstrap's explicit, capability-gated enrollment path.
    ///
    /// Keeping this constructor crate-controlled prevents API consumers from
    /// selecting a wider grant set without passing through native verification.
    pub(crate) fn new_submission_access(
        owner: OwnerIdentity,
        installation_id: InstallationId,
        instance_id: InstanceId,
        enrollment_id: EnrollmentId,
        client_id: ClientId,
        token_digest: TokenDigest,
    ) -> Self {
        Self {
            owner,
            installation_id,
            instance_id,
            enrollment_id,
            client_id,
            token_digest,
            grant_policy: GrantPolicy::SubmissionV1,
        }
    }
}

/// Active client context reconstructed only after actor-side verification.
///
/// Its private construction path prevents a request payload from inventing an
/// authenticated identity or widening its grants.
#[derive(Clone)]
pub struct AuthContext {
    pub(crate) installation_id: InstallationId,
    pub(crate) client_id: ClientId,
    pub(crate) granted_operations: Vec<String>,
}

impl AuthContext {
    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn granted_operations(&self) -> &[String] {
        &self.granted_operations
    }
}

pub(crate) const INITIAL_GRANTS: [&str; 5] = [
    "auth.revoke_self",
    "auth.status",
    "engine.info",
    "engine.shutdown",
    "operation.show_own",
];

pub(crate) const SUBMISSION_GRANTS: [&str; 9] = [
    "auth.revoke_self",
    "auth.status",
    "engine.info",
    "engine.shutdown",
    "inputs.create",
    "jobs.list",
    "jobs.show",
    "jobs.submit",
    "operation.show_own",
];

/// The native contract fixes these names; only the Store grants them.
pub(crate) use dissect3d_api::EXECUTION_GRANTS;

/// Closed native scope bundle IDs. Qualification and storage deletion are always separate grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
pub(crate) enum ScopeBundle {
    #[serde(rename = "preparation.v1")]
    Preparation,
    #[serde(rename = "evaluation.qualify")]
    Qualification,
    #[serde(rename = "storage.delete.v1")]
    StorageDelete,
    #[serde(rename = "owner.read")]
    OwnerRead,
}

impl ScopeBundle {
    pub(crate) const fn policy(self) -> &'static str {
        match self {
            Self::Preparation => "preparation.v1",
            Self::Qualification => "evaluation.qualify",
            Self::StorageDelete => dissect3d_api::STORAGE_DELETE_SCOPE,
            Self::OwnerRead => dissect3d_api::OWNER_READ_GRANT,
        }
    }

    pub(crate) const fn grants(self) -> &'static [&'static str] {
        match self {
            Self::Preparation => &[
                "models.prepare",
                "models.verify",
                "runtimes.prepare",
                "runtimes.verify",
            ],
            Self::Qualification => &["evaluation.qualify"],
            Self::StorageDelete => &[
                dissect3d_api::RESULTS_DELETE_GRANT,
                dissect3d_api::INPUTS_DELETE_GRANT,
            ],
            Self::OwnerRead => &dissect3d_api::OWNER_READ_OPERATIONS,
        }
    }

    pub(crate) fn canonical(scopes: &[Self]) -> Option<&'static [Self]> {
        use ScopeBundle::{OwnerRead, Preparation, Qualification, StorageDelete};
        if scopes == [OwnerRead] {
            return Some(&[OwnerRead]);
        }
        let (mut prep, mut qual, mut storage_del) = (false, false, false);
        for scope in scopes {
            match scope {
                Preparation => {
                    if prep {
                        return None;
                    }
                    prep = true;
                }
                Qualification => {
                    if qual {
                        return None;
                    }
                    qual = true;
                }
                StorageDelete => {
                    if storage_del {
                        return None;
                    }
                    storage_del = true;
                }
                OwnerRead => return None,
            }
        }
        match (prep, qual, storage_del) {
            (true, false, false) => Some(&[Preparation]),
            (true, true, false) => Some(&[Preparation, Qualification]),
            (false, false, true) => Some(&[StorageDelete]),
            (true, false, true) => Some(&[Preparation, StorageDelete]),
            (true, true, true) => Some(&[Preparation, Qualification, StorageDelete]),
            _ => None,
        }
    }
}
