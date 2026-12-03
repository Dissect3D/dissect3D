//! Explicit native-authorized grants layered over unchanged legacy credentials.
use super::*;
use dissect3d_platform::OwnerIdentity;
use subtle::ConstantTimeEq;

pub(crate) struct VerifiedAuthorization {
    pub(crate) owner: OwnerIdentity,
    pub(crate) installation_id: InstallationId,
    pub(crate) instance_id: InstanceId,
    pub(crate) client_id: ClientId,
    pub(crate) token_digest: TokenDigest,
    pub(crate) authorization_id: String,
}
pub(crate) use dissect3d_api::ExecutionAuthorizationReceipt as AuthorizationReceipt;
pub(crate) use dissect3d_api::ResourceManagementAuthorizationReceipt;

/// The stored native authorization policies (closed set).
const EXECUTION_POLICY: &str = "execution-v1";
const RESOURCE_POLICY: &str = dissect3d_api::RESOURCE_MANAGEMENT_CONTRACT;

pub(super) fn insert_authorization(
    tx: &Transaction<'_>,
    id: &str,
    client: &ClientId,
    now: i64,
) -> Result<(), CoreError> {
    insert_policy(tx, id, client, EXECUTION_POLICY, now)
}

fn insert_policy(
    tx: &Transaction<'_>,
    id: &str,
    client: &ClientId,
    policy: &str,
    now: i64,
) -> Result<(), CoreError> {
    let count: i64 = tx
        .query_row("SELECT count(*) FROM client_authorizations", [], |r| {
            r.get(0)
        })
        .map_err(|_| CoreError::StoreUnavailable)?;
    if count >= MAX_CREDENTIAL_ROWS {
        return Err(CoreError::LimitReached);
    }
    tx.execute(
        "INSERT INTO client_authorizations(authorization_id,client_id,grant_policy,created_at_ms)
         VALUES(?1,?2,?3,?4)",
        rusqlite::params![id, client.as_str(), policy, now],
    )
    .map_err(|_| CoreError::StoreUnavailable)?;
    Ok(())
}

/// Which native authorizations a client holds; an unknown stored policy is
/// store corruption.
fn policies(db: &Connection, client: &ClientId) -> Result<(bool, bool), CoreError> {
    let (execution, resources, invalid): (bool, bool, bool) = db
        .query_row(
            "SELECT
               EXISTS(SELECT 1 FROM client_authorizations WHERE client_id=?1 AND grant_policy=?2),
               EXISTS(SELECT 1 FROM client_authorizations WHERE client_id=?1 AND grant_policy=?3),
               EXISTS(SELECT 1 FROM client_authorizations
                      WHERE client_id=?1 AND grant_policy NOT IN (?2,?3))",
            rusqlite::params![client.as_str(), EXECUTION_POLICY, RESOURCE_POLICY],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| CoreError::StoreUnavailable)?;
    if invalid {
        return Err(CoreError::InvalidStore);
    }
    Ok((execution, resources))
}

/// The enrollment-policy grants after `execution-v1` authorization only:
/// what an `ExecutionV1` receipt replay reports (exact, never widened).
pub(super) fn execution_grants(
    db: &Connection,
    client: &ClientId,
    base: Vec<String>,
) -> Result<Vec<String>, CoreError> {
    if !policies(db, client)?.0 {
        return Ok(base);
    }
    Ok(crate::credentials::EXECUTION_GRANTS
        .iter()
        .map(|g| (*g).to_owned())
        .collect())
}

/// The grants a credential authenticates with: execution authorization,
/// plus `models.unload` under a separate `resource-management-v1` record.
pub(super) fn effective_grants(
    db: &Connection,
    client: &ClientId,
    base: Vec<String>,
) -> Result<Vec<String>, CoreError> {
    let resources = policies(db, client)?.1;
    let mut grants = execution_grants(db, client, base)?;
    let unload = dissect3d_api::RESOURCE_MANAGEMENT_GRANT;
    if resources && !grants.iter().any(|grant| grant == unload) {
        grants.push(unload.to_owned());
    }
    Ok(grants)
}

pub(super) fn authorize(
    db: &mut Connection,
    request: VerifiedAuthorization,
) -> Result<AuthorizationReceipt, CoreError> {
    let (installation_id, replayed) = authorize_policy(db, &request, EXECUTION_POLICY)?;
    Ok(AuthorizationReceipt {
        bootstrap_version: "1.0".into(),
        contract_version: dissect3d_api::EXECUTION_AUTHORIZATION_CONTRACT.into(),
        installation_id,
        client_id: request.client_id,
        authorization_id: request.authorization_id,
        grant_policy: EXECUTION_POLICY.into(),
        granted_operations: crate::credentials::EXECUTION_GRANTS
            .iter()
            .map(|g| (*g).to_owned())
            .collect(),
        replayed,
    })
}

/// Persist `resource-management-v1` for a proven same-client credential
/// (C-03). Its `authorization_id` namespace is shared with `execution-v1`,
/// and a replay must match both the client and the policy.
pub(super) fn authorize_resource_management(
    db: &mut Connection,
    request: VerifiedAuthorization,
) -> Result<ResourceManagementAuthorizationReceipt, CoreError> {
    let (installation_id, replayed) = authorize_policy(db, &request, RESOURCE_POLICY)?;
    Ok(ResourceManagementAuthorizationReceipt {
        bootstrap_version: "1.0".into(),
        contract_version: dissect3d_api::RESOURCE_MANAGEMENT_CONTRACT.into(),
        installation_id,
        client_id: request.client_id,
        authorization_id: request.authorization_id,
        grant_policy: RESOURCE_POLICY.into(),
        granted_operations: vec![dissect3d_api::RESOURCE_MANAGEMENT_GRANT.into()],
        replayed,
    })
}

fn authorize_policy(
    db: &mut Connection,
    request: &VerifiedAuthorization,
    policy: &str,
) -> Result<(InstallationId, bool), CoreError> {
    let suffix = request
        .authorization_id
        .strip_prefix("aut_")
        .ok_or(CoreError::Conflict)?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CoreError::Conflict);
    }
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| CoreError::StoreUnavailable)?;
    let identity = read_identity(&tx)?;
    if request.owner != current_owner_identity().map_err(CoreError::Platform)?
        || request.installation_id != identity.installation_id
        || request.instance_id != identity.instance_id
    {
        return Err(CoreError::Unauthorized);
    }
    let credential: Option<(Vec<u8>, Option<i64>)> = tx
        .query_row(
            "SELECT secret_digest,revoked_at_ms FROM credentials WHERE client_id=?1",
            [request.client_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    let (digest, revoked) = credential.ok_or(CoreError::Unauthorized)?;
    if revoked.is_some()
        || digest.len() != 32
        || digest
            .as_slice()
            .ct_eq(request.token_digest.as_bytes().as_slice())
            .unwrap_u8()
            != 1
    {
        return Err(CoreError::Unauthorized);
    }
    // Validate the underlying closed legacy policy before allowing an upgrade.
    let _ = read_validated_grants(&tx, &request.client_id)?;
    let previous: Option<(String, String)> = tx
        .query_row(
            "SELECT client_id,grant_policy FROM client_authorizations WHERE authorization_id=?1",
            [&request.authorization_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| CoreError::StoreUnavailable)?;
    let replayed = previous.is_some();
    // A replay must name the same client under the same policy.
    if previous
        .is_some_and(|(client, stored)| client != request.client_id.as_str() || stored != policy)
    {
        return Err(CoreError::Conflict);
    }
    if !replayed {
        insert_policy(
            &tx,
            &request.authorization_id,
            &request.client_id,
            policy,
            now_ms()?,
        )?;
    }
    tx.commit().map_err(|_| CoreError::StoreUnavailable)?;
    Ok((identity.installation_id, replayed))
}

impl Store {
    pub(crate) fn authorize_execution(
        &self,
        request: VerifiedAuthorization,
    ) -> Result<AuthorizationReceipt, CoreError> {
        if request.authorization_id.len() != 36 {
            return Err(CoreError::Conflict);
        }
        self.request(|reply| Command::AuthorizeExecution(request, reply))
    }

    /// Native `authorize_resource_management` (C-03): adds `models.unload`.
    pub(crate) fn authorize_resource_management(
        &self,
        request: VerifiedAuthorization,
    ) -> Result<ResourceManagementAuthorizationReceipt, CoreError> {
        if request.authorization_id.len() != 36 {
            return Err(CoreError::Conflict);
        }
        self.request(|reply| Command::AuthorizeResourceManagement(request, reply))
    }
}
