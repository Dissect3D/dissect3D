#![expect(
    clippy::disallowed_methods,
    reason = "Test setup plants queued metadata and authorizations for an ordinary empty-catalog engine"
)]

use dissect3d_api::{
    Client, ClientError, ClientId, ConnectionMaterial, EnrollmentId, ErrorCode, JOB_CONTRACT,
    JOB_CONTRACT_HEADER, JobId, SecretToken, TokenDigest,
};
use dissect3d_engine::{CorePolicy, HttpServer, Store, VerifiedEnrollment};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::oneshot;

const OWNER: &str = "cli_11111111111111111111111111111111";
const FOREIGN: &str = "cli_22222222222222222222222222222222";
const LIMITED: &str = "cli_33333333333333333333333333333333";
const JOB: &str = "job_11111111111111111111111111111111";
const ABSENT: &str = "job_22222222222222222222222222222222";

#[tokio::test]
async fn ordinary_observation_route_checks_contract_grant_creator_and_revocation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("engine");
    let root = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let identity = store.identity().unwrap();
    let db = rusqlite::Connection::open(path.join("metadata.sqlite3")).unwrap();
    for (id, token, grant) in [(OWNER, 1_u8, true), (FOREIGN, 2, true), (LIMITED, 3, false)] {
        store
            .enroll(VerifiedEnrollment::new(
                current_owner_identity().unwrap(),
                identity.installation_id.clone(),
                identity.instance_id.clone(),
                EnrollmentId::parse(format!("enr_{}", &id[4..])).unwrap(),
                ClientId::parse(id).unwrap(),
                TokenDigest::new(Sha256::digest([token; 32]).into()),
            ))
            .unwrap();
        if grant {
            db.execute(
                "UPDATE credentials SET grant_policy='submission-v1' WHERE client_id=?1",
                [id],
            )
            .unwrap();
            for operation in ["inputs.create", "jobs.list", "jobs.show", "jobs.submit"] {
                db.execute(
                    "INSERT INTO credential_grants VALUES(?1,?2)",
                    [id, operation],
                )
                .unwrap();
            }
        }
    }
    db.execute(
        "INSERT INTO jobs VALUES(?1,?2,1,1,'{}','verified')",
        [JOB, OWNER],
    )
    .unwrap();
    db.execute("INSERT INTO job_execution (job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
        VALUES(?1,1,'queued','queued','pending',1)", [JOB]).unwrap();
    let root = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    let server = HttpServer::bind(&root, store, CorePolicy::default())
        .await
        .unwrap();
    let base = server.base_url();
    let (ca, hash) = server.trust_anchor();
    let api = |id: &str, token| {
        Client::new(
            ConnectionMaterial::new(
                base.clone(),
                identity.installation_id.clone(),
                identity.instance_id.clone(),
                ClientId::parse(id).unwrap(),
                ca.to_vec(),
                *hash,
                SecretToken::new(vec![token; 32]).unwrap(),
            ),
            Default::default(),
        )
        .unwrap()
    };
    let owner = api(OWNER, 1);
    let foreign = api(FOREIGN, 2);
    let limited = api(LIMITED, 3);
    let http = reqwest::Client::builder()
        .https_only(true)
        .tls_certs_only([reqwest::Certificate::from_der(ca).unwrap()])
        .no_proxy()
        .build()
        .unwrap();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.run(stopped));
    let info = serde_json::to_value(owner.info().await.unwrap()).unwrap();
    assert_eq!(
        info["attempt_observations"],
        json!({"contract_version":"ao-1.0","retention_limit":256})
    );
    let job = JobId::parse(JOB).unwrap();
    let url = format!("{base}/v1/jobs/{JOB}/observation");
    let send = || {
        http.get(&url)
            .bearer_auth(format!("{OWNER}.{}", "01".repeat(32)))
    };
    assert_eq!(
        send().send().await.unwrap().status(),
        reqwest::StatusCode::CONFLICT
    );
    assert_eq!(
        send()
            .header(JOB_CONTRACT_HEADER, JOB_CONTRACT)
            .header(JOB_CONTRACT_HEADER, JOB_CONTRACT)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CONFLICT
    );
    let retained = owner.execution_job_observation(&job).await.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(retained.get()).unwrap(),
        json!({
            "observation_version":"1.0","available":false,"unavailable_reason":"not_launched","observation":null
        })
    );
    for (request, id, code) in [
        (&foreign, JOB, ErrorCode::NotFound),
        (&foreign, ABSENT, ErrorCode::NotFound),
        (&limited, JOB, ErrorCode::Forbidden),
    ] {
        assert!(
            matches!(request.execution_job_observation(&JobId::parse(id).unwrap()).await,
            Err(ClientError::Rejected(observed)) if observed == code)
        );
    }
    owner.revoke_self().await.unwrap();
    assert_eq!(
        send()
            .header(JOB_CONTRACT_HEADER, JOB_CONTRACT)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        4
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
