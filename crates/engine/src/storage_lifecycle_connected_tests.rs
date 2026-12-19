use super::*;
use crate::StoreIdentity;
use crate::http::{HttpError, HttpServer};
use dissect3d_api::{ClientError, ErrorCode, ResultAvailability, ResultsQuery};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::path::Path;
use tokio::sync::oneshot;

struct ConnectedEnv {
    _dir: tempfile::TempDir,
    root_path: PathBuf,
    store: Arc<Store>,
    identity: StoreIdentity,
    auth: AuthContext,
    client_id: ClientId,
    secret: Vec<u8>,
    hooks: Arc<Hooks>,
}

fn prepare_connected(byte: u8) -> ConnectedEnv {
    let dir = tempfile::tempdir().unwrap();
    let root_path = dir.path().join("engine");
    let root = OwnedRoot::create_private(&root_path, RootPurpose::EngineData).unwrap();
    let owner = current_owner_identity().unwrap();
    let lease = AuthorityLease::acquire(&root).unwrap();
    let store = Arc::new(Store::open(root, lease, &CorePolicy::default()).unwrap());
    let identity = store.identity().unwrap();
    let client_id = ClientId::parse("cli_0123456789abcdef0123456789abcdef").unwrap();
    let secret = vec![byte; 32];
    let digest = TokenDigest::new(Sha256::digest(&secret).into());
    store
        .enroll(VerifiedEnrollment {
            owner: owner.clone(),
            installation_id: identity.installation_id.clone(),
            instance_id: identity.instance_id.clone(),
            client_id: client_id.clone(),
            enrollment_id: EnrollmentId::parse("enr_0123456789abcdef0123456789abcdef").unwrap(),
            token_digest: digest.clone(),
            grant_policy: GrantPolicy::ExecutionV1,
        })
        .unwrap();
    store
        .authorize_scopes(
            VerifiedAuthorization {
                owner,
                installation_id: identity.installation_id.clone(),
                instance_id: identity.instance_id.clone(),
                client_id: client_id.clone(),
                token_digest: digest.clone(),
                authorization_id: "aut_0123456789abcdef0123456789abcdef".to_owned(),
            },
            &[ScopeBundle::StorageDelete],
        )
        .unwrap();
    let auth = store.authenticate(client_id.clone(), digest).unwrap();
    let hooks = Arc::new(Hooks::default());
    test_support::register(&root_path, &hooks);
    ConnectedEnv {
        _dir: dir,
        root_path,
        store,
        identity,
        auth,
        client_id,
        secret,
        hooks,
    }
}

struct RunningHttp {
    base_url: String,
    ca_der: Vec<u8>,
    ca_sha: [u8; 32],
    stop: oneshot::Sender<Instant>,
    task: tokio::task::JoinHandle<Result<(), HttpError>>,
}

impl RunningHttp {
    async fn stop(self) {
        let _ = self.stop.send(Instant::now());
        let _ = tokio::time::timeout(Duration::from_secs(10), self.task).await;
    }
}

async fn start_http(store: Arc<Store>, root_path: &Path) -> RunningHttp {
    let root = OwnedRoot::open(root_path, RootPurpose::EngineData).unwrap();
    let server = HttpServer::bind(&root, store, CorePolicy::default())
        .await
        .unwrap();
    let base_url = server.base_url();
    let (ca_der, ca_sha) = server.trust_anchor();
    let ca_der = ca_der.to_vec();
    let ca_sha = *ca_sha;
    let (stop, stop_rx) = oneshot::channel();
    let (ready, ready_rx) = oneshot::channel();
    let task = tokio::spawn(server.run_with_ready(stop_rx, Some(ready)));
    ready_rx.await.unwrap();
    RunningHttp {
        base_url,
        ca_der,
        ca_sha,
        stop,
        task,
    }
}

fn http_client(env: &ConnectedEnv, http: &RunningHttp) -> Client {
    Client::new(
        ConnectionMaterial::new(
            http.base_url.clone(),
            env.identity.installation_id.clone(),
            env.identity.instance_id.clone(),
            env.client_id.clone(),
            http.ca_der.clone(),
            http.ca_sha,
            SecretToken::new(env.secret.clone()).unwrap(),
        ),
        Default::default(),
    )
    .unwrap()
}

async fn settle_snapshot(
    client: &Client,
    operation_id: &OperationId,
) -> dissect3d_api::StorageDeleteOperationSnapshot {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let snapshot = match client.storage_delete_operation(operation_id.clone()).await {
            Ok(snapshot) => snapshot,
            Err(ClientError::Rejected(
                ErrorCode::Busy | ErrorCode::StoreUnavailable | ErrorCode::PersistenceUnavailable,
            )) => {
                assert!(Instant::now() < deadline, "Store pressure did not clear");
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
            Err(error) => panic!("operation read failed: {error:?}"),
        };
        if snapshot.state == OperationState::Succeeded {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "operation did not settle: {snapshot:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The observer disconnects after seeing the live acceptance receipt or the
/// recovery-owned snapshot. A fresh observer sees the same instance converge
/// after Store pressure clears.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connected_observer_disconnect_under_saturation_converges_for_both_kinds_and_owners() {
    let mut byte = 0x81;
    for owner in [Owner::Live, Owner::Recovery] {
        for kind in [Kind::Result, Kind::Input] {
            let env = prepare_connected(byte);
            byte += 1;
            let root = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
            let target = seed_target(&root, &env.root_path, &env.store, &env.auth, kind);
            let (entered, release) = arm_removal_barrier(&env.hooks, kind);
            let seeded_operation = match owner {
                Owner::Recovery => Some(begin_delete(
                    &env.store,
                    &env.auth,
                    &target,
                    &format!("connected-recovery-{}", target.id()),
                )),
                Owner::Live => None,
            };
            let http = start_http(env.store.clone(), &env.root_path).await;
            let client = http_client(&env, &http);
            let operation_id = match seeded_operation {
                Some(operation_id) => operation_id,
                None => {
                    let key = IdempotencyKey::parse("connected-live-disconnect").unwrap();
                    let receipt = match kind {
                        Kind::Result => client
                            .delete_result(target.id(), key.clone())
                            .await
                            .unwrap(),
                        Kind::Input => client.delete_input(target.id(), key.clone()).await.unwrap(),
                    };
                    assert!(!receipt.replayed);
                    receipt.operation_id
                }
            };
            assert!(
                entered.recv_timeout(Duration::from_secs(20)).is_ok(),
                "removal barrier reached"
            );
            assert_eq!(claim_count(&env.root_path, kind), 1);
            if matches!(owner, Owner::Recovery) {
                let snapshot = client
                    .storage_delete_operation(operation_id.clone())
                    .await
                    .unwrap();
                assert_eq!(snapshot.state, OperationState::Queued);
                assert_eq!(snapshot.phase, "accepted");
            }
            drop(client);
            assert_eq!(target_state(&env.root_path, kind, &target.id()), "deleting");
            assert_eq!(
                raw_charge(&env.root_path, env.auth.client_id.as_str(), kind),
                512
            );

            let saturation = env.store.saturate_queue_for_test(QUEUE_CAPACITY);
            let _ = release.send(());
            let deadline = Instant::now() + Duration::from_secs(5);
            while env.hooks.confirmation_rejections(removal_kind(kind)) == 0 {
                assert!(
                    Instant::now() < deadline,
                    "full Store did not reject confirmation"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                target.all_absent(),
                "native removal finished before confirmation"
            );
            assert_eq!(claim_count(&env.root_path, kind), 1);
            assert_eq!(target_state(&env.root_path, kind, &target.id()), "deleting");
            assert_eq!(
                raw_charge(&env.root_path, env.auth.client_id.as_str(), kind),
                512
            );
            let (state, phase, _) = raw_operation(&env.root_path, &operation_id);
            assert_eq!((state.as_str(), phase.as_str()), ("queued", "accepted"));

            saturation.release();
            let observer = http_client(&env, &http);
            let snapshot = settle_snapshot(&observer, &operation_id).await;
            assert_eq!(snapshot.state, OperationState::Succeeded);
            assert_eq!(snapshot.phase, "delete_committed");
            assert!(target.all_absent(), "committed files remain absent");
            assert_eq!(target_state(&env.root_path, kind, &target.id()), "deleted");
            assert_eq!(
                charge(&env.store, &env.auth, kind),
                0,
                "charge released once"
            );
            assert_eq!(claim_count(&env.root_path, kind), 0, "no orphaned claim");
            assert_fenced(&env.store, &env.auth, &target);
            http.stop().await;
        }
    }
}

async fn upload_input(client: &Client) -> String {
    let bytes = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n".as_slice();
    client
        .create_input(bytes, bytes.len() as u64, "application/octet-stream")
        .await
        .unwrap()
        .identity
        .input_id
        .as_str()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connected_replay_and_conflict_work_with_all_live_removal_slots_occupied() {
    let env = prepare_connected(0x85);
    let root = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let result = seed_target(&root, &env.root_path, &env.store, &env.auth, Kind::Result);
    let http = start_http(env.store.clone(), &env.root_path).await;
    let client = http_client(&env, &http);
    let fresh_input = upload_input(&client).await;
    let result_key = IdempotencyKey::parse("held-result").unwrap();
    let (entered, result_release) = arm_removal_barrier(&env.hooks, Kind::Result);
    let result_receipt = client
        .delete_result(result.id(), result_key.clone())
        .await
        .unwrap();
    assert!(entered.recv_timeout(Duration::from_secs(20)).is_ok());

    let mut held_inputs = Vec::new();
    for index in 1..MAX_LIVE_DELETIONS {
        let input = upload_input(&client).await;
        let key = IdempotencyKey::parse(format!("held-input-{index}")).unwrap();
        let (entered, release) = arm_removal_barrier(&env.hooks, Kind::Input);
        let receipt = client
            .delete_input(input.clone(), key.clone())
            .await
            .unwrap();
        assert!(entered.recv_timeout(Duration::from_secs(20)).is_ok());
        held_inputs.push((input, key, receipt, release));
    }
    let new_key = IdempotencyKey::parse("fresh-input").unwrap();
    assert!(matches!(
        client
            .delete_input(fresh_input.clone(), new_key.clone())
            .await,
        Err(ClientError::Rejected(ErrorCode::Busy))
    ));

    let replay = client
        .delete_result(result.id(), result_key.clone())
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation_id, result_receipt.operation_id);
    assert!(matches!(
        client
            .delete_result(format!("res_{}", "00".repeat(16)), result_key)
            .await,
        Err(ClientError::Rejected(ErrorCode::IdempotencyConflict))
    ));
    let (input, key, receipt, _) = &held_inputs[0];
    let replay = client
        .delete_input(input.clone(), key.clone())
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.operation_id, receipt.operation_id);
    assert!(matches!(
        client.delete_input(fresh_input.clone(), key.clone()).await,
        Err(ClientError::Rejected(ErrorCode::IdempotencyConflict))
    ));
    assert!(matches!(
        client.delete_input(input.clone(), new_key.clone()).await,
        Err(ClientError::Rejected(ErrorCode::ReferenceProtected))
    ));

    result_release.send(()).unwrap();
    for (_, _, _, release) in &held_inputs {
        release.send(()).unwrap();
    }
    settle_snapshot(&client, &result_receipt.operation_id).await;
    for (_, _, receipt, _) in held_inputs {
        settle_snapshot(&client, &receipt.operation_id).await;
    }
    // The prior Busy and reference-protected responses left this key unbound.
    let receipt = client.delete_input(fresh_input, new_key).await.unwrap();
    assert!(!receipt.replayed);
    settle_snapshot(&client, &receipt.operation_id).await;
    http.stop().await;
}

fn seed_second_published_result(root_path: &Path, root: &OwnedRoot, client_id: &str) -> String {
    let id = "b".repeat(32);
    let res_id = format!("res_{id}");
    let pub_id = format!("pub_{id}");
    let art_id = format!("art_{id}");
    let job_id = format!("job_{id}");
    let att_id = format!("att_{id}");
    let instance = {
        let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
        db.query_row(
            "SELECT instance_id FROM service_sessions WHERE termination='active'
             ORDER BY started_at_ms DESC LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
    };
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    db.execute(
        "INSERT INTO jobs(job_id,client_id,acceptance_sequence,created_at_ms,resolved_json,storage_status)
         VALUES(?1,?2,2,200,'{}','verified')",
        rusqlite::params![&job_id, client_id],
    )
    .unwrap();
    db.execute(
        "INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
         VALUES(?1,1,'succeeded','succeeded','confirmed',200)",
        [&job_id],
    )
    .unwrap();
    db.execute(
        "INSERT INTO job_attempts(attempt_id,job_id,instance_id,session_id,grant_id,dispatched_at_ms,cleanup_status)
         VALUES(?1,?2,?3,?4,?5,200,'confirmed')",
        rusqlite::params![
            &att_id,
            &job_id,
            &instance,
            format!("ses_{id}"),
            format!("grt_{id}")
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO publication_allocations(result_id,publication_id,job_id,attempt_id,instance_id,state,reserved_bytes,created_at_ms,updated_at_ms)
         VALUES(?1,?2,?3,?4,?5,'published',512,200,200)",
        rusqlite::params![&res_id, &pub_id, &job_id, &att_id, &instance],
    )
    .unwrap();
    db.execute(
        "INSERT INTO result_files(object_name,result_id,role,filename,media_type,byte_length,sha256)
         VALUES(?1,?2,'manifest','manifest.json','application/json',256,?3)",
        rusqlite::params![&pub_id, &res_id, &[0x11_u8; 32][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO result_files(object_name,result_id,role,filename,media_type,byte_length,sha256)
         VALUES(?1,?2,'artifact','mesh.obj','application/octet-stream',256,?3)",
        rusqlite::params![&art_id, &res_id, &[0x22_u8; 32][..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO results(result_id,job_id,attempt_id,publication_sequence,manifest_version,published_at_ms)
         VALUES(?1,?2,?3,2,'1.0',200)",
        rusqlite::params![&res_id, &job_id, &att_id],
    )
    .unwrap();
    db.execute(
        "UPDATE publication_sequence SET value=2 WHERE singleton=1",
        [],
    )
    .unwrap();
    drop(db);
    root.write_atomic(
        &RelativePath::parse(format!("results/objects/{pub_id}")).unwrap(),
        &vec![b'{'; 256],
    )
    .unwrap();
    root.write_atomic(
        &RelativePath::parse(format!("results/objects/{art_id}")).unwrap(),
        &vec![b'v'; 256],
    )
    .unwrap();
    res_id
}

fn match_seeded_file_digests(root_path: &Path, result_id: &str) {
    let db = Connection::open(root_path.join("metadata.sqlite3")).unwrap();
    let names: Vec<String> = db
        .prepare("SELECT object_name FROM result_files WHERE result_id=?1")
        .unwrap()
        .query_map([result_id], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for name in names {
        let bytes = std::fs::read(root_path.join("results/objects").join(&name)).unwrap();
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        db.execute(
            "UPDATE result_files SET sha256=?2, byte_length=?3 WHERE object_name=?1",
            rusqlite::params![&name, &digest[..], bytes.len() as i64],
        )
        .unwrap();
    }
}

/// Connected matching-client mixed page: a real HTTPS engine returns one
/// available and one deleted row in the same result page and the matching
/// Client decodes both; the deleted manifest still returns `410 data_deleted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connected_matching_client_decodes_a_mixed_available_and_deleted_result_page() {
    let env = prepare_connected(0x8c);
    let root = OwnedRoot::open(&env.root_path, RootPurpose::EngineData).unwrap();
    let (available, _pub_id, _art_id) = seed_published_result_files(
        &root,
        &env.root_path,
        &env.store,
        env.auth.client_id.as_str(),
    );
    match_seeded_file_digests(&env.root_path, &available);
    let deleted = seed_second_published_result(&env.root_path, &root, env.auth.client_id.as_str());
    match_seeded_file_digests(&env.root_path, &deleted);
    let http = start_http(env.store.clone(), &env.root_path).await;
    let client = http_client(&env, &http);

    let initial = client.results(ResultsQuery::default()).await.unwrap();
    assert_eq!(initial.items.len(), 2);
    assert!(
        initial
            .items
            .iter()
            .all(|item| item.availability == ResultAvailability::Available)
    );
    let receipt = client
        .delete_result(
            deleted.clone(),
            IdempotencyKey::parse("connected-mixed-delete").unwrap(),
        )
        .await
        .unwrap();
    let snapshot = settle_snapshot(&client, &receipt.operation_id).await;
    assert_eq!(snapshot.phase, "delete_committed");

    let mixed = client.results(ResultsQuery::default()).await.unwrap();
    assert_eq!(mixed.items.len(), 2, "{mixed:?}");
    let available_row = mixed
        .items
        .iter()
        .find(|item| item.result_id.as_str() == available)
        .expect("available row present");
    let deleted_row = mixed
        .items
        .iter()
        .find(|item| item.result_id.as_str() == deleted)
        .expect("deleted row present");
    assert_eq!(available_row.availability, ResultAvailability::Available);
    assert_eq!(deleted_row.availability, ResultAvailability::Deleted);
    assert!(matches!(
        client.result_manifest(&deleted).await,
        Err(ClientError::Rejected(ErrorCode::DataDeleted))
    ));
    http.stop().await;
}
