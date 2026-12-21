//! Single-run native boundary probe. The example process owns one fresh root.
//! All changes to durable job state go through the authenticated service.

use super::{
    controller::{ExecutionDependencies, ExecutionHandle, ExecutionLimits, start_with_resources},
    launcher::PlatformLauncher,
    loaded::LoadedWorkers,
};
use crate::{
    CorePolicy, HttpServer, Store, VerifiedEnrollment,
    domain::resources::ResourcePolicy,
    execution_fixture::{
        attempts::{DeviceGate, FixtureAttempts},
        preparation,
    },
    resources::{
        ResourceMonitor,
        probe::{FixtureIdentity, ProbeConfig},
    },
    store::reauthorization::VerifiedAuthorization,
};
use dissect3d_api::{
    Client, ClientId, ClientLimits, ConnectionMaterial, EnrollmentId, ExecutionSubmissionBody,
    IdempotencyKey, JobId, SecretToken, TokenDigest, decode_execution_request,
};
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose, current_owner_identity};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Running { tree: bool, reclaimed: bool },
    Cancel,
    Deadline,
    Integrity,
    Publish,
}

impl Case {
    fn parse(operation: &str, input: &[u8]) -> Result<Self> {
        let v: Value = dissect3d_api::decode_json(input)?;
        match operation {
            "publish" => Ok(Self::Publish),
            "attempt" if v["cancel_at"] == "running" => Ok(Self::Running {
                tree: v["tree_confirmed"].as_bool().ok_or("missing cleanup")?,
                reclaimed: v["reclaimed"].as_bool().ok_or("missing device reading")?,
            }),
            "prelaunch" if v["resume_verification"] == true => match v["cause"].as_str() {
                Some("cancel") => Ok(Self::Cancel),
                Some("deadline") => Ok(Self::Deadline),
                Some("integrity") => Ok(Self::Integrity),
                _ => Err("invalid cause".into()),
            },
            _ => Err("unsupported operation".into()),
        }
    }
}

// The observer is installed only by the one-shot example. Freeze the primary
// trace at settlement so a waiting successor cannot contribute observations.
struct Observer {
    case: Case,
    native: Mutex<Vec<String>>,
    events: Mutex<Vec<&'static str>>,
    entered: AtomicBool,
    resume: AtomicBool,
    returned: AtomicBool,
    rejected: AtomicBool,
}
static OBSERVER: OnceLock<Observer> = OnceLock::new();

pub(super) fn native_launch(session: &str) {
    if let Some(observer) = OBSERVER.get() {
        observer
            .native
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(session.to_owned());
    }
}

pub(super) fn event(name: &'static str) {
    if let Some(observer) = OBSERVER.get() {
        let mut events = observer.events.lock().unwrap_or_else(|e| e.into_inner());
        if !events.contains(&"cleanup") {
            events.push(name);
        }
    }
}

pub(super) fn withhold_confirmation() -> bool {
    OBSERVER
        .get()
        .is_some_and(|o| matches!(o.case, Case::Running { tree: false, .. }))
}

pub(crate) fn verification(launcher: PlatformLauncher, root: &Arc<OwnedRoot>) -> PlatformLauncher {
    let Some(observer) = OBSERVER.get() else {
        return launcher;
    };
    if matches!(observer.case, Case::Running { .. } | Case::Publish) {
        return launcher;
    }
    let root = Arc::clone(root);
    launcher.with_managed_installation_check(move |_| {
        observer.entered.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !observer.resume.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                return Err(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // A late successful read still cannot regain ownership of the launcher.
        let verified = preparation::load(&root);
        observer.rejected.store(
            matches!(
                verified,
                Err(crate::submission_fixture::FixtureError::Integrity)
            ),
            Ordering::Release,
        );
        observer.returned.store(true, Ordering::Release);
        verified.map(|_| ()).map_err(|_| ())
    })
}

fn client(store: &Store, server: &HttpServer) -> Result<(Client, crate::AuthContext)> {
    let id = store.identity().map_err(|_| "Store identity")?;
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|_| "random credential unavailable")?;
    let digest = TokenDigest::new(Sha256::digest(secret).into());
    let client = ClientId::parse(format!("cli_{}", "21".repeat(16)))?;
    store
        .enroll(VerifiedEnrollment::new_submission_access(
            current_owner_identity().map_err(|_| "enrollment owner")?,
            id.installation_id.clone(),
            id.instance_id.clone(),
            EnrollmentId::parse(format!("enr_{}", "21".repeat(16)))?,
            client.clone(),
            digest.clone(),
        ))
        .map_err(|_| "enrollment")?;
    store
        .authorize_execution(VerifiedAuthorization {
            owner: current_owner_identity().map_err(|_| "authorization owner")?,
            installation_id: id.installation_id.clone(),
            instance_id: id.instance_id.clone(),
            client_id: client.clone(),
            token_digest: digest.clone(),
            authorization_id: format!("aut_{}", "21".repeat(16)),
        })
        .map_err(|_| "execution authorization")?;
    let (der, sha) = server.trust_anchor();
    let auth = store
        .authenticate(client.clone(), digest)
        .map_err(|_| "fixture authentication")?;
    Ok((
        Client::new(
            ConnectionMaterial::new(
                server.base_url(),
                id.installation_id,
                id.instance_id,
                client,
                der.to_vec(),
                *sha,
                SecretToken::new(secret.to_vec())?,
            ),
            ClientLimits::default(),
        )?,
        auth,
    ))
}

async fn submit(client: &Client, key: &str, timeout: u64) -> Result<JobId> {
    const MESH: &[u8] = include_bytes!("../../tests/fixtures/submission/tetrahedron.obj");
    let input = client
        .create_execution_input(MESH, MESH.len() as u64, "application/octet-stream")
        .await?;
    let body = json!({
        "api_version": dissect3d_api::API_VERSION,
        "support_ref": "test.mesh-copy@fixture-r2",
        "task": {"id": if key == "surface" { "fixture.surface" } else { "dissect3d.test.mesh-copy" }, "version": "1.0"},
        "inputs": {"mesh": [{"input_id": input.identity.input_id}]},
        "parameters": {"hold_before_candidate": key != "surface"},
        "required_features": [dissect3d_api::EXECUTION_FEATURE],
        "evaluation_consent": false,
        "execution": {"timeout_ms": timeout}
    });
    let request = decode_execution_request(&serde_json::to_vec(&body)?)?;
    Ok(client
        .submit_execution_job(
            &IdempotencyKey::parse(key)?,
            &ExecutionSubmissionBody::fresh(&request)?,
        )
        .await?
        .job_id)
}

async fn until(description: &'static str, mut ready: impl FnMut() -> Result<bool>) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if ready()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(description.into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "independent read-only witness of committed Store transitions in the disposable fixture"
)]
fn witness(root: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        root.join("metadata.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
}

async fn observe(
    client: &Client,
    handle: &ExecutionHandle,
    store: &Store,
    root: &Path,
    observer: &Observer,
) -> Result<Value> {
    // Read persisted outcomes independently of the in-process event trace.
    let db = witness(root)?;

    let case = observer.case;
    let primary = submit(
        client,
        "primary",
        if case == Case::Deadline { 4000 } else { 45000 },
    )
    .await?;
    let count = |sql: &str, job: &JobId| -> Result<i64> {
        Ok(db.query_row(sql, [job.as_str()], |r| r.get(0))?)
    };
    let attempts = "SELECT count(*) FROM job_attempts WHERE job_id=?1";
    let mut successor = None;
    if let Case::Running { reclaimed, .. } = case {
        until("no worker progress", || {
            Ok(count(
                "SELECT count(*) FROM job_execution
                      WHERE job_id=?1 AND state='running' AND progress_json IS NOT NULL",
                &primary,
            )? == 1)
        })
        .await?;
        let waiting = submit(client, "successor", 45000).await?;
        if count(attempts, &waiting)? != 0 {
            return Err("premature successor dispatch".into());
        }
        successor = Some(waiting);
        if !reclaimed {
            std::fs::write(root.with_file_name("low-memory"), b"low")?;
        }
        client.cancel_execution_job(&primary).await?;
    } else {
        until("verification did not begin", || {
            Ok(observer.entered.load(Ordering::Acquire))
        })
        .await?;
        if case == Case::Cancel {
            client.cancel_execution_job(&primary).await?;
        }
        if case == Case::Integrity {
            std::fs::write(
                root.join("execution-fixture/realization/worker"),
                b"changed",
            )?;
            observer.resume.store(true, Ordering::Release);
        }
    }

    // A fault records the cleanup outcome but cannot complete cancellation.
    until("attempt did not settle", || {
        Ok(count(
            "SELECT count(*) FROM job_execution WHERE job_id=?1 AND
            ((state IN ('canceled','failed') AND cleanup_status='confirmed')
             OR (state='cancel_requested' AND cleanup_status='fault'))",
            &primary,
        )? == 1)
    })
    .await?;
    let mut dispatches = 0;
    if let Some(waiting) = successor {
        handle.wake();
        until("successor neither dispatched nor blocked", || {
            dispatches = count(attempts, &waiting)?;
            Ok(dispatches > 0
                || handle
                    .blockers(store, std::slice::from_ref(&waiting))
                    .contains_key(&waiting))
        })
        .await?;
        // Sample again after a recovery interval, including negative outcomes.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        dispatches = count(attempts, &waiting)?;
        client.cancel_execution_job(&waiting).await?;
    } else {
        observer.resume.store(true, Ordering::Release);
        until("late verifier never returned", || {
            Ok(observer.returned.load(Ordering::Acquire))
        })
        .await?;
        if observer.rejected.load(Ordering::Acquire) != (case == Case::Integrity) {
            return Err("wrong verification verdict".into());
        }
    }

    let events = observer.events.lock().map_err(|_| "missing event trace")?;
    let (state, disposition, session, recorded): (String, Option<String>, String, bool) = db
        .query_row(
            "SELECT a.state,a.disposition,j.session_id,j.native_identity_json IS NOT NULL
         FROM accelerator_allocations a JOIN job_attempts j USING(attempt_id) WHERE j.job_id=?1",
            [primary.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let launches = observer
        .native
        .lock()
        .map_err(|_| "missing launch trace")?
        .iter()
        .filter(|id| **id == session)
        .count();
    if recorded != (launches == 1) {
        return Err("native launch ledger mismatch".into());
    }

    let published = count("SELECT count(*) FROM results WHERE job_id=?1", &primary)?;
    let canceled = count(
        "SELECT count(*) FROM job_execution WHERE job_id=?1 AND
        state IN ('canceled','cancel_requested') AND cancel_requested_at_ms IS NOT NULL",
        &primary,
    )?;
    let releases = count(
        "SELECT count(*) FROM accelerator_allocations a JOIN job_attempts j
        USING(attempt_id) WHERE j.job_id=?1 AND a.state='released'",
        &primary,
    )?;
    let outcome: Option<String> = db.query_row(
        "SELECT outcome_code FROM job_execution WHERE job_id=?1",
        [primary.as_str()],
        |r| r.get(0),
    )?;
    match case {
        Case::Deadline if outcome.as_deref() != Some("execution_deadline_exceeded") => {
            return Err("missing deadline verdict".into());
        }
        Case::Integrity if outcome.as_deref() != Some("worker_launch_failed") => {
            return Err("missing integrity refusal".into());
        }
        Case::Cancel if canceled != 1 => return Err("missing committed cancellation".into()),
        _ => {}
    }

    let never_launched =
        state == "released" && disposition.as_deref() == Some("never_launched") && launches == 0;
    Ok(json!({
        "backend_events": *events,
        "backend_launches": events.iter().filter(|event| **event == "launch").count(),
        "launches": launches,
        "cancel_observed": canceled == 1 && events.contains(&"user_stop_observed"),
        "successor_dispatches": dispatches,
        "durable_releases": releases,
        "published": published,
        "settled_never_launched": never_launched,
        "allocation": state,
        "disposition": disposition,
        "outcome": outcome
    }))
}

/// Run one cancellation or prelaunch scenario against a fresh engine root.
/// The process-wide observer supports one invocation per test host.
pub async fn observe_execution_boundary(
    operation: &str,
    parent: &Path,
    input: &[u8],
) -> Result<Value> {
    if matches!(operation, "candidate" | "resolution") {
        return super::resolution_probe::observe(operation, parent, input);
    }
    let case = Case::parse(operation, input)?;
    run_case(
        case,
        parent,
        parent.join("engine"),
        input,
        std::env::current_exe()?,
    )
    .await
}

/// Publish an actual retained result through the same controlled worker and
/// HTTP submission path used by the standalone execution witness.
pub(crate) async fn seed_store(path: &Path) -> Result<Value> {
    let probe_executable = std::env::current_exe()?.with_file_name(format!(
        "execution_boundary_probe{}",
        std::env::consts::EXE_SUFFIX
    ));

    let input =
        br#"{"task":"fixture.surface@1","registration":"single","fault":"none","payload":"surface-v1"}"#;
    let observed = run_case(
        Case::Publish,
        path,
        path.to_owned(),
        input,
        probe_executable,
    )
    .await?;
    if observed["commits"] != 1 || observed["visible_after_restart"] != 1 {
        return Err("seed publication did not survive restart".into());
    }
    Ok(observed)
}

async fn run_case(
    case: Case,
    parent: &Path,
    path: std::path::PathBuf,
    input: &[u8],
    exe: std::path::PathBuf,
) -> Result<Value> {
    let examples = exe.parent().ok_or("missing example directory")?;
    let worker = examples.join(format!(
        "execution_fixture_worker{}",
        std::env::consts::EXE_SUFFIX
    ));
    let guardian = cfg!(unix).then(|| examples.with_file_name("dissect3d-worker-guardian"));
    if case == Case::Publish {
        crate::publication::surface_probe::install(&dissect3d_api::decode_json(input)?)?;
    }
    preparation::prepare_execution_fixture(&path, &worker, guardian.as_deref())
        .map_err(|e| e.safe_code())?;
    let open = || OwnedRoot::open(&path, RootPurpose::EngineData).map_err(|_| "private root");

    let root = open()?;
    let lease = AuthorityLease::acquire(&root).map_err(|_| "authority lease")?;
    let store = Arc::new(
        Store::open(root, lease, &CorePolicy::default())
            .map_err(|e| format!("Store open {e:?}"))?,
    );
    let root = Arc::new(open()?);
    let mut fixture = preparation::load(&root).map_err(|e| e.safe_code())?;
    if case == Case::Publish && crate::publication::surface_probe::selection().is_none() {
        fixture.catalog = preparation::unresolved_surface_catalog().map_err(|e| e.safe_code())?;
    }
    let catalog = Arc::new(std::mem::replace(
        &mut fixture.catalog,
        crate::support::Catalog::empty(),
    ));
    let readiness = fixture.readiness.clone();

    let resources = Arc::new(ResourceMonitor::new(
        ProbeConfig::FixtureCommand {
            executable: exe,
            args: vec![
                "--sample".into(),
                parent.join("low-memory").into_os_string(),
            ],
            identity: FixtureIdentity::Legacy,
        },
        ResourcePolicy {
            reclamation_timeout_ms: 2000,
            ..Default::default()
        },
    ));
    resources.refresh().await;

    let loaded = Arc::new(LoadedWorkers::default());
    let gate = DeviceGate {
        resources: resources.clone(),
        loaded: loaded.clone(),
        device_id: "cuda:0".into(),
        required_vram_bytes: Some(1_000_000_000),
    };
    let device = Some((gate.device_id.clone(), gate.required_vram_bytes));
    let source = FixtureAttempts::new(fixture, root.clone()).with_device(Some(gate));
    let observer = OBSERVER.get_or_init(|| Observer {
        case,
        native: Mutex::default(),
        events: Mutex::default(),
        entered: false.into(),
        resume: false.into(),
        returned: false.into(),
        rejected: false.into(),
    });
    let handle = Arc::new(start_with_resources(
        ExecutionDependencies {
            store: store.clone(),
            root: root.clone(),
            source: Arc::new(source),
            limits: ExecutionLimits::CONTROLLED,
        },
        Default::default(),
        loaded,
        Some(resources.clone()),
    ));
    let server = HttpServer::bind_with_execution_and_resources(
        &root,
        store.clone(),
        CorePolicy::default(),
        catalog,
        readiness,
        Vec::new(),
        handle.clone(),
        resources,
        device,
    )
    .await
    .map_err(|e| format!("HTTP bind {e:?}"))?;
    let (client, auth) = client(&store, &server)?;
    if case == Case::Publish {
        let reader = Arc::downgrade(&store);
        let creator = auth.clone();
        crate::publication::surface_probe::observe_visibility(move || {
            Some(
                reader
                    .upgrade()?
                    .list_results_raw(creator.clone(), Default::default())
                    .ok()?
                    .rows
                    .len(),
            )
        })?;
    }
    let (stop, stopped) = oneshot::channel();
    let http = tokio::spawn(server.run(stopped));
    let result = if case == Case::Publish {
        observe_publication(&client, &path).await
    } else {
        observe(&client, &handle, &store, &path, observer).await
    };
    observer.resume.store(true, Ordering::Release);
    let _ = stop.send(());
    handle
        .shutdown(Instant::now() + Duration::from_secs(8))
        .await;
    http.await?.map_err(|e| format!("HTTP shutdown {e:?}"))?;
    if case == Case::Publish {
        let mut observation = result?;
        drop(handle);
        drop(client);
        // Shutdown drains attempts. Dropping the last handle closes the controller
        // channel, then its recovery task drops the remaining Store references.
        until("store owners still active", || {
            Ok(Arc::strong_count(&store) == 1)
        })
        .await?;
        drop(store);
        let fresh = open()?;
        let lease = AuthorityLease::acquire(&fresh).map_err(|_| "restart lease")?;
        let reopened = Store::open(fresh, lease, &CorePolicy::default())
            .map_err(|e| format!("restart {e:?}"))?;
        read_publication(&mut observation, &reopened, &root, auth)?;
        return Ok(observation);
    }
    result
}

async fn observe_publication(client: &Client, path: &Path) -> Result<Value> {
    use crate::publication::surface_probe;
    let submitted = submit(client, "surface", 45000).await;
    let db = witness(path)?;
    if surface_probe::selection().is_none() {
        let refusal = submitted.err().ok_or("unregistered task admitted")?;
        let Some(dissect3d_api::SubmissionClientError::Rejected(response)) =
            refusal.downcast_ref::<dissect3d_api::SubmissionClientError>()
        else {
            return Err(refusal);
        };
        if response.error.code != dissect3d_api::ErrorCode::RequiredFeatureUnsupported {
            return Err(format!("unexpected refusal {:?}", response.error.code).into());
        }
        let commits: i64 = db.query_row("SELECT count(*) FROM results", [], |r| r.get(0))?;
        let attempts: i64 = db.query_row("SELECT count(*) FROM job_attempts", [], |r| r.get(0))?;
        if attempts != 0 || commits != 0 {
            return Err("registration refusal created durable work".into());
        }
        let (calls, visible) = surface_probe::observations().ok_or("observer")?;
        return Ok(
            json!({"accepted_registration":false,"source_unchanged":attempts==0,"validator_calls":calls,
            "visible_during_validation":visible,"commits":commits}),
        );
    }
    let job = submitted?;
    until("publication did not settle", || {
        Ok(db.query_row(
            "SELECT state IN ('succeeded','failed') FROM job_execution WHERE job_id=?1",
            [job.as_str()],
            |r| r.get(0),
        )?)
    })
    .await?;
    let attempt: String = db.query_row(
        "SELECT attempt_id FROM job_attempts WHERE job_id=?1",
        [job.as_str()],
        |r| r.get(0),
    )?;
    let commits: i64 = db.query_row(
        "SELECT count(*) FROM results WHERE attempt_id=?1",
        [&attempt],
        |r| r.get(0),
    )?;
    let (calls, visible) = surface_probe::observations().ok_or("missing observer")?;
    let source = path
        .join("execution/attempts")
        .join(&attempt)
        .join("staging")
        .join(crate::execution_fixture::OUTPUT_NAME);
    let (payload, _) = surface_probe::worker_input().ok_or("missing payload")?;
    let unchanged = std::fs::read(source)? == payload.as_bytes();
    Ok(
        json!({"attempt":attempt,"commits":commits,"accepted_registration":surface_probe::selection().is_some(),
        "source_unchanged":unchanged,"validator_calls":calls,"visible_during_validation":visible}),
    )
}

fn read_publication(
    observation: &mut Value,
    store: &Store,
    root: &OwnedRoot,
    auth: crate::AuthContext,
) -> Result<()> {
    use crate::store::results::FileRole;
    let page = store
        .list_results_raw(auth, Default::default())
        .map_err(|e| format!("result lookup {e:?}"))?;
    observation["visible_after_restart"] = json!(page.rows.len());
    if let [row] = page.rows.as_slice() {
        if observation["attempt"] != row.attempt_id {
            return Err("attempt mismatch".into());
        }
        let read = |role: FileRole| -> Result<(String, Vec<u8>)> {
            let file = &row
                .files
                .iter()
                .find(|record| record.file.role == role)
                .ok_or("missing file")?
                .file;
            let bytes = crate::publication::storage::read_committed_until(
                root,
                file,
                Instant::now() + Duration::from_secs(2),
            )
            .map_err(|e| format!("result read {e:?}"))?;
            Ok((file.object_name.clone(), bytes))
        };
        let (_, manifest) = read(FileRole::Manifest)?;
        let doc: Value = dissect3d_api::decode_json(&manifest)?;
        let (id, bytes) = read(FileRole::Artifact)?;
        if doc["artifact_id"] != id || doc["sha256"] != crate::execution_fixture::sha256_hex(&bytes)
        {
            return Err("artifact mismatch".into());
        }
        observation["manifest_sha256"] = doc["sha256"].clone();
        observation["downloaded"] = json!(String::from_utf8(bytes)?);
    }
    Ok(())
}
