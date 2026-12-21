use super::attempt_files::{
    AttemptInput, attempt_folder, prepare_attempt_files, prepare_attempt_files_for_host,
};
use super::controller::{AttemptSource, ExecutionDependencies, ExecutionLimits, PreparedAttempt};
use super::launcher::PlatformLauncher;
use super::legality::WorkerExpectation;
use super::production_source::{recheck_prepared_resolution, sealed_host_digest};
use super::scheduler::Eligibility;
use super::types::{AttemptPlan, SupervisionLimits, VerifiedAttemptInput};
use crate::domain::adapter_platform::{TaskShape, resolution_byte_ceiling_for_host_digest};
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::domain::publication_policy::PublicationLimitsMode;
use crate::policy::CorePolicy;
use crate::preparation::PreparedExecution;
use crate::store::Store;
use crate::store::execution::{DispatchRecord, QueuedCandidate};
use dissect3d_api::{ContentDigest, InputId, InputIdentity, SelectionSnapshot};
use dissect3d_platform::preparation_files::StagedPreparationFile;
use dissect3d_platform::{AuthorityLease, OwnedRoot, RelativePath, RootPurpose, WorkerCommand};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const KNOWN: &str = "66f53048115a57e62a7c58ace1e59b0927f5043a272da85775a71d803b05f2f2";
const HOST_PACKAGE: &str = "runtime/dissect3d_adapter_host";
const OLD_OR_UNKNOWN_CEILING: usize = 65_536;
const KNOWN_CEILING: usize = 1_048_576;
// Frozen bytes-only release from 67c0e94. The shipping host has its own pair matrix.
const HOST: &[(&str, &str)] = &[
    (
        "__init__.py",
        include_str!(
            "../../../../adapters/partcrafter/packaging/bytes_only/dissect3d_adapter_host/__init__.py"
        ),
    ),
    (
        "__main__.py",
        include_str!(
            "../../../../adapters/partcrafter/packaging/bytes_only/dissect3d_adapter_host/__main__.py"
        ),
    ),
    (
        "context.py",
        include_str!(
            "../../../../adapters/partcrafter/packaging/bytes_only/dissect3d_adapter_host/context.py"
        ),
    ),
    (
        "gate.py",
        include_str!(
            "../../../../adapters/partcrafter/packaging/bytes_only/dissect3d_adapter_host/gate.py"
        ),
    ),
    (
        "host.py",
        include_str!(
            "../../../../adapters/partcrafter/packaging/bytes_only/dissect3d_adapter_host/host.py"
        ),
    ),
    (
        "protocol.py",
        include_str!(
            "../../../../adapters/partcrafter/packaging/bytes_only/dissect3d_adapter_host/protocol.py"
        ),
    ),
];

fn bounded_prepared_resolution(
    selection: &SelectionSnapshot,
    shape: TaskShape,
    fallbacks: &[String],
    assets: &BTreeMap<String, Vec<PathBuf>>,
    digest: &str,
) -> Result<Vec<u8>, ()> {
    crate::domain::adapter_platform::bounded_prepared_resolution(
        selection,
        shape,
        fallbacks,
        assets,
        digest,
        PublicationLimitsMode::PartSet10.candidate_policy(),
    )
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn selection() -> SelectionSnapshot {
    serde_json::from_value(json!({
        "support_id": "fixture", "support_ref": "fixture@1", "support_sha256": "",
        "code": {"upstream_repository": "", "upstream_revision": "", "executed_repository": "",
                 "executed_revision": "", "patches": [], "build_provenance": ""},
        "adapter": {"id": "fixture", "revision": "1", "sha256": "", "interface_version": "1.0",
                    "required_worker_features": []},
        "task_binding_id": "task", "task": {"id": "image.count", "version": "1.0"},
        "assets": [], "schemas": [], "runtime_id": "runtime", "runtime_ref": "runtime@1",
        "runtime_sha256": "", "variant": "fixture"
    }))
    .unwrap()
}

fn previous_document(
    selection: &SelectionSnapshot,
    assets: &BTreeMap<String, Vec<PathBuf>>,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "resolution_version": "ap-prepared-1.0",
        "support_ref": selection.support_ref,
        "task": selection.task,
        "task_shape": "image_part_count",
        "runtime_ref": selection.runtime_ref,
        "variant": selection.variant,
        "declared_cpu_fallbacks": [],
        "asset_files": assets,
    }))
    .unwrap()
}

fn expanded_assets(selection: &SelectionSnapshot, size: usize) -> BTreeMap<String, Vec<PathBuf>> {
    let path = |index| {
        PathBuf::from(format!(
            r"C:\private\realizations\asset-9a53f08940304d0412345661\weights\part-雪-{index:06}.bin"
        ))
    };
    let mut assets = BTreeMap::from([("weights".to_owned(), vec![path(0)])]);
    let base = previous_document(selection, &assets).len();
    let stride = serde_json::to_vec(&path(0)).unwrap().len() + 1;
    let count = (size - base) / stride;
    let paths = assets.get_mut("weights").unwrap();
    paths.extend((1..=count).map(path));
    let last = paths.last_mut().unwrap();
    let mut padded = last.to_str().unwrap().to_owned();
    padded.push_str(&"x".repeat((size - base) % stride));
    *last = padded.into();
    assets
}

fn install_host(root: &OwnedRoot, extra: &str) -> PreparedExecution {
    root.ensure_private_directory(&RelativePath::parse(HOST_PACKAGE.to_owned()).unwrap())
        .unwrap();
    let runtime_files = HOST
        .iter()
        .map(|(name, source)| {
            // The release closure is computed over Git-clean LF bytes on both hosts.
            let mut source = source.replace("\r\n", "\n");
            if *name == "protocol.py" {
                source.push_str(extra);
            }
            let path = RelativePath::parse(format!("{HOST_PACKAGE}/{name}")).unwrap();
            root.write_atomic(&path, source.as_bytes()).unwrap();
            StagedPreparationFile::new(path, digest(source.as_bytes()), source.len() as u64, false)
        })
        .collect();
    PreparedExecution {
        target: ResolvedPreparationTarget::Model {
            model_id: "fixture".into(),
            runtime_id: "runtime".into(),
            variant: Some("fixture".into()),
        },
        interpreter: std::env::current_exe().unwrap(),
        python_home: root.path().to_owned(),
        module_dir: RelativePath::parse("runtime".to_owned()).unwrap(),
        runtime_files,
        asset_files: BTreeMap::new(),
        accelerator: None,
    }
}

#[test]
fn upgraded_producer_counts_exact_prepared_json_for_each_verified_pair() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let known = install_host(&root, "");
    let known = sealed_host_digest(&root, &known).unwrap();
    assert_eq!(known, KNOWN);
    let unknown = install_host(&root, "\n# Different verified closure\n");
    let unknown = sealed_host_digest(&root, &unknown).unwrap();
    assert_ne!(unknown, KNOWN);
    assert_eq!(
        resolution_byte_ceiling_for_host_digest(&known),
        KNOWN_CEILING
    );
    assert_eq!(
        resolution_byte_ceiling_for_host_digest(&unknown),
        OLD_OR_UNKNOWN_CEILING
    );

    let selection = selection();
    for size in [65_536, 65_537, 1_048_576, 1_048_577] {
        let assets = expanded_assets(&selection, size);
        let previous = previous_document(&selection, &assets);
        assert_eq!(previous.len(), size);
        for (digest, cap) in [
            (known.as_str(), KNOWN_CEILING),
            (unknown.as_str(), OLD_OR_UNKNOWN_CEILING),
            ("", OLD_OR_UNKNOWN_CEILING),
        ] {
            let serialized = bounded_prepared_resolution(
                &selection,
                TaskShape::ImagePartCount,
                &[],
                &assets,
                digest,
            );
            if size <= cap {
                assert_eq!(serialized.unwrap(), previous);
            } else {
                assert_eq!(serialized, Err(()), "{digest} accepted {size} bytes");
            }
        }
    }
}

#[test]
fn mismatched_sealed_inventory_refuses_instead_of_selecting_legacy_ceiling() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let known = install_host(&root, "");
    install_host(&root, "\n# Mutation after sealing\n");
    assert_eq!(
        sealed_host_digest(&root, &known),
        Err(dissect3d_api::ErrorCode::IntegrityCheckFailed)
    );
}

#[test]
fn legacy_attempt_files_refuse_oversize_before_creating_files() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let path = RelativePath::parse("input.bin".to_owned()).unwrap();
    root.write_atomic(&path, b"input").unwrap();
    let reader = root.open_immutable_input(&path).unwrap();
    let input = AttemptInput {
        role: "image",
        reader: &reader,
        sha256: "",
        byte_length: 5,
    };
    let attempt_id = format!("att_{}", "1".repeat(32));
    let folder = root.path_for_native_vfs(&attempt_folder(&attempt_id).unwrap());
    let mut command = WorkerCommand::new(std::env::current_exe().unwrap());
    for (resolution, parameters) in [(65_537, 65_536), (65_536, 65_537)] {
        let result = prepare_attempt_files(
            &root,
            &attempt_id,
            &vec![b' '; resolution],
            &vec![b' '; parameters],
            std::slice::from_ref(&input),
            &mut command,
        );
        assert!(
            result.is_err(),
            "accepted {resolution} + {parameters} bytes"
        );
        assert!(!folder.exists());
    }
}

#[test]
fn known_pair_file_gate_counts_each_document_separately() {
    let temp = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&temp.path().join("engine"), RootPurpose::EngineData).unwrap();
    let path = RelativePath::parse("input.bin".to_owned()).unwrap();
    root.write_atomic(&path, b"input").unwrap();
    let reader = root.open_immutable_input(&path).unwrap();
    let known = sealed_host_digest(&root, &install_host(&root, "")).unwrap();
    let input = AttemptInput {
        role: "image",
        reader: &reader,
        sha256: "",
        byte_length: 5,
    };
    let attempt_id = format!("att_{}", "2".repeat(32));
    let folder = root.path_for_native_vfs(&attempt_folder(&attempt_id).unwrap());
    let mut command = WorkerCommand::new(std::env::current_exe().unwrap());
    for (size, parameter_size) in [
        (1_048_577, 65_536),
        (1_048_576, 65_537),
        (1_048_576, 65_536),
    ] {
        let resolution = vec![b' '; size];
        let parameters = vec![b' '; parameter_size];
        let result = prepare_attempt_files_for_host(
            &root,
            &attempt_id,
            (&resolution, &known),
            &parameters,
            std::slice::from_ref(&input),
            &mut command,
        );
        if size == 1_048_576 && parameter_size == 65_536 {
            assert_eq!(result.unwrap().resolution_sha256, digest(&resolution));
            assert_eq!(
                std::fs::read(folder.join("resolution.json")).unwrap(),
                resolution
            );
            assert_eq!(
                std::fs::read(folder.join("parameters.json")).unwrap(),
                parameters
            );
        } else {
            assert!(result.is_err());
            assert!(!folder.exists());
        }
    }
}

const RESOURCE: &str = "cpu:resolution-test";
const JOB: &str = "job_55555555555555555555555555555555";
const START_MARKER: &str = "DISSECT3D_RESOLUTION_START_MARKER";

#[test]
fn worker_entry() {
    if let Some(path) = std::env::var_os(START_MARKER) {
        assert!(
            dissect3d_platform::worker_wait_start_gate()
                .unwrap()
                .is_some()
        );
        std::fs::write(path, b"started").unwrap();
    }
}

struct LaunchRaceSource {
    root: Arc<OwnedRoot>,
    checked: Arc<AtomicBool>,
    replace_host: bool,
}

impl AttemptSource for LaunchRaceSource {
    type Launcher = PlatformLauncher;

    fn eligibility(&self, _: &QueuedCandidate) -> Eligibility {
        Eligibility::Ready {
            resources: vec![RESOURCE.into()],
        }
    }

    fn prepare(&self, record: &DispatchRecord) -> Result<PreparedAttempt<Self::Launcher>, ()> {
        let root = Arc::clone(&self.root);
        let checked = Arc::clone(&self.checked);
        let replace_host = self.replace_host;
        let selection = selection();
        let assets = expanded_assets(&selection, 65_537);
        let known = sealed_host_digest(&root, &install_host(&root, "")).unwrap();
        assert_eq!(known, KNOWN);
        let resolution = bounded_prepared_resolution(
            &selection,
            TaskShape::ImagePartCount,
            &[],
            &assets,
            &known,
        )
        .unwrap();
        let path = RelativePath::parse("input.bin".to_owned()).unwrap();
        root.write_atomic(&path, b"input").unwrap();
        let reader = root.open_immutable_input(&path).unwrap();
        let identity = InputIdentity {
            input_id: InputId::parse("inp_44444444444444444444444444444444").unwrap(),
            media_type: "application/octet-stream".into(),
            byte_length: 5,
            sha256: ContentDigest::parse(digest(b"input")).unwrap(),
        };
        let mut command = WorkerCommand::new(std::env::current_exe().unwrap());
        command.args = [
            "--exact",
            "execution::worker_resolution_pair_tests::worker_entry",
        ]
        .map(Into::into)
        .to_vec();
        command.environment.push((
            START_MARKER.into(),
            root.path().join("started").into_os_string(),
        ));
        #[cfg(unix)]
        {
            command.guardian = Some(
                std::env::current_exe()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("dissect3d-worker-guardian"),
            );
        }
        let handles = prepare_attempt_files_for_host(
            &root,
            &record.attempt_id,
            (&resolution, &known),
            b"{}",
            &[AttemptInput {
                role: "image",
                reader: &reader,
                sha256: identity.sha256.as_str(),
                byte_length: 5,
            }],
            &mut command,
        )
        .unwrap();
        let launcher = PlatformLauncher::new(command)
            .with_start_gate(None)
            .unwrap()
            .with_prelaunch_check(move |cancelled| {
                let facts = read_lifecycle(&root);
                assert_eq!(
                    (facts.state.as_str(), facts.held, facts.launches),
                    ("running", 1, 0)
                );
                let replacement = if replace_host {
                    "\n# Replaced by valid unknown host\n"
                } else {
                    ""
                };
                let mut installed = install_host(&root, replacement);
                let digest = sealed_host_digest(&root, &installed).unwrap();
                installed.asset_files = assets;
                assert_eq!(
                    resolution_byte_ceiling_for_host_digest(&digest),
                    if replace_host {
                        OLD_OR_UNKNOWN_CEILING
                    } else {
                        KNOWN_CEILING
                    }
                );
                checked.store(true, Ordering::SeqCst);
                recheck_prepared_resolution(
                    &root,
                    &installed,
                    &selection,
                    TaskShape::ImagePartCount,
                    &[],
                    (
                        &resolution,
                        &known,
                        PublicationLimitsMode::PartSet10.candidate_policy(),
                    ),
                    cancelled,
                )
                .map_err(|_| ())
            });
        Ok(PreparedAttempt {
            plan: AttemptPlan {
                expectation: WorkerExpectation {
                    worker_build_sha256: KNOWN.into(),
                    adapter_id: "fixture".into(),
                    adapter_revision: "1".into(),
                    required_features: Vec::new(),
                    resolution_sha256: handles.resolution_sha256,
                },
                resolution_handle: handles.resolution_handle,
                inputs: handles.inputs,
                output_staging_handle: handles.output_staging_handle,
                effective_parameters_handle: handles.effective_parameters_handle,
                stage_policy: super::progress::StagePolicy::BoundedSafeCode,
                publication_mode: PublicationLimitsMode::Rp01,
                limits: SupervisionLimits::CONTRACT,
                device_grant: None,
                qualification: None,
                #[cfg(feature = "test-support")]
                evidence: None,
            },
            launcher,
            staging: handles.staging,
            inputs: vec![VerifiedAttemptInput {
                role: "image".into(),
                identity,
                reader,
            }],
            part_set: None,
        })
    }
}

#[derive(Debug)]
struct Lifecycle {
    state: String,
    outcome: Option<String>,
    cleanup: String,
    held: i64,
    attempts: i64,
    launches: i64,
    results: i64,
}

#[expect(
    clippy::disallowed_methods,
    reason = "read the disposable Store snapshot as an independent witness"
)]
fn read_lifecycle(root: &OwnedRoot) -> Lifecycle {
    let db = rusqlite::Connection::open_with_flags(
        root.path().join("metadata.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT state, outcome_code, cleanup_status,
                (SELECT count(*) FROM resource_reservations WHERE released=0),
                (SELECT count(*) FROM job_attempts),
                (SELECT count(*) FROM job_attempts WHERE native_identity_json IS NOT NULL),
                (SELECT count(*) FROM results)
         FROM job_execution WHERE job_id=?1",
        [JOB],
        |row| {
            Ok(Lifecycle {
                state: row.get(0)?,
                outcome: row.get(1)?,
                cleanup: row.get(2)?,
                held: row.get(3)?,
                attempts: row.get(4)?,
                launches: row.get(5)?,
                results: row.get(6)?,
            })
        },
    )
    .unwrap()
}

#[expect(
    clippy::disallowed_methods,
    reason = "seed one queued job before turning on the disposable controller"
)]
fn seed_queue(root: &Path) {
    let db = rusqlite::Connection::open(root.join("metadata.sqlite3")).unwrap();
    db.execute_batch(
        "INSERT INTO credentials(client_id,enrollment_id,secret_digest,client_kind,created_at_ms)
         VALUES('cli_11111111111111111111111111111111','enr_11111111111111111111111111111111',zeroblob(32),'cli',1);"
    ).unwrap();
    db.execute(
        "INSERT INTO jobs VALUES(?1,'cli_11111111111111111111111111111111',1,1,'{}','verified')",
        [JOB],
    )
    .unwrap();
    db.execute("INSERT INTO job_acceptance_events VALUES(?1,1,1)", [JOB])
        .unwrap();
    db.execute(
        "INSERT INTO job_execution(job_id,snapshot_revision,state,phase,cleanup_status,updated_at_ms)
         VALUES(?1,1,'queued','queued','confirmed',1)",
        [JOB],
    ).unwrap();
}

async fn run_controlled_launch(replace_host: bool) -> (Lifecycle, bool) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("engine");
    let owned = OwnedRoot::create_private(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    drop(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    // Seed only while the actor is closed. The reopened Store owns all
    // dispatch, launch and finalization transactions.
    seed_queue(&path);
    let owned = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let store = Arc::new(Store::open(owned, lease, &CorePolicy::default()).unwrap());
    let root = store.preparation_root();
    let checked = Arc::new(AtomicBool::new(false));
    let handle = super::controller::start(ExecutionDependencies {
        store: Arc::clone(&store),
        root: Arc::clone(&root),
        source: Arc::new(LaunchRaceSource {
            root: Arc::clone(&root),
            checked: Arc::clone(&checked),
            replace_host,
        }),
        limits: ExecutionLimits::CONTROLLED,
    });
    let facts = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let facts = read_lifecycle(&root);
            if facts.state == "failed" {
                return facts;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(checked.load(Ordering::SeqCst));
    assert!(store.queued_candidates(0, 32).unwrap().is_empty());
    assert_eq!(
        handle
            .shutdown(Instant::now() + Duration::from_secs(5))
            .await,
        super::controller::ShutdownOutcome::Clean
    );
    (facts, root.path().join("started").exists())
}

#[tokio::test]
async fn committed_attempt_refuses_new_pair_before_start_and_releases_its_reservation() {
    let (facts, started) = run_controlled_launch(true).await;
    assert_eq!(facts.outcome.as_deref(), Some("worker_launch_failed"));
    assert_eq!(facts.cleanup, "confirmed");
    assert_eq!(
        (facts.held, facts.attempts, facts.launches, facts.results),
        (0, 1, 0, 0)
    );
    assert!(!started);
}

#[tokio::test]
async fn same_known_pair_reaches_native_start_marker() {
    let (facts, started) = run_controlled_launch(false).await;
    assert_eq!(facts.cleanup, "confirmed");
    assert_eq!(
        (facts.held, facts.attempts, facts.launches, facts.results),
        (0, 1, 1, 0)
    );
    assert!(started);
}

#[path = "worker_resolution_matrix.rs"]
mod worker_resolution_matrix;

#[path = "prelaunch_tests.rs"]
mod prelaunch_tests;
