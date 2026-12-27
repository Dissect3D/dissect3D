use super::whole_mesh_composition_tests::{
    ADAPTER, MESH, MODEL_REF, capture, close_mesh_provider, configured_mesh_provider, export,
    read_export, request, run,
};
use super::*;
use dissect3d_api::WHOLE_MESH_TASK_ID;

const PAUSE_LAUNCH: &str = "mesh-pause-launch";
const AT_LAUNCH: &str = "mesh-at-launch";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interruption {
    WorkerExit,
    CancelAtLaunch,
}

fn pause_before_launch(source: &ProductionAttemptSource, record: &DispatchRecord) {
    let root = source.store.preparation_root();
    let pause = root.path().join(PAUSE_LAUNCH);
    if pause.is_file() {
        std::fs::write(root.path().join(AT_LAUNCH), record.job_id.as_str()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(25);
        while pause.is_file() {
            assert!(
                Instant::now() < deadline,
                "cancel did not release the launch gate"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

async fn wait_at_launch(root: &Path, job_id: &Value) {
    let reached = root.join(AT_LAUNCH);
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            match std::fs::read_to_string(&reached) {
                Ok(current) if job_id.as_str() == Some(&current) => break,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("reading launch gate: {error}"),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("B did not reach the launch boundary");
}

fn adapter_with_worker_exit(flag: &Path) -> Vec<u8> {
    let flag = serde_json::to_string(flag.to_str().unwrap()).unwrap();
    format!(
        "{}
from pathlib import Path
import os
import time

class Adapter(Adapter):
    def execute(self, attempt, context):
        flag = Path({flag})
        if flag.is_file():
            context.read_input('mesh')
            deadline = time.monotonic() + 25
            while flag.read_bytes() != b'exit':
                if time.monotonic() >= deadline:
                    raise TimeoutError('replay did not release the worker')
                time.sleep(0.01)
            flag.unlink()
            os._exit(17)
        return super().execute(attempt, context)
",
        std::str::from_utf8(ADAPTER).unwrap()
    )
    .into_bytes()
}

async fn assert_jobs(client: &TestClient, expected: &[&Value]) {
    let list = client.get("/v1/jobs").await;
    let jobs = list["items"].as_array().unwrap();
    assert!(list["next_cursor"].is_null(), "{list}");
    assert_eq!(jobs.len(), expected.len(), "{list}");
    for id in expected {
        assert!(jobs.iter().any(|job| &job["job_id"] == *id), "{list}");
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReuseRefusal {
    UnsuccessfulSource,
    UnavailableSource(StatusCode),
    IncompatibleSelection,
}

// The test caller chooses the source and checks it and the destination before
// capturing bytes or submitting dependent work.
async fn reuse(
    client: &TestClient,
    source: &Value,
    task_version: &str,
    key: &str,
) -> Result<Value, ReuseRefusal> {
    if source["state"] != "succeeded" {
        return Err(ReuseRefusal::UnsuccessfulSource);
    }
    let (manifest, _, bytes) = read_export(client, source)
        .await
        .map_err(ReuseRefusal::UnavailableSource)?;
    let binding = client
        .request(
            Method::GET,
            &format!(
                "/v1/tasks/{WHOLE_MESH_TASK_ID}?version={task_version}&support_ref={MODEL_REF}"
            ),
        )
        .send()
        .await
        .unwrap();
    if binding.status() == StatusCode::NOT_FOUND {
        return Err(ReuseRefusal::IncompatibleSelection);
    }
    assert_eq!(binding.status(), StatusCode::OK);
    assert_eq!(task_version, "1.0");
    let input = capture(client, &bytes).await;
    assert_eq!(input["sha256"], manifest.files[0].sha256.as_str());
    assert_eq!(input["byte_length"], manifest.files[0].byte_length);
    Ok(run(client, key, &input).await)
}

async fn exercise_recovery(interruption: Interruption) {
    let controls = tempfile::tempdir().unwrap();
    let exit_worker = controls.path().join("exit-worker");
    let adapter = match interruption {
        Interruption::WorkerExit => adapter_with_worker_exit(&exit_worker),
        Interruption::CancelAtLaunch => ADAPTER.to_vec(),
    };
    let before_prepare = match interruption {
        Interruption::WorkerExit => None,
        Interruption::CancelAtLaunch => Some(pause_before_launch as regressions::PrepareHook),
    };
    let (boot, other_bearer) = configured_mesh_provider(&adapter, before_prepare, |store| {
        (
            enroll_with(
                store,
                0x33,
                &[ScopeBundle::Preparation, ScopeBundle::StorageDelete],
            ),
            enroll_with(store, 0x44, &[]),
        )
    })
    .await;
    let client = &boot.service.client;
    let other = TestClient {
        http: client.http.clone(),
        base: client.base.clone(),
        bearer: other_bearer,
    };
    let export_dir = tempfile::tempdir().unwrap();
    let source_input = capture(client, MESH).await;
    let source = run(client, "publish-source", &source_input).await;
    let source_manifest = export(client, &source, export_dir.path()).await;
    let artifact = &source_manifest.files[0];
    let exported_bytes = std::fs::read(export_dir.path().join("mesh.glb")).unwrap();
    let recaptured = capture(client, &exported_bytes).await;
    assert_ne!(source_input["input_id"], recaptured["input_id"]);
    assert_eq!(recaptured["sha256"], artifact.sha256.as_str());
    let request = request(&recaptured);

    let pause = boot.data_root.join(PAUSE_LAUNCH);
    match interruption {
        Interruption::WorkerExit => std::fs::write(&exit_worker, []).unwrap(),
        Interruption::CancelAtLaunch => std::fs::write(&pause, []).unwrap(),
    }
    let committed_id = {
        // Keep the committed job identity in the harness and discard the receipt.
        let committed = client
            .post(
                "/v1/jobs",
                "interrupted",
                request.clone(),
                StatusCode::CREATED,
            )
            .await;
        assert_eq!(committed["replayed"], false);
        committed["job_id"].clone()
    };
    let replay = client
        .post("/v1/jobs", "interrupted", request, StatusCode::OK)
        .await;
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["job_id"], committed_id);
    assert_ne!(committed_id, source["job_id"]);
    assert_jobs(client, &[&source["job_id"], &committed_id]).await;
    let job_path = format!("/v1/jobs/{}", replay["job_id"].as_str().unwrap());

    if interruption == Interruption::CancelAtLaunch {
        wait_at_launch(&boot.data_root, &committed_id).await;
        let canceled = client
            .post(
                &format!("{job_path}/cancel"),
                "cancel-interrupted",
                json!({"api_version":"1.0","required_features":[]}),
                StatusCode::OK,
            )
            .await;
        assert_eq!(canceled["cancel_effect"], "requested", "{canceled}");
        assert_eq!(
            canceled["job_snapshot"]["state"], "cancel_requested",
            "{canceled}"
        );
        std::fs::remove_file(&pause).unwrap();
    } else {
        std::fs::write(&exit_worker, b"exit").unwrap();
    }
    let terminal = settled(
        client,
        &job_path,
        &["queued", "running", "cancel_requested"],
    )
    .await;
    match interruption {
        Interruption::WorkerExit => {
            assert!(
                !exit_worker.exists(),
                "B did not reach the intentional worker exit"
            );
            assert_eq!(terminal["state"], "failed", "{terminal}");
            assert_eq!(terminal["outcome"]["code"], "worker_failed", "{terminal}");
        }
        Interruption::CancelAtLaunch => assert_eq!(terminal["state"], "canceled", "{terminal}"),
    }
    assert!(terminal["attempt_id"].is_string(), "{terminal}");
    assert_eq!(terminal["result_ids"], json!([]), "{terminal}");
    assert_eq!(terminal["cleanup"]["status"], "confirmed", "{terminal}");
    assert_eq!(
        reuse(client, &terminal, "1.0", "dependent").await,
        Err(ReuseRefusal::UnsuccessfulSource)
    );
    assert_jobs(client, &[&source["job_id"], &committed_id]).await;

    let (downloaded, _, bytes) = read_export(client, &source).await.unwrap();
    assert_eq!(downloaded.files[0].artifact_id, artifact.artifact_id);
    assert_eq!(downloaded.files[0].sha256, artifact.sha256);
    assert_eq!(bytes, exported_bytes);
    let resumed = reuse(client, &source, "1.0", "explicit-resume")
        .await
        .unwrap();
    let (resumed_manifest, _, _) = read_export(client, &resumed).await.unwrap();
    let resume_input = &resumed_manifest.provenance.input_identities[0];
    assert_ne!(resumed["job_id"], committed_id);
    assert_ne!(resumed["job_id"], source["job_id"]);
    assert_ne!(resume_input.input_id.as_str(), recaptured["input_id"]);
    assert_ne!(resume_input.input_id.as_str(), source_input["input_id"]);
    assert_eq!(resume_input.sha256, artifact.sha256);

    let other_capture = capture(&other, &exported_bytes).await;
    assert_eq!(other_capture["sha256"], artifact.sha256.as_str());
    assert_ne!(other_capture["input_id"], recaptured["input_id"]);
    assert_eq!(
        reuse(&other, &source, "1.0", "denied").await,
        Err(ReuseRefusal::UnavailableSource(StatusCode::NOT_FOUND))
    );
    let forbidden_artifact = other
        .request(
            Method::GET,
            &format!("/v1/artifacts/{}", artifact.artifact_id),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_artifact.status(), StatusCode::NOT_FOUND);
    assert_jobs(&other, &[]).await;
    assert_eq!(
        reuse(client, &source, "2.0", "incompatible").await,
        Err(ReuseRefusal::IncompatibleSelection)
    );
    let deleted = client
        .post(
            "/v1/operations",
            "delete-source",
            json!({
                "api_version":"1.0", "kind":"results.delete",
                "target":{"kind":"result","result_id":source_manifest.result_id},
                "options":{}, "required_features":[],
            }),
            StatusCode::CREATED,
        )
        .await;
    let deletion = settled_operation(client, &deleted).await;
    assert_eq!(deletion["phase"], "delete_committed", "{deletion}");
    assert_eq!(
        reuse(client, &source, "1.0", "deleted").await,
        Err(ReuseRefusal::UnavailableSource(StatusCode::GONE))
    );
    assert_jobs(
        client,
        &[&source["job_id"], &committed_id, &resumed["job_id"]],
    )
    .await;

    let independent_input = capture(
        &other,
        &std::fs::read(export_dir.path().join("mesh.glb")).unwrap(),
    )
    .await;
    assert_ne!(independent_input["input_id"], other_capture["input_id"]);
    let independent = run(&other, "after-deletion", &independent_input).await;
    let (independent_manifest, _, independent_bytes) =
        read_export(&other, &independent).await.unwrap();
    assert_eq!(independent_bytes, exported_bytes);
    assert_eq!(independent_manifest.files[0].sha256, artifact.sha256);
    assert_ne!(
        independent_manifest.files[0].artifact_id,
        artifact.artifact_id
    );
    println!(
        "{interruption:?} source={} interrupted={} resumed={} independent={} source_artifact={} sha256={}",
        source["job_id"],
        committed_id,
        resumed["job_id"],
        independent["job_id"],
        artifact.artifact_id,
        artifact.sha256.as_str()
    );
    close_mesh_provider(boot).await;
}

#[tokio::test]
#[ignore = "requires the native managed CPython fixture"]
async fn lost_receipt_recovery_after_worker_exit() {
    exercise_recovery(Interruption::WorkerExit).await;
}

#[tokio::test]
#[ignore = "requires the native managed CPython fixture"]
async fn lost_receipt_recovery_after_cancel_at_launch() {
    exercise_recovery(Interruption::CancelAtLaunch).await;
}
