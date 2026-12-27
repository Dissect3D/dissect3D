//! Actual CLI binary against a protected readiness probe and scripted HTTPS.

use super::*;
use dissect3d_platform::{
    AuthorityLease, BootstrapEndpoint, BootstrapListener, OwnedRoot, RelativePath, RootPurpose,
    current_process_identity,
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

const RESULT: &str = "res_11111111111111111111111111111111";
const FIRST: &str = "art_55555555555555555555555555555555";
const SECOND: &str = "art_66666666666666666666666666666666";

#[path = "operation_receipt_regressions.rs"]
mod operation_receipt_regressions;

pub(super) const INSTALLATION: &str = "ins_0123456789abcdef0123456789abcdef";
pub(super) const CLIENT: &str = "cli_0123456789abcdef0123456789abcdef";

fn legacy() -> Value {
    serde_json::from_str::<Value>(include_str!(
        "../../../api/tests/fixtures/result_publication.json"
    ))
    .unwrap()["complete_mesh_copy"]
        .clone()
}

fn artifact(id: &str, name: &str, bytes: &[u8]) -> Value {
    json!({"artifact_id":id,"filename":name,"role":"part_mesh","format":"obj",
        "media_type":"model/obj","byte_length":bytes.len(),"sha256":sha256(bytes),
        "mandatory":true,"availability":"available","fidelity":"segmented_part"})
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|n| format!("{n:02x}"))
        .collect()
}

fn part_set(first: &[u8], second: &[u8]) -> Value {
    let legacy = legacy();
    let identity = json!([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
    let component = |id, index, file, parent, faces| {
        json!({"component_id":id,"part_index":index,"artifact_ids":[file],"parent_id":parent,
            "status":"valid","failure_reason":null,"local_transform":identity,
            "source_face_indices":[faces]})
    };
    let value = json!({
        "manifest_version":"1.0","required_features":[PART_SET_MANIFEST_FEATURE],"result_id":RESULT,
        "job_id":legacy["job_id"],"attempt_id":legacy["attempt_id"],
        "publication_id":legacy["publication_id"],"published_at_ms":legacy["published_at_ms"],
        "files":[artifact(FIRST,"part_0.obj",first),artifact(SECOND,"part_1.obj",second)],
        "components":[component("part_0",0,FIRST,None,0),component("part_1",1,SECOND,Some("part_0"),1)],
        "assembly":{"matrix_storage":"column_major","vectors":"column",
            "composition":"parent_world_times_local","normalization_transform":identity},
        "coordinates":{"axes":"unknown","handedness":"unknown","units":"unknown","scale_assumption":"unknown"},
        "segmentation":{"input_role":"mesh","input_face_count":3,"assigned_face_count":2,
            "unassigned_input_faces":[2]},
        "materials":{"status":"none","artifact_ids":[]},
        "provenance":{"resolved":legacy["provenance"]["resolved"],
            "input_identities":legacy["provenance"]["input_identities"],"effective_seed":7,
            "preprocessing_path":"fixture.segment","pipeline_stages":["prepare","segment"],
            "declared_cpu_fallbacks":[],"intentional_modifications":[],"conformance_kit_version":"1.0",
            "transformations":[],"reproducibility_limits":["reference CPU fixture"]},
        "validation":{"validator_id":PART_SET_VALIDATOR_ID,"validator_revision":PART_SET_VALIDATOR_REVISION,
            "policy":PART_SET_POLICY,"geometry_valid":true,"part_count_valid":true,"segmentation_valid":true,
            "partial":false,"missing_components":[],"findings":[{
                "severity":"warning","code":"unassigned_faces"
            }]}
    });
    assert!(decode_part_set_manifest(&serde_json::to_vec(&value).unwrap()).is_ok());
    value
}

struct Reply {
    path: String,
    body: Vec<u8>,
    media: &'static str,
    digest: String,
    filename: Option<&'static str>,
}

impl Reply {
    fn manifest(bytes: &[u8]) -> Self {
        Self {
            path: format!("/v1/results/{RESULT}/manifest"),
            body: bytes.to_vec(),
            media: "application/json",
            digest: sha256(bytes),
            filename: None,
        }
    }

    fn artifact(id: &str, filename: &'static str, bytes: &[u8], expected: &[u8]) -> Self {
        assert_eq!(bytes.len(), expected.len());
        Self {
            path: format!("/v1/artifacts/{id}"),
            body: bytes.to_vec(),
            media: if filename == "mesh.obj" {
                "application/octet-stream"
            } else {
                "model/obj"
            },
            digest: sha256(expected),
            filename: Some(filename),
        }
    }
}

async fn serve_cli(
    listener: TcpListener,
    tls: TlsAcceptor,
    instance: InstanceId,
    replies: Vec<Reply>,
) -> usize {
    let mut info: Value = serde_json::from_slice(info().response.as_ref().unwrap()).unwrap();
    info["installation_id"] = json!(INSTALLATION);
    info["instance_id"] = json!(instance);
    let operations = json!(["artifacts.read", "results.show"]);
    info["granted_operations"] = json!(["engine.info", "artifacts.read", "results.show"]);
    info["result_publication"] = json!({
        "contract_version":"rp-0.1","operations":operations,
        "limits":{"manifest_bytes_max":262144},"required_features":[RESULT_FEATURE]
    });
    let info_bytes = serde_json::to_vec(&info).unwrap();
    let mut sent = 0;
    let mut replies = replies.into_iter();
    let mut next = replies.next();
    while next.is_some() {
        let (connection, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(connection).await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 2048];
        while !request.ends_with(b"\r\n\r\n") {
            let len = stream.read(&mut buffer).await.unwrap();
            assert!(len > 0, "CLI disconnected before complete HTTP headers");
            request.extend_from_slice(&buffer[..len]);
            assert!(request.len() <= 8192);
        }
        let request = std::str::from_utf8(&request).unwrap();
        let request_line = request.lines().next().unwrap();
        let (body, media, digest, filename) = if request_line == "GET /v1/info HTTP/1.1" {
            (&info_bytes, "application/json", "", None)
        } else {
            let reply = next.as_ref().unwrap();
            assert_eq!(request_line, format!("GET {} HTTP/1.1", reply.path));
            (
                &reply.body,
                reply.media,
                reply.digest.as_str(),
                reply.filename,
            )
        };
        let digest_header = if digest.is_empty() {
            String::new()
        } else {
            format!("X-Content-SHA256: {digest}\r\n")
        };
        let attachment = filename.map_or_else(String::new, |name| {
            format!("Content-Disposition: attachment; filename=\"{name}\"\r\n")
        });
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\n{digest_header}{attachment}Connection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        for chunk in body.chunks(65_536) {
            stream.write_all(chunk).await.unwrap();
        }
        stream.flush().await.unwrap();
        if request_line != "GET /v1/info HTTP/1.1" {
            sent += 1;
            next = replies.next();
        }
    }
    sent
}

async fn command(args: &[&str], replies: Vec<Reply>) -> Output {
    command_with_peer(args, false, |listener, tls, instance, _, _| {
        serve_cli(listener, tls, instance, replies)
    })
    .await
}

pub(super) async fn command_with_peer<F>(
    args: &[&str],
    stall_reconnect: bool,
    serve: impl FnOnce(
        TcpListener,
        TlsAcceptor,
        InstanceId,
        tokio::sync::oneshot::Receiver<u32>,
        tokio::sync::oneshot::Receiver<()>,
    ) -> F,
) -> Output
where
    F: std::future::Future<Output = usize> + Send + 'static,
{
    let cli = std::env::var_os("DISSECT3D_TEST_CLI")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join(format!("dissect3d{}", std::env::consts::EXE_SUFFIX))
        });
    assert!(
        cli.is_file(),
        "build dissect3d-cli or set DISSECT3D_TEST_CLI"
    );
    let isolated = tempfile::tempdir().unwrap();
    let root = OwnedRoot::create_private(&isolated.path().join("engine"), RootPurpose::EngineData)
        .unwrap();
    let _lease = AuthorityLease::acquire(&root).unwrap();
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let nonce: String = nonce.iter().map(|n| format!("{n:02x}")).collect();
    let instance = InstanceId::parse(format!("eng_{nonce}")).unwrap();
    let bootstrap = BootstrapListener::bind(&root, instance.as_str()).unwrap();
    let endpoint = match bootstrap.endpoint() {
        BootstrapEndpoint::Unix { path } => BootstrapAddress::Unix {
            path: path.to_str().unwrap().to_owned(),
        },
        BootstrapEndpoint::WindowsPipe { name } => {
            BootstrapAddress::WindowsPipe { name: name.clone() }
        }
    };
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let (ca, acceptor) = test_tls_acceptor();
    let process = current_process_identity().unwrap();
    let record = DiscoveryRecord {
        discovery_version: "1.0".into(),
        installation_id: InstallationId::parse(INSTALLATION).unwrap(),
        instance_id: instance.clone(),
        base_url: format!("https://{}", listener.local_addr().unwrap()),
        bootstrap_endpoint: endpoint,
        process: ProcessReference {
            pid: process.pid,
            start_marker: process.start_marker,
        },
        trust_anchor_sha256: Sha256::digest(&ca).to_vec(),
        trust_anchor_der: ca,
    };
    root.write_atomic(
        &RelativePath::parse("run/endpoint.json").unwrap(),
        &serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    let config = isolated.path().join("profile.json");
    fs::write(
        &config,
        serde_json::to_vec(&json!({"connection":{"data_root":root.path()}})).unwrap(),
    )
    .unwrap();
    let profile = OwnedRoot::create_private(
        &isolated.path().join("profile.json.state"),
        RootPurpose::ClientConfig,
    )
    .unwrap();
    profile.write_atomic(&RelativePath::parse("credential.json").unwrap(), &serde_json::to_vec(&json!({
        "installation_id":INSTALLATION,"instance_id":instance,"client_id":CLIENT,"secret_hex":"5a".repeat(32),
        "enrollment_id":"enr_0123456789abcdef0123456789abcdef","state":"active"
    })).unwrap()).unwrap();

    let probe_instance = instance.clone();
    let (reconnecting, reconnect_started) = tokio::sync::oneshot::channel();
    let (stop_probe, stopped) = std::sync::mpsc::channel();
    let probe = std::thread::spawn(move || {
        // First verify the fixture profile's pin, then connect the observed command.
        for _ in 0..2 {
            let mut channel = bootstrap.accept(Duration::from_secs(10)).unwrap();
            let request: Value = serde_json::from_slice(&channel.read_frame().unwrap()).unwrap();
            assert_eq!(request["kind"], "probe");
            assert_eq!(request["instance_id"], json!(probe_instance));
            channel.write_frame(&serde_json::to_vec(&json!({
                "bootstrap_version":"1.0","installation_id":INSTALLATION,"instance_id":probe_instance,"ready":true
            })).unwrap()).unwrap();
        }
        if stall_reconnect {
            let mut second = bootstrap.accept(Duration::from_secs(10)).unwrap();
            second.read_frame().unwrap();
            reconnecting.send(()).unwrap();
            stopped.recv_timeout(Duration::from_secs(15)).unwrap();
        }
    });
    let (child_ready, child_id) = tokio::sync::oneshot::channel();
    let mut server = tokio::spawn(serve(
        listener,
        acceptor,
        instance,
        child_id,
        reconnect_started,
    ));
    let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
    let output = tokio::task::spawn_blocking(move || {
        let mut verify = Command::new(&cli);
        let mut command = Command::new(cli);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("DISSECT3D_") {
                verify.env_remove(&key);
                command.env_remove(key);
            }
        }
        let verified = verify
            .args([
                "--json",
                "--non-interactive",
                "auth",
                "verify-trust",
                "--yes",
            ])
            .env("DISSECT3D_CONFIG_FILE", &config)
            .output()
            .unwrap();
        assert!(verified.status.success(), "trust fixture: {verified:?}");
        use std::process::Stdio;
        let child = command
            .args(args)
            .arg("--non-interactive")
            .env("DISSECT3D_CONFIG_FILE", config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child_ready.send(child.id());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    let _ = stop_probe.send(());
    probe.join().unwrap();
    if let Ok(result) = tokio::time::timeout(Duration::from_millis(200), &mut server).await {
        assert!(result.unwrap() > 0);
    } else {
        server.abort();
    }
    output
}

fn checked(output: Output, code: i32) -> String {
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn download(output: &Path) -> [&str; 6] {
    [
        "--json",
        "results",
        "download",
        RESULT,
        "--output",
        output.to_str().unwrap(),
    ]
}

#[tokio::test]
async fn actual_cli_shows_part_set_and_legacy_manifests() {
    const MATERIAL: &str = "art_77777777777777777777777777777777";
    let mut part_set = part_set(b"v 0 0 0\n", b"glTF");
    part_set["files"][1]["filename"] = json!("part_1.glb");
    part_set["files"][1]["format"] = json!("glb");
    part_set["files"][1]["media_type"] = json!("model/gltf-binary");
    let mut material = artifact(MATERIAL, "colors.mtl", b"newmtl solid\n");
    material["role"] = json!("material_map");
    material["format"] = json!("mtl");
    material["media_type"] = json!("application/octet-stream");
    material["mandatory"] = json!(false);
    material["fidelity"] = json!("auxiliary_artifact");
    part_set["files"].as_array_mut().unwrap().push(material);
    part_set["materials"] = json!({
        "status": "present",
        "artifact_ids": [MATERIAL],
        "slots": [{"slot": "mtl", "artifact_id": MATERIAL}],
    });
    let manifest = serde_json::to_vec_pretty(&part_set).unwrap();
    let human = checked(
        command(
            &["results", "show", RESULT],
            vec![Reply::manifest(&manifest)],
        )
        .await,
        0,
    );
    for text in [
        "part_0",
        "part_1",
        "units=unknown",
        "2/3",
        "unassigned_faces",
        "fixture.segment",
        "column_major",
        "Artifact part_0.obj (format=obj, role=part_mesh, availability=available)",
        "Artifact part_1.glb (format=glb, role=part_mesh, availability=available)",
        "Artifact colors.mtl (format=mtl, role=material_map, availability=available)",
        "Materials: present",
        "Material artifacts: colors.mtl",
        "Material slot mtl: colors.mtl",
    ] {
        assert!(human.contains(text), "missing {text:?} in {human}");
    }
    for (component, filename) in [("part_0", "part_0.obj"), ("part_1", "part_1.glb")] {
        assert!(human.lines().any(|line| line.starts_with("Part ")
            && line.contains(component)
            && line.contains(&format!("artifacts={filename}"))));
    }
    assert!(!human.contains("\"required_features\""), "{human}");
    let legacy = serde_json::to_vec_pretty(&legacy()).unwrap();
    let legacy_human = checked(
        command(&["results", "show", RESULT], vec![Reply::manifest(&legacy)]).await,
        0,
    );
    assert_eq!(legacy_human.trim_end().as_bytes(), legacy);
    for raw in [manifest, legacy] {
        let stdout = checked(
            command(
                &["--json", "results", "show", RESULT],
                vec![Reply::manifest(&raw)],
            )
            .await,
            0,
        );
        let envelope: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(envelope["command"], "results show");
        assert_eq!(
            envelope["data"],
            serde_json::from_slice::<Value>(&raw).unwrap()
        );
        assert!(stdout.contains(std::str::from_utf8(&raw).unwrap()));
    }
    let mut invalid = part_set;
    invalid["components"][0]["parent_id"] = json!("part_1");
    let bytes = serde_json::to_vec(&invalid).unwrap();
    let output = command(&["results", "show", RESULT], vec![Reply::manifest(&bytes)]).await;
    assert!(!output.status.success());
    assert!(!String::from_utf8(output.stdout).unwrap().contains("part_1"));
}

#[tokio::test]
async fn actual_cli_downloads_both_profiles_and_reports_partial_local_failures() {
    let root = tempfile::tempdir().unwrap();
    let mut first = b"v 0 0 0\n".to_vec();
    first.resize(1_048_577, b' ');
    let second = b"v 1 0 0\n";
    let manifest = serde_json::to_vec_pretty(&part_set(&first, second)).unwrap();
    let complete = root.path().join("complete");
    let output = command(
        &download(&complete),
        vec![
            Reply::manifest(&manifest),
            Reply::artifact(FIRST, "part_0.obj", &first, &first),
            Reply::artifact(SECOND, "part_1.obj", second, second),
        ],
    )
    .await;
    let json: Value = serde_json::from_str(&checked(output, 0)).unwrap();
    assert_eq!(json["data"]["complete"], true);
    assert_eq!(fs::read(complete.join("part_0.obj")).unwrap(), first);
    assert_eq!(fs::read(complete.join("part_1.obj")).unwrap(), second);
    assert_eq!(fs::read(complete.join("manifest.json")).unwrap(), manifest);

    for no_overwrite in [false, true] {
        let partial = root
            .path()
            .join(if no_overwrite { "existing" } else { "mismatch" });
        fs::create_dir(&partial).unwrap();
        if no_overwrite {
            fs::write(partial.join("part_1.obj"), b"keep this").unwrap();
        }
        let received = if no_overwrite { second } else { b"v 2 0 0\n" };
        let output = command(
            &download(&partial),
            vec![
                Reply::manifest(&manifest),
                Reply::artifact(FIRST, "part_0.obj", &first, &first),
                Reply::artifact(SECOND, "part_1.obj", received, second),
            ],
        )
        .await;
        let json: Value = serde_json::from_str(&checked(output, 16)).unwrap();
        assert_eq!(
            json["error"]["category"],
            if no_overwrite {
                "output_already_exists"
            } else {
                "integrity_mismatch"
            }
        );
        assert_eq!(json["data"]["complete"], false);
        assert_eq!(json["data"]["completed_files"].as_array().unwrap().len(), 1);
        assert_eq!(json["data"]["completed_files"][0]["filename"], "part_0.obj");
        assert_eq!(fs::read(partial.join("part_0.obj")).unwrap(), first);
        assert!(!partial.join("manifest.json").exists());
        assert!(!fs::read_dir(&partial).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')
        }));
        if no_overwrite {
            assert_eq!(fs::read(partial.join("part_1.obj")).unwrap(), b"keep this");
        } else {
            assert!(!partial.join("part_1.obj").exists());
        }
    }

    let mut legacy = legacy();
    for record in [
        "/files/0",
        "/provenance/input_identities/0",
        "/provenance/resolved/inputs/mesh/0",
    ] {
        let record = legacy.pointer_mut(record).unwrap();
        record["byte_length"] = json!(second.len());
        record["sha256"] = json!(sha256(second));
    }
    let old_raw = serde_json::to_vec_pretty(&legacy).unwrap();
    assert!(decode_result_manifest(&old_raw).is_ok());
    let destination = root.path().join("legacy");
    checked(
        command(
            &download(&destination),
            vec![
                Reply::manifest(&old_raw),
                Reply::artifact(FIRST, "mesh.obj", second, second),
            ],
        )
        .await,
        0,
    );
    assert_eq!(
        fs::read(destination.join("manifest.json")).unwrap(),
        old_raw
    );
    let name = legacy["files"][0]["filename"].as_str().unwrap();
    assert_eq!(fs::read(destination.join(name)).unwrap(), second);
}

#[tokio::test]
async fn actual_cli_downloads_portable_glb_for_offline_reopen() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("portable-glb");
    let manifest = include_bytes!("../../../api/tests/fixtures/whole-mesh-manifest.json");
    let bytes = include_bytes!("../fixtures/whole-mesh/triangle.glb");
    let artifact = Reply {
        path: format!("/v1/artifacts/{FIRST}"),
        body: bytes.to_vec(),
        media: dissect3d_api::GLB_MEDIA_TYPE,
        digest: sha256(bytes),
        filename: Some("mesh.glb"),
    };
    let output = command(
        &download(&destination),
        vec![Reply::manifest(manifest), artifact],
    )
    .await;
    let report: Value = serde_json::from_str(&checked(output, 0)).unwrap();
    assert_eq!(report["data"]["complete"], true);
    let files = report["data"]["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["filename"], "mesh.glb");
    assert_eq!(files[1]["filename"], "manifest.json");
    assert_eq!(
        fs::read(destination.join("manifest.json")).unwrap(),
        manifest
    );
    assert_eq!(fs::read(destination.join("mesh.glb")).unwrap(), bytes);
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/reopen_portable_mesh.py");
    let python = std::env::var_os("DISSECT3D_TEST_PYTHON")
        .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into());
    let reopened = Command::new(python)
        .args(["-I", "-B"])
        .arg(script)
        .arg(&destination)
        .output()
        .unwrap();
    assert!(
        reopened.status.success(),
        "{}",
        String::from_utf8_lossy(&reopened.stderr)
    );
    let reopened: Value = serde_json::from_slice(&reopened.stdout).unwrap();
    assert_eq!(reopened["sha256"], sha256(bytes));
    assert_eq!(reopened["triangle_count"], 1);
}

#[tokio::test]
async fn actual_cli_refuses_unknown_required_manifest_features() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("out");
    let mut manifest = part_set(b"one", b"two");
    manifest["required_features"] =
        json!([PART_SET_MANIFEST_FEATURE, "result_publication.future-9.0"]);
    let bytes = serde_json::to_vec(&manifest).unwrap();
    for args in [
        &["--json", "results", "show", RESULT][..],
        &download(&destination),
    ] {
        let output = command(args, vec![Reply::manifest(&bytes)]).await;
        let json: Value = serde_json::from_str(&checked(output, 5)).unwrap();
        assert_eq!(json["error"]["category"], "incompatible");
    }
    assert!(!destination.exists());
}
