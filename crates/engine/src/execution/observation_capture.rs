//! Capture two independent readers against one running managed provider.
//! The fixture controls sampling and worker barriers. Discovery, bootstrap,
//! credential validation and the CLI are the ordinary implementations.
use super::*;
use dissect3d_api::{BootstrapAddress, DiscoveryRecord, ProcessReference};
use dissect3d_platform::{
    BootstrapEndpoint, BootstrapListener, ProbeCommand, ProbeExitStatus, current_process_identity,
    run_probe_process,
};
use std::sync::mpsc;

pub(super) struct Capture<'a> {
    client: &'a TestClient,
    directory: PathBuf,
    profile: tempfile::TempDir,
    stop: mpsc::Sender<()>,
    bootstrap: Option<std::thread::JoinHandle<()>>,
}

impl<'a> Capture<'a> {
    pub(super) fn new(store: &Arc<Store>, running: &'a RunningProvider, run_name: &str) -> Self {
        let parent = PathBuf::from(
            std::env::var_os("D3D_PRODUCTION_OBSERVATIONS").expect("fresh capture directory"),
        );
        assert!(parent.is_absolute());
        if run_name == "primary" {
            assert!(
                parent.read_dir().unwrap().next().is_none(),
                "stale capture directory"
            );
        }
        let directory = parent.join(run_name);
        std::fs::create_dir(&directory).unwrap();
        let root = store.preparation_root();
        let id = store.identity().unwrap();
        let listener = BootstrapListener::bind(&root, id.instance_id.as_str()).unwrap();
        let bootstrap_endpoint = match listener.endpoint() {
            BootstrapEndpoint::Unix { path } => BootstrapAddress::Unix {
                path: path.to_str().unwrap().to_owned(),
            },
            BootstrapEndpoint::WindowsPipe { name } => {
                BootstrapAddress::WindowsPipe { name: name.clone() }
            }
        };
        let process = current_process_identity().unwrap();
        let record = DiscoveryRecord {
            discovery_version: "1.0".to_owned(),
            installation_id: id.installation_id,
            instance_id: id.instance_id,
            base_url: running.client.base.clone(),
            bootstrap_endpoint,
            process: ProcessReference {
                pid: process.pid,
                start_marker: process.start_marker,
            },
            trust_anchor_der: running.ca_der.clone(),
            trust_anchor_sha256: Sha256::digest(&running.ca_der).to_vec(),
        };
        root.write_atomic(
            &RelativePath::parse("run/endpoint.json").unwrap(),
            &serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        let profile = tempfile::tempdir().unwrap();
        std::fs::write(
            profile.path().join("profile.json"),
            json!({"connection":{"data_root":root.path()}}).to_string(),
        )
        .unwrap();
        let state = OwnedRoot::create_private(
            &profile.path().join("profile.json.state"),
            RootPurpose::ClientConfig,
        )
        .unwrap();
        let (client, secret) = running.client.bearer.split_once('.').unwrap();
        let credential = json!({
            "installation_id":record.installation_id, "instance_id":record.instance_id,
            "client_id":client, "secret_hex":secret,
            "enrollment_id":format!("enr_{}", "33".repeat(16)), "state":"active"
        });
        state
            .write_atomic(
                &RelativePath::parse("credential.json").unwrap(),
                &serde_json::to_vec(&credential).unwrap(),
            )
            .unwrap();
        let (stop, stopped) = mpsc::channel();
        let store = store.clone();
        let bootstrap = std::thread::spawn(move || {
            while matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                let _ = crate::serve_bootstrap_once(&listener, &store, Duration::from_millis(100));
            }
        });
        Self {
            client: &running.client,
            directory,
            profile,
            stop,
            bootstrap: Some(bootstrap),
        }
    }

    pub(super) fn write(&self, name: &str, value: &Value) {
        let mut file =
            std::fs::File::create_new(self.directory.join(format!("{name}.json"))).unwrap();
        serde_json::to_writer_pretty(&mut file, value).unwrap();
        file.flush().unwrap();
    }

    pub(super) async fn page(&self, name: &str, loaded: bool) -> Value {
        let route = if loaded {
            "/v1/models?loaded=true"
        } else {
            "/v1/models"
        };
        self.pair(
            name,
            route,
            &["models", if loaded { "loaded" } else { "list" }],
        )
        .await
    }

    pub(super) async fn pair(&self, name: &str, route: &str, arguments: &[&str]) -> Value {
        let http = tokio::time::timeout(Duration::from_secs(10), self.client.get(route))
            .await
            .unwrap();
        self.write(name, &http);
        let args = std::iter::once("--json")
            .chain(arguments.iter().copied())
            .map(OsString::from)
            .collect();
        let config = self.profile.path().join("profile.json");
        let result = tokio::task::spawn_blocking(move || {
            let command = ProbeCommand {
                executable: std::env::var_os("DISSECT3D_TEST_CLI")
                    .expect("CLI binary")
                    .into(),
                args,
                env: vec![("DISSECT3D_CONFIG_FILE".into(), config.into_os_string())],
                timeout: Duration::from_secs(10),
                max_stdout_bytes: 1_048_576,
                max_stderr_bytes: 4096,
            };
            run_probe_process(&command).unwrap()
        })
        .await
        .unwrap();
        assert!(result.cleanup_confirmed && !result.stdout_truncated);
        let envelope: Value = serde_json::from_slice(&result.stdout).unwrap();
        self.write(&format!("{name}-cli"), &envelope);
        assert_eq!(
            result.status,
            ProbeExitStatus::Exited(0),
            "{name}: {envelope}"
        );
        assert_eq!(envelope["ok"], true);
        // The independent parity checker compares the two captures, allowing
        // only per-request observation times to differ in the loaded facts.
        http
    }
}

impl Drop for Capture<'_> {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        self.bootstrap.take().unwrap().join().unwrap();
    }
}
