//! Narrow kit bridge for raw admission controls using the ordinary CLI profile.

use crate::config::ConfigFile;
use crate::connection::{Profile, qualification_pin};
use dissect3d_api::{Client, ClientId, ClientLimits, IdempotencyKey, JobsQuery, decode_json};
use dissect3d_platform::{
    AdapterWorkerCensus, AdapterWorkerSelector, OwnedRoot, ProcessIdentity, ProcessWatcher,
    RootPurpose, launch_engine,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const VERSION: &str = "1.0";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_FRAME_BYTES: u64 = 1_100_000;
const REQUIRED_GRANTS: &[&str] = &["jobs.show", "jobs.list", "jobs.submit", "inputs.create"];

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Version {},
    Launch {},
    Raw {
        pin: String,
        creator: ClientId,
        route: VectorRoute,
        media: String,
        bytes: Vec<u8>,
    },
    List {
        pin: String,
        creator: ClientId,
        cursor: Option<String>,
    },
    BeginCensus {
        interpreter: PathBuf,
        module: String,
        class: String,
    },
    Census {},
    ConfirmExit {},
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum VectorRoute {
    Input,
    Job,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    version: String,
    request: Request,
}

struct Launch {
    root: PathBuf,
    identity: ProcessIdentity,
    watcher: ProcessWatcher,
    pin: Option<String>,
}

impl Launch {
    fn verify(&self, timeout: Duration) -> Result<String, dissect3d_connection::ReadinessError> {
        use dissect3d_connection::ReadinessError;
        let root = OwnedRoot::open(&self.root, RootPurpose::EngineData)
            .map_err(|_| ReadinessError::Unavailable)?;
        let discovery = dissect3d_connection::verify_engine(&root, timeout)?.discovery;
        if discovery.process.pid != self.identity.pid
            || discovery.process.start_marker != self.identity.start_marker
        {
            return Err(ReadinessError::Incompatible);
        }
        qualification_pin(&root, &discovery).map_err(|_| ReadinessError::Incompatible)
    }
}

impl Drop for Launch {
    fn drop(&mut self) {
        // On broken transport, retire only the process this invocation started.
        if matches!(self.watcher.wait(Duration::ZERO), Ok(false)) {
            let _ = self.watcher.kill();
            let _ = self.watcher.wait(PROBE_TIMEOUT);
        }
    }
}

#[derive(Default)]
struct Session {
    launch: Option<Launch>,
    census: Option<AdapterWorkerCensus>,
}

fn configuration() -> Result<(PathBuf, ConfigFile), &'static str> {
    let path = PathBuf::from(std::env::var_os("DISSECT3D_CONFIG_FILE").ok_or("missing_config")?);
    if !path.is_absolute() {
        return Err("invalid_config");
    }
    let config = ConfigFile::load(&path, true, false).map_err(|_| "invalid_config")?;
    Ok((path, config))
}

fn destination(config: &ConfigFile, field: &str) -> Result<PathBuf, &'static str> {
    let path = PathBuf::from(config.connection_value(field).ok_or("invalid_config")?);
    if !path.is_absolute() {
        return Err("invalid_config");
    }
    Ok(path)
}

impl Session {
    fn launch(&mut self) -> Result<Value, &'static str> {
        if self.launch.is_some() {
            return Err("already_launched");
        }
        let (_, config) = configuration()?;
        let binary = destination(&config, "engine_binary")?;
        let root = destination(&config, "data_root")?;
        if !matches!(std::fs::symlink_metadata(&root), Err(error) if error.kind() == io::ErrorKind::NotFound)
        {
            return Err("data_root_must_be_fresh");
        }
        let identity = launch_engine(&binary, &root).map_err(|_| "launch_failed")?;
        let watcher = ProcessWatcher::new_terminable(&identity).map_err(|_| "watch_failed")?;
        let launch = self.launch.insert(Launch {
            root,
            identity,
            watcher,
            pin: None,
        });
        let pin = dissect3d_connection::observe_readiness(
            Duration::from_secs(20),
            Duration::from_millis(100),
            |remaining| launch.verify(remaining.min(PROBE_TIMEOUT)),
        )
        .map_err(|_| "readiness_unconfirmed")?;
        launch.pin = Some(pin.clone());
        Ok(json!({"pin": pin}))
    }

    async fn client(&self, pin: &str, creator: &ClientId) -> Result<Client, &'static str> {
        let launch = self.launch.as_ref().ok_or("not_launched")?;
        if launch.pin.as_deref() != Some(pin) {
            return Err("pin_mismatch");
        }
        let (path, config) = configuration()?;
        if destination(&config, "data_root")? != launch.root {
            return Err("pin_mismatch");
        }
        let profile = Profile::open_existing(&path).map_err(|_| "invalid_profile")?;
        let root =
            OwnedRoot::open(&launch.root, RootPurpose::EngineData).map_err(|_| "pin_mismatch")?;
        let limits = ClientLimits {
            max_response_bytes: 262_144,
            ..ClientLimits::default()
        };
        let engine = profile
            .connection(Path::new(&launch.root), PROBE_TIMEOUT, limits)
            .map_err(|_| "connection_refused")?;
        if qualification_pin(&root, &engine.discovery).map_err(|_| "pin_mismatch")? != pin {
            return Err("pin_mismatch");
        }
        let credential = profile
            .credential_snapshot(&config, &engine)
            .map_err(|_| "credential_refused")?;
        if &credential.client_id != creator {
            return Err("creator_mismatch");
        }
        let client = engine
            .client(credential)
            .map_err(|_| "credential_refused")?;
        let status = client
            .auth_status()
            .await
            .map_err(|_| "authorization_refused")?;
        if !status.active
            || &status.client_id != creator
            || !REQUIRED_GRANTS.iter().all(|required| {
                status
                    .granted_operations
                    .iter()
                    .any(|actual| actual == required)
            })
        {
            return Err("authorization_refused");
        }
        Ok(client)
    }

    async fn handle(&mut self, request: Request) -> Result<Value, &'static str> {
        match request {
            Request::Version {} => Ok(json!({"version": VERSION})),
            Request::Launch {} => self.launch(),
            Request::Raw {
                pin,
                creator,
                route,
                media,
                bytes,
            } => {
                let key = match route {
                    VectorRoute::Input => None,
                    VectorRoute::Job => {
                        let mut random = [0; 16];
                        getrandom::fill(&mut random).map_err(|_| "key_generation_failed")?;
                        let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
                        Some(IdempotencyKey::parse(hex).map_err(|_| "key_generation_failed")?)
                    }
                };
                let (status, body) = self
                    .client(&pin, &creator)
                    .await?
                    .qualification_admission_vector(bytes, &media, key.as_ref())
                    .await
                    .map_err(|_| "vector_transport_failed")?;
                Ok(json!({"status": status, "body": body}))
            }
            Request::List {
                pin,
                creator,
                cursor,
            } => {
                let page = self
                    .client(&pin, &creator)
                    .await?
                    .execution_jobs(JobsQuery {
                        limit: Some(50),
                        cursor,
                    })
                    .await
                    .map_err(|_| "listing_failed")?;
                serde_json::to_value(page).map_err(|_| "serialization_failed")
            }
            Request::BeginCensus {
                interpreter,
                module,
                class,
            } => {
                let launch = self.launch.as_ref().ok_or("not_launched")?;
                if self.census.is_some()
                    || !interpreter.is_absolute()
                    || !interpreter.starts_with(&launch.root)
                    || module.len() > 256
                    || class.len() > 256
                    || module.is_empty()
                    || class.is_empty()
                {
                    return Err("invalid_census");
                }
                self.census = Some(AdapterWorkerCensus::new(
                    launch.identity.clone(),
                    AdapterWorkerSelector {
                        interpreter,
                        module,
                        class,
                    },
                ));
                self.sample_census()
            }
            Request::Census {} => self.sample_census(),
            Request::ConfirmExit {} => {
                let launch = self.launch.as_ref().ok_or("not_launched")?;
                if !matches!(launch.watcher.wait(PROBE_TIMEOUT), Ok(true)) {
                    return Err("exit_unconfirmed");
                }
                Ok(json!({"exited": true}))
            }
        }
    }

    fn sample_census(&mut self) -> Result<Value, &'static str> {
        let counts = self
            .census
            .as_mut()
            .ok_or("census_not_started")?
            .sample()
            .map_err(|_| "census_unconfirmed")?;
        Ok(json!({
            "matching_workers": counts.matching_workers,
            "observed_workers": counts.observed_workers,
            "surviving_descendants": counts.surviving_descendants
        }))
    }
}

fn serve(mut input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut session = Session::default();
    loop {
        let mut line = Vec::new();
        if input
            .by_ref()
            .take(MAX_FRAME_BYTES + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        if line.len() as u64 > MAX_FRAME_BYTES || line.last() != Some(&b'\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid qualification frame",
            ));
        }
        let result = match decode_json::<Frame>(&line) {
            Ok(frame) if frame.version == VERSION => {
                runtime.block_on(session.handle(frame.request))
            }
            _ => Err("invalid_frame"),
        };
        let response = match result {
            Ok(data) => json!({"version": VERSION, "ok": true, "data": data}),
            Err(code) => json!({"version": VERSION, "ok": false, "error": code}),
        };
        serde_json::to_writer(&mut output, &response)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}

/// Run the kit-only example's bounded versioned transport.
pub fn run_qualification_admission() -> io::Result<()> {
    if std::env::args_os().skip(1).eq(["--hardware"]) {
        // Driver calls run only in this one-shot child, before engine launch.
        let devices = match dissect3d_platform::detect_native_accelerators() {
            dissect3d_platform::NativeProbeSnapshot::Ok(devices) if devices.len() <= 64 => devices,
            _ => Vec::new(),
        };
        let classes: Vec<_> = devices
            .into_iter()
            .filter_map(|device| {
                use dissect3d_platform::NativeHardwareClass;
                const OS: &str = std::env::consts::OS;
                const ARCH: &str = std::env::consts::ARCH;
                Some(match device.hardware_class? {
                    NativeHardwareClass::Cuda {
                        os_build,
                        pci_vendor_id,
                        pci_device_id,
                        pci_subsystem_id,
                    } => json!({"accelerator_kind": "nvidia_cuda", "os": OS, "arch": ARCH,
                           "os_build": os_build, "driver_version": device.driver_or_os_version,
                           "pci_vendor_id": format!("0x{pci_vendor_id:04x}"),
                           "pci_device_id": format!("0x{pci_device_id:04x}"),
                           "pci_subsystem_id": format!("0x{pci_subsystem_id:08x}")}),
                    NativeHardwareClass::Mps {
                        os_build,
                        soc_model,
                    } => json!({"accelerator_kind": "apple_mps", "os": OS, "arch": ARCH,
                           "os_build": os_build, "soc_model": soc_model}),
                })
            })
            .collect();
        let mut output = io::stdout().lock();
        serde_json::to_writer(
            &mut output,
            &json!({"version": VERSION, "classes": classes}),
        )?;
        return output.write_all(b"\n");
    }
    if std::env::args_os().len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown kit helper option",
        ));
    }
    serve(io::stdin().lock(), io::stdout().lock())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_handshake_uses_closed_protocol() {
        let input = br#"{"version":"0.9","request":{"kind":"version"}}
{"version":"1.0","request":{"kind":"version","unexpected":true}}
{"version":"1.0","request":{"kind":"version"}}
"#;
        let mut output = Vec::new();
        serve(&input[..], &mut output).unwrap();
        let responses: Vec<Value> = output
            .split(|&byte| byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| decode_json(line).unwrap())
            .collect();
        assert_eq!(
            responses,
            [
                json!({"version":"1.0","ok":false,"error":"invalid_frame"}),
                json!({"version":"1.0","ok":false,"error":"invalid_frame"}),
                json!({"version":"1.0","ok":true,"data":{"version":"1.0"}}),
            ]
        );
    }
}
