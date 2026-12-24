//! Test-support only. Produce real attempt files and drive the inherited-handle reader.
use super::{
    attempt_files::{AttemptInput, attempt_folder, prepare_attempt_files_for_host},
    production_source::{recheck_prepared_resolution, sealed_host_digest},
};
use crate::{
    domain::{
        adapter_platform::{ResolutionError, TaskShape, serialize_prepared_resolution},
        preparation::ResolvedPreparationTarget,
        publication_policy::CandidatePolicy,
    },
    preparation::{
        PreparedExecution,
        worker_resolution::{HOST_FILES, HOST_PACKAGE, hex},
    },
    worker_protocol::{FrameDecoder, PROTOCOL_VERSION, decode_for_attempt, random_id},
};
use dissect3d_api::SelectionSnapshot;
use dissect3d_platform::{
    OwnedRoot, RelativePath, RootPurpose, WorkerCommand, preparation_files::StagedPreparationFile,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// Attempt files are written synchronously on the observing thread.
thread_local! {
    static OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn record_open() {
    OPENS.set(OPENS.get() + 1);
}

pub(super) fn observe(op: &str, parent: &Path, input: &[u8]) -> Result<Value> {
    let v: Value = dissect3d_api::decode_json(input)?;
    let policy = CandidatePolicy::new(serde_json::from_value(v["artifact_limit"].clone())?)
        .ok_or("zero limit")?;
    if op == "candidate" {
        let count: u16 = serde_json::from_value(v["count"].clone())?;
        let file = json!({"relative_name":"file.obj","byte_length":1,"sha256":"a".repeat(64)});
        let mut bytes = serde_json::to_vec(&json!({
            "protocol_version":PROTOCOL_VERSION,"session_id":random_id("ses_"),"message_id":random_id("msg_"),
            "kind":"candidate","job_id":random_id("job_"),"attempt_id":random_id("att_"),
            "payload":{"description_handle":"parts.json","files":vec![file;usize::from(count)]}
        }))?;
        if let Some(size) = v["frame_bytes"].as_u64() {
            if size <= bytes.len() as u64 || size > 1_048_577 {
                return Err("invalid frame length".into());
            }
            bytes.resize(usize::try_from(size)? - 1, b' ');
        }
        bytes.push(b'\n');
        let mut decoder = FrameDecoder::default();
        let accepted = decoder.push(&bytes).is_ok()
            && decoder.finish().is_ok()
            && decoder
                .next_frame()
                .is_some_and(|line| decode_for_attempt(&line, policy).is_ok());
        return Ok(json!({"accepted":accepted,"frame_bytes":bytes.len()}));
    }
    let size: usize = serde_json::from_value(v["encoded_bytes"].clone())?;
    let pair = v["pair"].as_str().ok_or("missing pair")?;
    resolution(parent, pair, size, policy)
}

fn selection() -> Result<SelectionSnapshot> {
    Ok(serde_json::from_value(json!({
        "support_id": "fixture", "support_ref": "fixture@1", "support_sha256": "",
        "code": {"upstream_repository": "", "upstream_revision": "", "executed_repository": "",
                 "executed_revision": "", "patches": [], "build_provenance": ""},
        "adapter": {"id": "fixture", "revision": "1", "sha256": "", "interface_version": "1.0",
                    "required_worker_features": []},
        "task_binding_id": "task", "task": {"id": "image.count", "version": "1.0"},
        "assets": [], "schemas": [], "runtime_id": "runtime", "runtime_ref": "runtime@1",
        "runtime_sha256": "", "variant": "fixture"
    }))?)
}

fn install(root: &OwnedRoot, pair: &str) -> Result<PreparedExecution> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut source = repo.clone();
    let suffix = match pair {
        "legacy" => {
            source = std::env::var_os("DISSECT3D_RESOLUTION_HISTORICAL_ROOT")
                .ok_or("missing historical reader")?
                .into();
            ""
        }
        "bytes_only" => {
            source = repo.join("adapters/partcrafter/packaging/bytes_only");
            ""
        }
        "approved" | "changed_before_spawn" => "",
        "unknown_claiming_capability" => "\nCANDIDATE_FILE_LIMIT_SUPPORTED = True\n",
        "unknown" => "\n# Unlisted build\n",
        _ => return Err("invalid pair".into()),
    };
    root.ensure_private_directory(
        &RelativePath::parse(format!("runtime/{HOST_PACKAGE}"))
            .map_err(|_| "private attempt file")?,
    )
    .map_err(|_| "private attempt file")?;
    let mut runtime_files = Vec::new();
    for name in HOST_FILES {
        let mut bytes = std::fs::read(source.join(HOST_PACKAGE).join(name))?;
        if name == "protocol.py" {
            bytes.extend_from_slice(suffix.as_bytes());
        }
        let path = RelativePath::parse(format!("runtime/{HOST_PACKAGE}/{name}"))
            .map_err(|_| "private attempt file")?;
        root.write_atomic(&path, &bytes)
            .map_err(|_| "private attempt file")?;
        runtime_files.push(StagedPreparationFile::new(
            path,
            hex(&Sha256::digest(&bytes)),
            bytes.len() as u64,
            false,
        ));
    }
    Ok(PreparedExecution {
        target: ResolvedPreparationTarget::Model {
            model_id: "fixture".into(),
            runtime_id: "runtime".into(),
            variant: Some("fixture".into()),
        },
        interpreter: std::env::current_exe()?,
        python_home: root.path().to_owned(),
        module_dir: RelativePath::parse("runtime".to_owned())
            .map_err(|_| "private attempt file")?,
        runtime_files,
        asset_files: Default::default(),
        accelerator: None,
    })
}

fn resolution(parent: &Path, pair: &str, size: usize, policy: CandidatePolicy) -> Result<Value> {
    let root = OwnedRoot::create_private(&parent.join("engine"), RootPurpose::EngineData)
        .map_err(|_| "private attempt file")?;
    OPENS.set(0);
    let mut installed = install(&root, pair)?;
    let digest = sealed_host_digest(&root, &installed).map_err(|_| "unverified closure")?;
    if pair == "legacy"
        && digest != "2d0ba6f2a4dc868e9e1adc34344a57cd903102cbfb27e002d5ecd82fd21f16b9"
    {
        return Err("wrong historical reader".into());
    }
    let selection = selection()?;
    let shape = TaskShape::ImagePartCount;
    let encode = |assets: &std::collections::BTreeMap<String, Vec<PathBuf>>| {
        serialize_prepared_resolution(&selection, shape, &[], assets, &digest, policy)
    };
    let id = random_id("att_");
    let path = root
        .path_for_native_vfs(&attempt_folder(&id).map_err(|_| "private attempt file")?)
        .join("resolution.json");
    let asset = |i| PathBuf::from(format!("assets/weights/part-{i:06}.bin"));
    installed
        .asset_files
        .insert("weights".into(), vec![asset(0)]);
    let bytes = encode(&installed.asset_files).and_then(|base| {
        if size < base.len() || size > 1_048_577 {
            return Err(ResolutionError::Encoding);
        }
        // Account for JSON quotes and the comma per additional ASCII path.
        let stride = asset(0).as_os_str().len() + 3;
        let remaining = size - base.len();
        let mut paths: Vec<_> = (0..=remaining / stride).map(asset).collect();
        paths[0]
            .as_mut_os_string()
            .push("x".repeat(remaining % stride));
        installed.asset_files.insert("weights".into(), paths);
        encode(&installed.asset_files)
    });
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(ResolutionError::TooLarge | ResolutionError::UnsupportedPolicy) => {
            return Ok(json!({"opens":OPENS.get(),"launches":0}));
        }
        Err(ResolutionError::Encoding) => return Err("resolution encoding".into()),
    };
    let input = RelativePath::parse("input.bin".to_owned()).map_err(|_| "private attempt file")?;
    root.write_atomic(&input, b"input")
        .map_err(|_| "private attempt file")?;
    let reader = root
        .open_immutable_input(&input)
        .map_err(|_| "private attempt file")?;
    let mut command = WorkerCommand::new(std::env::current_exe()?);
    let handles = prepare_attempt_files_for_host(
        &root,
        &id,
        (&bytes, &digest),
        b"{}",
        &[AttemptInput {
            role: "image",
            reader: &reader,
            sha256: "",
            byte_length: 5,
        }],
        &mut command,
    )
    .map_err(|_| "private attempt file")?;
    drop(command);
    let raw = std::fs::read(&path)?;
    if raw != bytes || handles.resolution_sha256 != hex(&Sha256::digest(&raw)) {
        return Err("resolution mismatch".into());
    }
    if pair == "changed_before_spawn" {
        installed.runtime_files = install(&root, "unknown")?.runtime_files;
    }
    let check = recheck_prepared_resolution(
        &root,
        &installed,
        &selection,
        shape,
        &[],
        (&bytes, &digest, policy),
        &AtomicBool::new(false),
    );
    let mut launches = 0;
    if check.is_ok() {
        let output = Command::new(if cfg!(windows) { "python" } else { "python3" })
            .arg("-B")
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/worker_resolution/reader.py"),
            )
            .arg(root.path().join("runtime"))
            .arg(&path)
            .arg(&digest)
            .arg("load")
            .output()?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
        }
        launches += 1;
    } else if check != Err(dissect3d_api::ErrorCode::IntegrityCheckFailed) {
        return Err("unexpected prelaunch failure".into());
    }
    Ok(json!({"opens":OPENS.get(),"launches":launches,"raw_utf8":String::from_utf8(raw)?}))
}

#[cfg(test)]
#[test]
fn worker_resolution_only_sealed_field_capability_can_exceed_legacy_count() {
    for pair in ["unknown_claiming_capability", "bytes_only", "approved"] {
        for limit in [65, u16::MAX] {
            let parent = tempfile::tempdir().unwrap();
            let observed = resolution(
                parent.path(),
                pair,
                4096,
                CandidatePolicy::new(limit).unwrap(),
            )
            .unwrap();
            if pair == "approved" {
                let document: Value =
                    serde_json::from_str(observed["raw_utf8"].as_str().unwrap()).unwrap();
                assert_eq!(document["candidate_file_limit"], limit);
                assert_eq!(observed["opens"], 1);
                assert_eq!(observed["launches"], 1);
            } else {
                assert!(observed["raw_utf8"].is_null());
                assert_eq!(observed["opens"], 0);
                assert_eq!(observed["launches"], 0);
            }
        }
    }
}
