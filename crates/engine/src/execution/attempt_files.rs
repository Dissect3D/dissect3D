//! Per-attempt worker file access.
//!
//! The resolution document, the effective parameters and each captured input
//! reach the worker only as inherited read-only handles opened on verified
//! private files; `execute` names them by native value. Output goes into one
//! engine-created private folder per attempt, named by
//! `output_staging_handle`. The engine keeps its `AttemptRoot` handle from
//! creation. The worker reports names relative to that folder. Capture lists
//! and opens files through the retained handle so worker paths cannot
//! redirect reads.
use crate::domain::adapter_platform::{
    EFFECTIVE_PARAMETERS_BYTES_MAX, resolution_byte_ceiling_for_host_digest,
};
use crate::worker_protocol::ExecuteInput;
use dissect3d_platform::{
    AttemptRoot, OwnedRoot, PlatformError, PrivateInputReader, RelativePath, WorkerCommand,
};

/// Engine-private parent of every attempt folder.
const ATTEMPTS_DIR: &str = "execution/attempts";
/// The schema's handle bound.
const HANDLE_BYTES_MAX: usize = 1_024;

/// One verified captured input to hand to the worker.
pub(crate) struct AttemptInput<'a> {
    pub(crate) role: &'a str,
    /// Opened with `OwnedRoot::open_immutable_input` on the captured snapshot.
    pub(crate) reader: &'a PrivateInputReader,
    pub(crate) sha256: &'a str,
    pub(crate) byte_length: u64,
}

/// The private-message values for one attempt, plus what the engine checks.
#[derive(Debug)]
pub(crate) struct AttemptHandles {
    pub(crate) resolution_handle: String,
    pub(crate) inputs: Vec<ExecuteInput>,
    pub(crate) output_staging_handle: String,
    pub(crate) effective_parameters_handle: String,
    /// The digest `loaded` must echo: the exact resolution bytes written here.
    pub(crate) resolution_sha256: String,
    /// Capture lists and opens files through the retained staging folder handle.
    pub(crate) staging: AttemptRoot,
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn relative(path: String) -> Result<RelativePath, PlatformError> {
    RelativePath::parse(path).map_err(|_| PlatformError::InvalidPath)
}

/// The engine-private folder of one attempt, `execution/attempts/<attempt>`,
/// for an `att_` + 32 lowercase hex identifier only.
pub(crate) fn attempt_folder(attempt_id: &str) -> Result<RelativePath, PlatformError> {
    let digits = attempt_id.strip_prefix("att_").unwrap_or_default();
    if digits.len() != 32
        || !digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(PlatformError::InvalidPath);
    }
    relative(format!("{ATTEMPTS_DIR}/{attempt_id}"))
}

/// Create `execution/attempts/<attempt>/` with the resolution and parameters
/// documents and an empty private `staging/` folder, then add every document
/// and input to `command` as inherited read-only handles. Refuses an existing
/// attempt folder, so a stale or repeated attempt never reuses staging.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn prepare_attempt_files(
    root: &OwnedRoot,
    attempt_id: &str,
    resolution: &[u8],
    parameters: &[u8],
    inputs: &[AttemptInput<'_>],
    command: &mut WorkerCommand,
) -> Result<AttemptHandles, PlatformError> {
    prepare_attempt_files_for_host(
        root,
        attempt_id,
        (resolution, ""),
        parameters,
        inputs,
        command,
    )
}

pub(crate) fn prepare_attempt_files_for_host(
    root: &OwnedRoot,
    attempt_id: &str,
    (resolution, verified_host_digest): (&[u8], &str),
    parameters: &[u8],
    inputs: &[AttemptInput<'_>],
    command: &mut WorkerCommand,
) -> Result<AttemptHandles, PlatformError> {
    if resolution.len() > resolution_byte_ceiling_for_host_digest(verified_host_digest)
        || parameters.len() > EFFECTIVE_PARAMETERS_BYTES_MAX
    {
        return Err(PlatformError::InvalidFile);
    }
    let folder_path = attempt_folder(attempt_id)?;
    let folder = folder_path.as_str().to_owned();
    if root.path_for_native_vfs(&folder_path).exists() {
        return Err(PlatformError::Busy);
    }
    if !(1..=super::types::PART_SET_ATTEMPT_INPUTS_MAX).contains(&inputs.len()) {
        return Err(PlatformError::InvalidFile);
    }
    root.ensure_private_directory(&folder_path)?;
    // The Darwin guardian records its cleanup verdict here.
    #[cfg(target_os = "macos")]
    command.guardian_verdict_directory(root, &folder_path)?;
    let staging = root.create_attempt_root(&relative(format!("{folder}/staging"))?)?;
    let mut document = |name: &str, bytes: &[u8]| -> Result<String, PlatformError> {
        let path = relative(format!("{folder}/{name}"))?;
        #[cfg(feature = "test-support")]
        if name == "resolution.json" {
            super::resolution_probe::record_open();
        }
        root.write_atomic(&path, bytes)?;
        let reader = root.open_immutable_input(&path)?;
        Ok(command
            .inherit_read_only(reader.snapshot_file())?
            .to_string())
    };
    let resolution_handle = document("resolution.json", resolution)?;
    let effective_parameters_handle = document("parameters.json", parameters)?;
    let mut handles = Vec::with_capacity(inputs.len());
    for input in inputs {
        let value = command.inherit_read_only(input.reader.snapshot_file())?;
        handles.push(ExecuteInput {
            role: input.role.to_owned(),
            handle: value.to_string(),
            sha256: input.sha256.to_owned(),
            byte_length: input.byte_length,
        });
    }
    let output_staging_handle = staging
        .worker_path()
        .to_path_buf()
        .into_os_string()
        .into_string()
        .map_err(|_| PlatformError::InvalidPath)?;
    if output_staging_handle.len() > HANDLE_BYTES_MAX {
        return Err(PlatformError::InvalidPath);
    }
    Ok(AttemptHandles {
        resolution_handle,
        inputs: handles,
        output_staging_handle,
        effective_parameters_handle,
        resolution_sha256: sha256_hex(resolution),
        staging,
    })
}
