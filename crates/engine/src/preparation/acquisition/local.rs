//! Read a complete, explicitly selected content-addressed set without network access.
use super::{AcquisitionError, BlobFetchSpec};
use dissect3d_platform::preparation_files::VerifiedBlobFile;
use dissect3d_platform::{DeploymentDir, OwnedRoot, PlatformError, RelativePath};
use sha2::{Digest, Sha256};
use std::io::Read;
use tokio::sync::watch;

pub(super) fn import(
    root: &OwnedRoot,
    set: &DeploymentDir,
    spec: &BlobFetchSpec,
    shutdown: &watch::Receiver<bool>,
    cached: Option<VerifiedBlobFile>,
) -> Result<VerifiedBlobFile, AcquisitionError> {
    let path = RelativePath::parse(&spec.sha256).map_err(|_| AcquisitionError::InvalidSource)?;
    let source = set.open_file(&path).map_err(|error| match error {
        PlatformError::NotFound => AcquisitionError::NotFound,
        _ => AcquisitionError::InvalidSource,
    })?;
    if source
        .metadata()
        .map_err(|_| AcquisitionError::Storage)?
        .len()
        != spec.byte_length
    {
        return Err(AcquisitionError::LengthMismatch);
    }
    let bound = spec
        .byte_length
        .checked_add(1)
        .ok_or(AcquisitionError::InvalidSource)?;
    let mut source = source.take(bound);
    let mut buffer = vec![0; 64 * 1024];
    let mut read_into = |write: &mut dyn FnMut(&[u8]) -> Result<(), AcquisitionError>| {
        loop {
            if *shutdown.borrow() {
                return Err(AcquisitionError::Cancelled);
            }
            let read = source
                .read(&mut buffer)
                .map_err(|_| AcquisitionError::Storage)?;
            if read == 0 {
                return (source.limit() == 1)
                    .then_some(())
                    .ok_or(AcquisitionError::LengthMismatch);
            }
            write(&buffer[..read])?;
        }
    };
    if let Some(blob) = cached {
        // The cache cannot hide an incomplete or altered operator-supplied set.
        let mut hasher = Sha256::new();
        read_into(&mut |bytes| {
            hasher.update(bytes);
            Ok(())
        })?;
        let digest = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if digest != spec.sha256 {
            return Err(AcquisitionError::DigestMismatch);
        }
        return Ok(blob);
    }
    let mut writer = root.begin_blob(&spec.sha256, spec.byte_length)?;
    if let Err(error) = read_into(&mut |bytes| writer.write_chunk(bytes).map_err(Into::into)) {
        let _ = writer.abandon();
        return Err(error);
    }
    writer.finish().map_err(Into::into)
}
