//! Publication and bounded cleanup of private preparation trees.

use crate::{OwnedRoot, PlatformError, RelativePath};

mod reclaim;

/// Seal a completed preparation tree and publish its directory without
/// replacing an existing realization. The caller owns the staging tree
/// exclusively until the verified publication is committed to the store.
pub fn publish_immutable_dir(
    root: &OwnedRoot,
    staged: &RelativePath,
    final_name: &RelativePath,
) -> Result<(), PlatformError> {
    let mut source = staged.components();
    let destination: Vec<_> = final_name.components().collect();
    if source.next() != Some("staging")
        || source.next() != Some("prep")
        || source.count() != 1
        || installation_depth(&destination) != Some(destination.len())
    {
        return Err(PlatformError::InvalidPath);
    }

    seal_tree_contents(root, staged)?;
    #[cfg(windows)]
    seal_entry(root, staged, true)?;
    move_candidate(root, staged, final_name)?;
    #[cfg(unix)]
    {
        // Moving across parents can require write permission on the source.
        seal_entry(root, final_name, true)?;
        sync_candidate_move(root, staged, final_name)?;
    }
    Ok(())
}

/// Put a definitively uncommitted publication back under the bounded startup
/// sweep. The source name is unique to the operation and the Store must have
/// refused activation before the caller may return it here.
pub fn return_preparation_candidate(
    root: &OwnedRoot,
    published: &RelativePath,
    staged: &RelativePath,
) -> Result<(), PlatformError> {
    return_candidate(root, published, staged, None)
}

/// The caller retains the full runtime ID so only the operation's own
/// abbreviated publication can be returned to private staging.
pub fn return_short_runtime_candidate(
    root: &OwnedRoot,
    published: &RelativePath,
    staged: &RelativePath,
    runtime_id: &str,
) -> Result<(), PlatformError> {
    return_candidate(root, published, staged, Some(runtime_id))
}

pub fn runtime_short_id(runtime_id: &str, realization_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let identity = format!("runtime-dir-v1\n{runtime_id}\n{realization_id}\n");
    super::hex(&Sha256::digest(identity)[..8])
}

fn return_candidate(
    root: &OwnedRoot,
    published: &RelativePath,
    staged: &RelativePath,
    runtime_id: Option<&str>,
) -> Result<(), PlatformError> {
    let mut destination = staged.components();
    if destination.next() != Some("staging") || destination.next() != Some("prep") {
        return Err(PlatformError::InvalidPath);
    }
    let operation = destination.next().ok_or(PlatformError::InvalidPath)?;
    let name = format!("rel_{operation}");
    let source: Vec<_> = published.components().collect();
    let matches_operation = match (source.as_slice(), runtime_id) {
        (["installations", "models" | "runtimes", _, realization], None) => *realization == name,
        (["installations", "r", short], Some(runtime)) => {
            *short == runtime_short_id(runtime, &name)
        }
        _ => false,
    };
    if !operation.starts_with("op_") || !matches_operation || destination.next().is_some() {
        return Err(PlatformError::InvalidPath);
    }
    // If rename never took place, the source staging directory still exists.
    // An unrelated abbreviated directory may occupy the destination.
    match entry_is_directory(root, staged) {
        Err(PlatformError::NotFound) => {}
        Ok(_) => return Err(PlatformError::Busy),
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    make_writable(root, published, true)?;
    move_candidate(root, published, staged)?;
    #[cfg(unix)]
    sync_candidate_move(root, published, staged)?;
    Ok(())
}

fn move_candidate(
    root: &OwnedRoot,
    source: &RelativePath,
    destination: &RelativePath,
) -> Result<(), PlatformError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use rustix::fs::{RenameFlags, renameat_with};
        let (from, source) = root.open_parent(source, false)?;
        let (to, destination) = root.open_parent(destination, true)?;
        renameat_with(
            &from,
            source.as_str(),
            &to,
            destination.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|error| {
            if error == rustix::io::Errno::EXIST {
                PlatformError::Busy
            } else {
                crate::root::map_errno(error)
            }
        })
    }
    #[cfg(windows)]
    {
        crate::windows::publish_preparation_directory(root, source, destination)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    Err(PlatformError::UnsupportedRoot)
}

#[cfg(unix)]
fn sync_candidate_move(
    root: &OwnedRoot,
    source: &RelativePath,
    destination: &RelativePath,
) -> Result<(), PlatformError> {
    use crate::input_files::{sync_ancestors, sync_directory, sync_root_ancestors};
    let (from, _) = root.open_parent(source, false)?;
    let (to, _) = root.open_parent(destination, false)?;
    sync_directory(&to)?;
    sync_directory(&from)?;
    sync_ancestors(root, destination)?;
    sync_ancestors(root, source)?;
    sync_root_ancestors(root)
}

fn seal_tree_contents(root: &OwnedRoot, path: &RelativePath) -> Result<(), PlatformError> {
    let mut scan = root.scan_owned_inputs(path)?;
    loop {
        let batch = scan.next_batch(64)?;
        if batch.rejected_entries != 0 {
            return Err(PlatformError::InvalidPath);
        }
        for entry in batch.entries {
            if entry_is_directory(root, &entry)? {
                seal_tree_contents(root, &entry)?;
                seal_entry(root, &entry, true)?;
            } else {
                seal_entry(root, &entry, false)?;
            }
        }
        if batch.exhausted {
            return Ok(());
        }
    }
}

pub(super) fn entry_is_directory(
    root: &OwnedRoot,
    path: &RelativePath,
) -> Result<bool, PlatformError> {
    let metadata =
        std::fs::symlink_metadata(root.path().join(path.as_path())).map_err(|error| match error
            .kind()
        {
            std::io::ErrorKind::NotFound => PlatformError::NotFound,
            _ => PlatformError::Io,
        })?;
    if metadata.file_type().is_symlink() || !(metadata.is_file() || metadata.is_dir()) {
        return Err(PlatformError::InvalidFile);
    }
    Ok(metadata.is_dir())
}

fn seal_entry(root: &OwnedRoot, path: &RelativePath, directory: bool) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = if directory {
            open_dir(root, path)?
        } else {
            root.open_read_only(path)?
        };
        let mode = file
            .metadata()
            .map_err(|_| PlatformError::Io)?
            .permissions()
            .mode();
        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o500))
            .map_err(|_| PlatformError::Io)?;
        if directory {
            crate::input_files::sync_directory(&file)
        } else {
            file.sync_all()
                .map_err(crate::input_files::map_barrier_error)?;
            crate::input_files::full_sync(&file)
        }
    }
    #[cfg(windows)]
    {
        crate::windows::set_preparation_read_only(root, path, directory, true)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, path, directory);
        Err(PlatformError::UnsupportedRoot)
    }
}

#[cfg(unix)]
fn open_dir(root: &OwnedRoot, path: &RelativePath) -> Result<std::fs::File, PlatformError> {
    let (parent, name) = root.open_parent(path, false)?;
    crate::files::open_subdirectory(&parent, &name, false)
}

pub(crate) fn installation_depth(parts: &[&str]) -> Option<usize> {
    match parts {
        ["installations", "models" | "runtimes", _, _, ..] => Some(4),
        ["installations", "r", id, ..]
            if id.len() == 16
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Some(3)
        }
        _ => None,
    }
}

pub(crate) fn is_installation_file(path: &RelativePath) -> bool {
    let parts: Vec<_> = path.components().collect();
    installation_depth(&parts).is_some_and(|depth| parts.len() > depth)
}

/// Look for a sealed realization directory without following aliases.
pub fn installation_exists(root: &OwnedRoot, path: &RelativePath) -> Result<bool, PlatformError> {
    #[cfg(unix)]
    let result = open_installation_directory(root, path);
    #[cfg(windows)]
    let result = crate::windows::open_installation_directory(root, path);
    #[cfg(not(any(unix, windows)))]
    let result: Result<(), _> = Err(PlatformError::UnsupportedRoot);
    match result {
        Ok(_) => Ok(true),
        Err(PlatformError::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Only the read side of the installation namespace accepts sealed
/// directories. Ordinary owned-root writes still require writable parents.
pub(crate) fn open_installation_file(
    root: &OwnedRoot,
    path: &RelativePath,
) -> Result<std::fs::File, PlatformError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat};
        use std::os::unix::fs::MetadataExt;
        let (parent, filename) = path
            .as_str()
            .rsplit_once('/')
            .ok_or(PlatformError::InvalidPath)?;
        let parent = open_installation_directory(root, &RelativePath::parse(parent)?)?;
        let file = std::fs::File::from(
            openat(
                &parent,
                filename,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(crate::root::map_errno)?,
        );
        crate::files::validate_private_file(&file)?;
        if !matches!(
            file.metadata().map_err(|_| PlatformError::Io)?.mode() & 0o777,
            0o400 | 0o500
        ) {
            return Err(PlatformError::InvalidFile);
        }
        Ok(file)
    }
    #[cfg(windows)]
    {
        crate::windows::open_installation_file(root, path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, path);
        Err(PlatformError::UnsupportedRoot)
    }
}

#[cfg(unix)]
fn open_installation_directory(
    root: &OwnedRoot,
    path: &RelativePath,
) -> Result<std::fs::File, PlatformError> {
    use rustix::fs::{Mode, OFlags, openat};
    use std::os::unix::fs::MetadataExt;
    let parts: Vec<_> = path.components().collect();
    let depth = installation_depth(&parts).ok_or(PlatformError::InvalidPath)?;
    let realization = RelativePath::parse(parts[..depth].join("/"))?;
    let (mut parent, root_name) = root.open_parent(&realization, false)?;
    for name in std::iter::once(root_name.as_str()).chain(parts[depth..].iter().copied()) {
        let descriptor = openat(
            &parent,
            name,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(crate::root::map_errno)?;
        let file = std::fs::File::from(descriptor);
        let metadata = file.metadata().map_err(|_| PlatformError::Io)?;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o777 != 0o500
        {
            return Err(PlatformError::UnsafeRoot);
        }
        parent = file;
    }
    Ok(parent)
}

pub(super) fn read_installation_directory(
    root: &OwnedRoot,
    directory: &RelativePath,
    expected: &std::collections::HashSet<&str>,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<(), PlatformError> {
    use std::sync::atomic::Ordering;
    if cancelled.load(Ordering::Acquire) {
        return Err(PlatformError::Busy);
    }
    #[cfg(unix)]
    {
        let held = open_installation_directory(root, directory)?;
        let mut entries = rustix::fs::Dir::read_from(&held).map_err(crate::root::map_errno)?;
        let mut count = 0;
        while let Some(entry) = entries.read() {
            if cancelled.load(Ordering::Acquire) {
                return Err(PlatformError::Busy);
            }
            let entry = entry.map_err(crate::root::map_errno)?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if !name.to_str().is_ok_and(|name| expected.contains(name)) {
                return Err(PlatformError::InvalidFile);
            }
            count += 1;
        }
        if count != expected.len() {
            return Err(PlatformError::InvalidFile);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let entries = crate::windows::list_installation_directory(root, directory, expected.len())?;
        if entries.len() != expected.len()
            || entries.iter().any(|entry| {
                !entry
                    .name
                    .as_deref()
                    .is_some_and(|name| expected.contains(name))
            })
        {
            return Err(PlatformError::InvalidFile);
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    Err(PlatformError::UnsupportedRoot)
}

/// Retains traversal position so every startup turn does bounded work.
/// Use only after preparation writers have stopped.
#[derive(Default)]
pub struct StagingSweep {
    frames: Vec<SweepFrame>,
    started: bool,
}

struct SweepFrame {
    path: RelativePath,
    scan: crate::input_files::OwnedInputScan,
    retained: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct StagingSweepTurn {
    pub visited: usize,
    pub refused: usize,
    pub exhausted: bool,
}

/// Reclaim orphaned preparation staging in bounded turns. Unsafe entries
/// are counted and retained for diagnosis, without following their targets.
pub fn sweep_staging_dir_bounded(
    root: &OwnedRoot,
    sweep: &mut StagingSweep,
) -> Result<StagingSweepTurn, PlatformError> {
    let mut turn = StagingSweepTurn::default();
    if !sweep.started {
        sweep.started = true;
        let path = RelativePath::parse("staging/prep")?;
        match root.scan_owned_inputs(&path) {
            Ok(scan) => sweep.frames.push(SweepFrame {
                path,
                scan,
                retained: false,
            }),
            Err(PlatformError::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    while turn.visited < 64 {
        let Some(frame) = sweep.frames.last_mut() else {
            break;
        };
        let batch = frame.scan.next_batch(1)?;
        turn.visited += 1;
        if batch.rejected_entries != 0 {
            turn.refused += 1;
            frame.retained = true;
        }
        if let Some(entry) = batch.entries.into_iter().next() {
            let result = match entry_is_directory(root, &entry) {
                Ok(true) => make_writable(root, &entry, true)
                    .and_then(|()| root.scan_owned_inputs(&entry))
                    .map(|scan| {
                        Some(SweepFrame {
                            path: entry,
                            scan,
                            retained: false,
                        })
                    }),
                Ok(false) => make_writable(root, &entry, false)
                    .and_then(|()| root.remove_durable(&entry))
                    .map(|()| None),
                Err(error) => Err(error),
            };
            match result {
                Ok(Some(child)) => sweep.frames.push(child),
                Ok(None) => {}
                Err(
                    PlatformError::InvalidPath
                    | PlatformError::InvalidFile
                    | PlatformError::UnsafeRoot,
                ) => {
                    frame.retained = true;
                    turn.refused += 1;
                }
                Err(PlatformError::NotFound) => {}
                Err(error) => return Err(error),
            }
        } else if batch.exhausted {
            let Some(frame) = sweep.frames.pop() else {
                break;
            };
            let path = frame.path;
            let retained = frame.retained;
            // The Windows scan pins the directory with a handle.
            drop(frame.scan);
            if let Some(parent) = sweep.frames.last_mut() {
                if retained {
                    parent.retained = true;
                } else {
                    remove_empty_dir(root, &path)?;
                }
            }
        }
    }
    turn.exhausted = sweep.frames.is_empty();
    Ok(turn)
}

/// Discard an operation-owned staging tree or a published candidate that the
/// Store definitively refused. The caller must prove it is unreferenced.
pub fn discard_preparation_candidate(
    root: &OwnedRoot,
    candidate: &RelativePath,
) -> Result<(), PlatformError> {
    let components: Vec<_> = candidate.components().collect();
    match components.as_slice() {
        ["staging", "prep", operation] if operation.starts_with("op_") => {}
        _ => return Err(PlatformError::InvalidPath),
    }
    match make_writable(root, candidate, true) {
        Err(PlatformError::NotFound) => return Ok(()),
        other => other?,
    }
    let mut sweep = StagingSweep {
        started: true,
        frames: vec![SweepFrame {
            path: candidate.clone(),
            scan: root.scan_owned_inputs(candidate)?,
            retained: false,
        }],
    };
    // At most one bounded turn on a live shutdown path. Any large staging
    // tree can be reclaimed by startup's resumable sweep.
    let turn = sweep_staging_dir_bounded(root, &mut sweep)?;
    if !turn.exhausted || turn.refused != 0 {
        return Err(PlatformError::Busy);
    }
    remove_empty_dir(root, candidate)
}

fn make_writable(
    root: &OwnedRoot,
    relative: &RelativePath,
    directory: bool,
) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if directory {
            use rustix::fs::{Mode, OFlags, openat};
            use std::os::unix::fs::MetadataExt;
            let (parent, name) = root.open_parent(relative, false)?;
            let file = std::fs::File::from(
                openat(
                    &parent,
                    name.as_str(),
                    OFlags::DIRECTORY | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| {
                    if error == rustix::io::Errno::LOOP || error == rustix::io::Errno::NOTDIR {
                        PlatformError::InvalidFile
                    } else {
                        crate::root::map_errno(error)
                    }
                })?,
            );
            let metadata = file.metadata().map_err(|_| PlatformError::Io)?;
            if metadata.uid() != rustix::process::geteuid().as_raw()
                || !matches!(metadata.mode() & 0o777, 0o500 | 0o700)
            {
                return Err(PlatformError::UnsafeRoot);
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o700))
                .map_err(|_| PlatformError::Io)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::windows::set_preparation_read_only(root, relative, directory, false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, relative, directory);
        Err(PlatformError::UnsupportedRoot)
    }
}

fn remove_empty_dir(root: &OwnedRoot, relative: &RelativePath) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        use crate::input_files::{sync_ancestors, sync_directory, sync_root_ancestors};
        use rustix::fs::{AtFlags, unlinkat};
        let _checked = open_dir(root, relative)?;
        let (parent, name) = root.open_parent(relative, false)?;
        unlinkat(&parent, name.as_str(), AtFlags::REMOVEDIR).map_err(crate::root::map_errno)?;
        sync_directory(&parent)?;
        sync_ancestors(root, relative)?;
        sync_root_ancestors(root)
    }
    #[cfg(windows)]
    {
        crate::windows::remove_preparation_directory(root, relative)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, relative);
        Err(PlatformError::UnsupportedRoot)
    }
}

/// Remove one validated empty managed directory during exclusive maintenance.
pub(crate) fn remove_empty_managed_directory(
    root: &OwnedRoot,
    relative: &RelativePath,
) -> Result<(), PlatformError> {
    remove_empty_dir(root, relative)
}
