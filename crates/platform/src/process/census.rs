//! Per-invocation process census for the qualification worker tree.

use super::{ProcessIdentity, ProcessWatcher, process_matches, process_start_marker};
use crate::PlatformError;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MANAGED_HOST_BOOTSTRAP: &str = "import sys\nif sys.path and sys.path[0] == '':\n    del sys.path[0]\nimport runpy\nrunpy.run_module('dissect3d_adapter_host', run_name='__main__', alter_sys=True)";

const MAX_PROCESSES: usize = 8192;
const MAX_TRACKED: usize = 256;
const MAX_ARG_BYTES: usize = 65_536;
const MAX_TOTAL_ARG_BYTES: usize = 1_048_576;
const SAMPLE_TIMEOUT: Duration = Duration::from_millis(500);

pub struct AdapterWorkerSelector {
    pub interpreter: PathBuf,
    pub module: String,
    pub class: String,
}

impl AdapterWorkerSelector {
    fn matches(&self, argv: &[OsString]) -> bool {
        let flags = [
            "-B",
            "-s",
            "-S",
            "-c",
            MANAGED_HOST_BOOTSTRAP,
            "--adapter-module",
            self.module.as_str(),
            "--adapter-class",
            self.class.as_str(),
            "--adapter-file",
        ];
        argv.first()
            .is_some_and(|arg| Path::new(arg) == self.interpreter)
            && argv.get(1..=flags.len()).is_some_and(|args| {
                args.iter()
                    .map(OsString::as_os_str)
                    .eq(flags.into_iter().map(OsStr::new))
            })
    }
}

pub struct CensusCounts {
    pub matching_workers: usize,
    pub observed_workers: usize,
    pub surviving_descendants: usize,
}

pub struct AdapterWorkerCensus {
    root: ProcessIdentity,
    selector: AdapterWorkerSelector,
    tracked: BTreeMap<u32, (ProcessIdentity, ProcessWatcher)>,
    workers: BTreeSet<(u32, String)>,
}

impl AdapterWorkerCensus {
    pub fn new(root: ProcessIdentity, selector: AdapterWorkerSelector) -> Self {
        Self {
            root,
            selector,
            tracked: BTreeMap::new(),
            workers: BTreeSet::new(),
        }
    }

    pub fn sample(&mut self) -> Result<CensusCounts, PlatformError> {
        let deadline = Instant::now() + SAMPLE_TIMEOUT;
        let mut parents = native::parents(deadline)?;
        let mut lineage = BTreeMap::new();
        let mut links = BTreeMap::new();
        let mut members = BTreeSet::new();
        let mut matching_workers = 0;
        let mut argument_bytes = 0_usize;
        self.tracked
            .retain(|_, (identity, _)| !matches!(process_matches(identity), Ok(false)));
        if process_matches(&self.root)? {
            lineage.insert(self.root.pid, self.root.clone());
        }
        for (pid, (identity, _)) in &self.tracked {
            if process_matches(identity)? {
                lineage.insert(*pid, identity.clone());
                members.insert(*pid);
            }
        }
        // Start with the currently verified root and retained descendants.
        // A detached previously observed worker remains a census seed.
        loop {
            bounded(deadline)?;
            let candidates: Vec<_> = parents
                .iter()
                .filter_map(|(pid, parent)| {
                    lineage
                        .get(parent)
                        .filter(|_| !lineage.contains_key(pid))
                        .map(|parent| (*pid, parent.clone()))
                })
                .collect();
            if candidates.is_empty() {
                break;
            }
            for (pid, parent) in candidates {
                bounded(deadline)?;
                parents.remove(&pid);
                let Some(identity) = native::confirm_child(pid, &parent)? else {
                    continue;
                };
                if lineage.len() >= MAX_TRACKED {
                    return Err(PlatformError::InvalidFile);
                }
                links.insert(pid, parent.pid);
                lineage.insert(pid, identity);
            }
        }
        for (&pid, identity) in &lineage {
            bounded(deadline)?;
            if pid == self.root.pid {
                continue;
            }
            let known_match = self.workers.contains(&(pid, identity.start_marker.clone()));
            if known_match {
                matching_workers += 1;
                members.insert(pid);
            } else if let Some((args, bytes)) = native::arguments(identity)? {
                argument_bytes = argument_bytes
                    .checked_add(bytes)
                    .ok_or(PlatformError::InvalidFile)?;
                if argument_bytes > MAX_TOTAL_ARG_BYTES {
                    return Err(PlatformError::InvalidFile);
                }
                if self.selector.matches(&args)
                    && native::image_matches(identity, &self.selector.interpreter)?
                {
                    matching_workers += 1;
                    self.workers.insert((pid, identity.start_marker.clone()));
                    members.insert(pid);
                    if self.workers.len() > MAX_TRACKED {
                        return Err(PlatformError::InvalidFile);
                    }
                }
            }
        }
        // The engine can also own short-lived probes or other helpers. Only
        // a matching worker and that worker's descendants are leak evidence.
        loop {
            bounded(deadline)?;
            let found: Vec<_> = links
                .iter()
                .filter_map(|(pid, parent)| {
                    (members.contains(parent) && !members.contains(pid)).then_some(*pid)
                })
                .collect();
            if found.is_empty() {
                break;
            }
            members.extend(found);
        }
        for pid in members {
            bounded(deadline)?;
            if let std::collections::btree_map::Entry::Vacant(entry) = self.tracked.entry(pid) {
                let identity = lineage.remove(&pid).ok_or(PlatformError::InvalidFile)?;
                match ProcessWatcher::new(&identity) {
                    Ok(watcher) => {
                        entry.insert((identity, watcher));
                    }
                    Err(PlatformError::NotFound) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let mut surviving_descendants = 0;
        for (_, watcher) in self.tracked.values() {
            bounded(deadline)?;
            if !watcher.wait(Duration::ZERO)? {
                surviving_descendants += 1;
            }
        }
        Ok(CensusCounts {
            matching_workers,
            surviving_descendants,
            observed_workers: self.workers.len(),
        })
    }
}

type Parents = BTreeMap<u32, u32>;

fn bounded(deadline: Instant) -> Result<(), PlatformError> {
    if Instant::now() >= deadline {
        return Err(PlatformError::Io);
    }
    Ok(())
}

fn identity(pid: u32) -> Result<Option<ProcessIdentity>, PlatformError> {
    match process_start_marker(pid) {
        Ok(start_marker) => Ok(Some(ProcessIdentity { pid, start_marker })),
        Err(PlatformError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

fn confirm(
    pid: u32,
    parent: &ProcessIdentity,
    current_parent: u32,
) -> Result<Option<ProcessIdentity>, PlatformError> {
    let Some(child) = identity(pid)? else {
        return Ok(None);
    };
    if current_parent != parent.pid || !process_matches(parent)? {
        return Ok(None);
    }
    // Parent PID relations in a snapshot can outlive the parent. Compare
    // native creation times to rule out a newly reused parent PID.
    fn time(marker: &str) -> Option<(u64, u64)> {
        let (system, suffix) = marker.split_once("-start-")?;
        if system == "windows" {
            return Some((u64::from_str_radix(suffix, 16).ok()?, 0));
        }
        if let Some((seconds, micros)) = suffix.split_once('-') {
            Some((seconds.parse().ok()?, micros.parse().ok()?))
        } else {
            Some((suffix.parse().ok()?, 0))
        }
    }
    match (time(&parent.start_marker), time(&child.start_marker)) {
        (Some(parent), Some(child_time)) if parent <= child_time => Ok(Some(child)),
        (Some(_), Some(_)) => Ok(None),
        _ => Err(PlatformError::InvalidFile),
    }
}

#[cfg(unix)]
fn nul_args(raw: &[u8]) -> Vec<OsString> {
    use std::os::unix::ffi::OsStringExt;
    raw.strip_suffix(&[0])
        .unwrap_or(raw)
        .split(|&byte| byte == 0)
        .map(|part| OsString::from_vec(part.to_vec()))
        .collect()
}

#[cfg(target_os = "linux")]
#[path = "census_linux.rs"]
mod native;

#[cfg(test)]
#[path = "census_tests.rs"]
mod tests;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod native {
    use super::*;
    pub(super) fn parents(_: Instant) -> Result<Parents, PlatformError> {
        Err(PlatformError::UnsupportedRoot)
    }
    pub(super) fn confirm_child(
        _: u32,
        _: &ProcessIdentity,
    ) -> Result<Option<ProcessIdentity>, PlatformError> {
        Err(PlatformError::UnsupportedRoot)
    }
    pub(super) fn arguments(
        _: &ProcessIdentity,
    ) -> Result<Option<(Vec<OsString>, usize)>, PlatformError> {
        Err(PlatformError::UnsupportedRoot)
    }
    pub(super) fn image_matches(_: &ProcessIdentity, _: &Path) -> Result<bool, PlatformError> {
        Err(PlatformError::UnsupportedRoot)
    }
}
#[cfg(target_os = "macos")]
#[path = "census_macos.rs"]
mod native;
#[cfg(windows)]
#[path = "census_windows.rs"]
mod native;
