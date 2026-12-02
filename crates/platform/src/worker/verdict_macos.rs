//! Durable Darwin guardian cleanup verdict (WE-005, CT-WORKER §3 as amended
//! by CR-WK-01; plan WE-P02.1). macOS has no tested owner-death subtree
//! containment, so restart may confirm an earlier worker's cleanup only from
//! the record its guardian wrote after it reaped the worker's group.
//!
//! The guardian writes the record durably (temporary file, `fsync`, rename,
//! directory `fsync`) through a directory descriptor the launch hands it,
//! before it reports on stdout and before it exits. Restart reads it only
//! after [`reconcile_survivors`](super::reconcile_survivors) has shown that
//! no recorded tree member is left, and mints [`GuardianCleanVerdict`] only
//! for a well-formed `CLEAN` record bound to the attempt's session nonce and
//! worker identity. Anything else is a fault: holds stay.
//!
//! Record grammar (ASCII, at most [`GUARDIAN_VERDICT_BYTES_MAX`] bytes,
//! exactly four LF-terminated lines in this order):
//!
//! ```text
//! D3D-GUARDIAN-VERDICT 1
//! nonce <32 lowercase hex>
//! worker <canonical decimal pid 1..=2147483647> macos-start-<digits>-<digits>
//! verdict CLEAN|FAULT
//! ```
#[cfg(target_os = "macos")]
use super::{SurvivorsAbsent, WorkerIdentity};
#[cfg(target_os = "macos")]
use crate::{OwnedRoot, RelativePath};
use crate::{PlatformError, ProcessIdentity};

/// The record's name inside the attempt folder.
#[cfg(target_os = "macos")]
pub const GUARDIAN_VERDICT_FILE: &str = "guardian-verdict";
/// Largest record read or written.
pub const GUARDIAN_VERDICT_BYTES_MAX: usize = 256;
const HEADER: &str = "D3D-GUARDIAN-VERDICT 1";
const MARKER_PREFIX: &str = "macos-start-";
const MARKER_BYTES_MAX: usize = 64;
const PID_MAX: u32 = 2_147_483_647;

/// What the guardian established for the worker's process group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardianVerdictKind {
    /// The leader was reaped and no fork was ever observed.
    Clean,
    /// Any other end: closure is not established.
    Fault,
}

/// One guardian verdict, bound to the attempt's session nonce and the
/// worker identity the guardian observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianVerdictRecord {
    pub session_nonce: [u8; 16],
    pub worker: ProcessIdentity,
    pub kind: GuardianVerdictKind,
}

impl GuardianVerdictRecord {
    /// The exact record bytes. A pid or start marker outside the grammar is
    /// refused with [`PlatformError::InvalidFile`].
    pub fn encode(&self) -> Result<Vec<u8>, PlatformError> {
        if !(1..=PID_MAX).contains(&self.worker.pid) || !valid_marker(&self.worker.start_marker) {
            return Err(PlatformError::InvalidFile);
        }
        let kind = match self.kind {
            GuardianVerdictKind::Clean => "CLEAN",
            GuardianVerdictKind::Fault => "FAULT",
        };
        Ok(format!(
            "{HEADER}\nnonce {}\nworker {} {}\nverdict {kind}\n",
            hex(&self.session_nonce),
            self.worker.pid,
            self.worker.start_marker
        )
        .into_bytes())
    }

    /// Strict parse; `None` for anything malformed (an extra, duplicate or
    /// reordered line, no final LF, CR or non-ASCII bytes, an oversized
    /// record, a non-canonical pid or a bad marker).
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > GUARDIAN_VERDICT_BYTES_MAX || !bytes.is_ascii() || bytes.contains(&b'\r') {
            return None;
        }
        let body = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
        let lines: Vec<&str> = body.split('\n').collect();
        let [header, nonce, worker, verdict] = lines.as_slice() else {
            return None;
        };
        if *header != HEADER {
            return None;
        }
        let session_nonce = parse_nonce(nonce.strip_prefix("nonce ")?)?;
        let (pid, start_marker) = worker.strip_prefix("worker ")?.split_once(' ')?;
        if !valid_marker(start_marker) {
            return None;
        }
        let kind = match verdict.strip_prefix("verdict ")? {
            "CLEAN" => GuardianVerdictKind::Clean,
            "FAULT" => GuardianVerdictKind::Fault,
            _ => return None,
        };
        Some(Self {
            session_nonce,
            worker: ProcessIdentity {
                pid: parse_canonical(pid).filter(|pid| (1..=PID_MAX).contains(pid))?,
                start_marker: start_marker.to_owned(),
            },
            kind,
        })
    }
}

fn hex(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Exactly 32 lowercase hex digits.
fn parse_nonce(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut nonce = [0u8; 16];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(nonce)
}

/// Canonical decimal: ASCII digits, no sign, no leading zero, fits `u32`.
fn parse_canonical(text: &str) -> Option<u32> {
    if text.is_empty()
        || text.len() > 10
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// `macos-start-<digits>-<digits>`, at most [`MARKER_BYTES_MAX`] bytes.
fn valid_marker(marker: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    marker.len() <= MARKER_BYTES_MAX
        && marker
            .strip_prefix(MARKER_PREFIX)
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(seconds, micros)| digits(seconds) && digits(micros))
}

/// The guardian's [`GUARDIAN_VERDICT_ENV`](super::GUARDIAN_VERDICT_ENV)
/// value: `<directory descriptor>:<session nonce as 32 lowercase hex>`.
pub(crate) fn guardian_verdict_env(directory: i32, session_nonce: &[u8; 16]) -> String {
    format!("{directory}:{}", hex(session_nonce))
}

/// Guardian side: parse its
/// [`GUARDIAN_VERDICT_ENV`](super::GUARDIAN_VERDICT_ENV) value; nothing but
/// `<canonical decimal fd>:<32 lowercase hex>` is accepted.
#[doc(hidden)]
pub fn parse_guardian_verdict_env(value: &str) -> Option<(i32, [u8; 16])> {
    let (fd, nonce) = value.split_once(':')?;
    let fd = i32::try_from(parse_canonical(fd)?).ok()?;
    Some((fd, parse_nonce(nonce)?))
}

/// Guardian side: durably replace the record in `directory` (temporary
/// file, `fsync`, rename, directory `fsync`). Blocks for the write.
#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn write_guardian_verdict(
    directory: &std::fs::File,
    record: &GuardianVerdictRecord,
) -> Result<(), PlatformError> {
    crate::files::write_atomic_at(directory, GUARDIAN_VERDICT_FILE, &record.encode()?)
}

/// Restart evidence that an earlier worker's guardian reaped its group and
/// durably recorded `CLEAN` for this exact attempt. Only
/// [`confirm_guardian_verdict`] mints it, and only after
/// [`reconcile_survivors`](super::reconcile_survivors) found no recorded
/// member alive.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug)]
pub struct GuardianCleanVerdict {
    identity: WorkerIdentity,
}
#[cfg(target_os = "macos")]
impl GuardianCleanVerdict {
    /// The recorded worker identity the verdict confirmed.
    pub fn identity(&self) -> &WorkerIdentity {
        &self.identity
    }
}

/// Why restart found no usable `CLEAN` verdict. Every case is a cleanup fault.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictRejection {
    /// Absent, unreadable, unsafe or malformed.
    Missing,
    /// The guardian recorded `FAULT`.
    Fault,
    /// Well-formed, but for another session nonce or worker identity.
    Mismatch,
}

/// Read the guardian record in `attempt_directory` once (blocking, bounded
/// by [`GUARDIAN_VERDICT_BYTES_MAX`]) and confirm it against the recorded
/// identity that `absent` proved gone. The read never follows a link and
/// requires a private regular file.
#[cfg(target_os = "macos")]
pub fn confirm_guardian_verdict(
    absent: SurvivorsAbsent,
    root: &OwnedRoot,
    attempt_directory: &RelativePath,
) -> Result<GuardianCleanVerdict, VerdictRejection> {
    let path = RelativePath::parse(format!(
        "{}/{GUARDIAN_VERDICT_FILE}",
        attempt_directory.as_str()
    ))
    .map_err(|_| VerdictRejection::Missing)?;
    let bytes = root
        .read_file(&path, GUARDIAN_VERDICT_BYTES_MAX)
        .map_err(|_| VerdictRejection::Missing)?;
    let record = GuardianVerdictRecord::decode(&bytes).ok_or(VerdictRejection::Missing)?;
    if record.kind == GuardianVerdictKind::Fault {
        return Err(VerdictRejection::Fault);
    }
    let identity = absent.identity();
    if record.session_nonce != identity.session_nonce || record.worker != identity.process {
        return Err(VerdictRejection::Mismatch);
    }
    Ok(GuardianCleanVerdict {
        identity: identity.clone(),
    })
}

#[cfg(test)]
#[path = "verdict_macos_tests.rs"]
mod tests;
