//! Enforced publication storage limits. Reservations use fixed caps and
//! preserve retained work when space runs out.

/// Artifact bytes one attempt may prepare: one 1-MiB OBJ for mesh-copy.
pub(crate) const ARTIFACT_BYTES_PER_ATTEMPT_MAX: u64 = 1_048_576;
/// Artifact files one `rp-0.1` attempt may prepare. This legacy mesh-copy
/// ceiling is narrower than the worker schema's 64-file candidate bound.
pub(crate) const ARTIFACT_FILES_PER_ATTEMPT_MAX: usize = 16;
/// The canonical manifest's bound (`dissect3d_api::MANIFEST_BYTES_MAX`).
pub(crate) const MANIFEST_BYTES_PER_ATTEMPT_MAX: u64 = dissect3d_api::MANIFEST_BYTES_MAX as u64;
/// Private candidate/preparation/orphan bytes charged at once.
pub(crate) const PRIVATE_BYTES_MAX: u64 = 67_108_864;
/// Retained published bytes, counting every charged private byte as future
/// published content.
pub(crate) const PUBLISHED_BYTES_MAX: u64 = 17_179_869_184;
/// Allocations of every state: published results plus private ones.
pub(crate) const RESULT_RECORDS_MAX: u64 = 65_536;
/// The free-space floor shared with input capture
/// (`inputs::policy::STORAGE_FREE_RESERVE_BYTES`, Unix-only module).
pub(crate) const STORAGE_FREE_RESERVE_BYTES: u64 = 1_073_741_824;
/// Reclamation and reconciliation turn bounds.
pub(crate) const RECLAIM_ENTRIES_PER_TURN: usize = 64;
pub(crate) const RECLAIM_BYTES_PER_TURN: u64 = 1_048_576;

/// Which publication's caps one allocation is held to. `Rp01` keeps the exact
/// mesh-copy limits. `PartSet10` uses the `part-set-1.0` caps. Each reservation
/// is checked against its own mode's caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicationLimitsMode {
    Rp01,
    PartSet10,
}

/// One published part-set artifact (`part-set-manifest.schema.json`).
pub(crate) const PART_SET_FILE_BYTES_MAX: u64 = 268_435_456;
/// Candidate artifact files one part-set attempt may prepare.
pub(crate) const PART_SET_FILES_PER_ATTEMPT_MAX: usize = 64;
/// Committed files of one part-set result: every artifact plus the manifest.
pub(crate) const PART_SET_COMMIT_FILES_MAX: usize = 65;
/// One part-set allocation: 64 maximal artifacts plus a 256 KiB manifest.
pub(crate) const PART_SET_ATTEMPT_BYTES_MAX: u64 = 17_180_131_328;
/// Private bytes charged at once while a part-set allocation is prepared.
pub(crate) const PART_SET_PRIVATE_BYTES_MAX: u64 = 17_180_131_328;
/// Retained published bytes for part-set reservations (16 GiB + manifest headroom).
pub(crate) const PART_SET_PUBLISHED_BYTES_MAX: u64 = 17_180_131_328;
/// `dissect3d.part_set.validator@1` budget, outside the SQLite actor.
pub(crate) const DEFAULT_PART_SET_VALIDATION_BUDGET_MS: u32 = 15_000;

/// The caps one reservation is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PublicationLimits {
    pub(crate) file_bytes: u64,
    pub(crate) artifact_files: usize,
    /// All artifact bytes of one attempt; the manifest is bounded separately
    /// by `MANIFEST_BYTES_PER_ATTEMPT_MAX`.
    pub(crate) artifact_bytes: u64,
    pub(crate) private_bytes: u64,
    pub(crate) published_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CandidatePolicy {
    pub(crate) artifact_limit: std::num::NonZeroU16,
}

impl CandidatePolicy {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new(limit: u16) -> Option<Self> {
        Some(Self {
            artifact_limit: std::num::NonZeroU16::new(limit)?,
        })
    }
}

impl PublicationLimitsMode {
    pub(crate) fn candidate_policy(self) -> CandidatePolicy {
        const fn checked(mode: PublicationLimitsMode) -> CandidatePolicy {
            let limit = mode.limits().artifact_files;
            assert!(limit <= u16::MAX as usize);
            CandidatePolicy {
                artifact_limit: match std::num::NonZeroU16::new(limit as u16) {
                    Some(value) => value,
                    None => panic!("publication requires a positive artifact limit"),
                },
            }
        }
        match self {
            Self::Rp01 => const { checked(PublicationLimitsMode::Rp01) },
            Self::PartSet10 => const { checked(PublicationLimitsMode::PartSet10) },
        }
    }

    pub(crate) const fn limits(self) -> PublicationLimits {
        match self {
            Self::Rp01 => PublicationLimits {
                file_bytes: ARTIFACT_BYTES_PER_ATTEMPT_MAX,
                artifact_files: ARTIFACT_FILES_PER_ATTEMPT_MAX,
                artifact_bytes: ARTIFACT_BYTES_PER_ATTEMPT_MAX,
                private_bytes: PRIVATE_BYTES_MAX,
                published_bytes: PUBLISHED_BYTES_MAX,
            },
            Self::PartSet10 => PublicationLimits {
                file_bytes: PART_SET_FILE_BYTES_MAX,
                artifact_files: PART_SET_FILES_PER_ATTEMPT_MAX,
                artifact_bytes: PART_SET_ATTEMPT_BYTES_MAX - MANIFEST_BYTES_PER_ATTEMPT_MAX,
                private_bytes: PART_SET_PRIVATE_BYTES_MAX,
                published_bytes: PART_SET_PUBLISHED_BYTES_MAX,
            },
        }
    }
}
