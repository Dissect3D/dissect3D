//! The C-07 qualification and compatibility admission gate.
//!
//! Every tier is evaluated in contract order; an earlier tier's rejection is
//! never overridden by evaluation consent or a qualification grant.

use dissect3d_api::{ErrorCode, OfflineIsolationStatus};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostOs {
    Windows,
    Macos,
    Linux,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostArch {
    X86_64,
    Aarch64,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostAccelerator {
    NvidiaCuda {
        driver_version: Option<String>,
    },
    AppleMps,
    /// No supported accelerator; AMD hosts are observed as this.
    CpuOnly,
    Unknown,
}

/// Live facts about this host at admission time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostFacts {
    pub(crate) os: HostOs,
    pub(crate) arch: HostArch,
    pub(crate) accelerator: HostAccelerator,
    pub(crate) offline_isolation: OfflineIsolationStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetAccelerator {
    NvidiaCuda,
    AppleMps,
}

/// A runtime profile's declared accelerator target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProfileTarget {
    pub(crate) accelerator: TargetAccelerator,
    pub(crate) os: HostOs,
    pub(crate) arch: HostArch,
    pub(crate) min_driver_version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AccessPrerequisite {
    None,
    TokenRequired { provider_id: String },
}

/// The declaration facts one admission compares with the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProfileFacts {
    /// `None` is a CPU-only (undeclared accelerator) profile.
    pub(crate) target: Option<ProfileTarget>,
    /// An `MI-015`/`MI-016` assessment permits this MPS profile.
    pub(crate) mps_assessment_permits: bool,
    pub(crate) known_incompatibility: bool,
    pub(crate) declaration_valid: bool,
    pub(crate) access: AccessPrerequisite,
    /// Valid tested support evidence matches this exact host profile.
    pub(crate) tested_support: bool,
}

pub(crate) struct AdmissionContext {
    pub(crate) host: HostFacts,
}

pub(crate) struct GateRequest<'a> {
    pub(crate) profile: &'a ProfileFacts,
    /// Prepare acquires; verify and job submission do not.
    pub(crate) needs_acquisition: bool,
    /// The `provider_id` of a supplied acquisition credential.
    pub(crate) acquisition_provider: Option<&'a str>,
    pub(crate) holds_qualify_grant: bool,
    pub(crate) evaluation_consent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateDecision {
    TestedSupport,
    /// Request-specific qualification; never tested support.
    Qualification,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateError {
    IncompatibleProfile,
    AcquisitionPrerequisiteMissing,
    InvalidDeclaration,
    Forbidden,
    EvaluationConsentRequired,
    OfflineIsolationUnavailable,
}

impl GateError {
    pub(crate) const fn code(self) -> ErrorCode {
        match self {
            Self::IncompatibleProfile => ErrorCode::IncompatibleProfile,
            Self::AcquisitionPrerequisiteMissing => ErrorCode::AcquisitionPrerequisiteMissing,
            Self::InvalidDeclaration => ErrorCode::InvalidInput,
            Self::Forbidden => ErrorCode::Forbidden,
            Self::EvaluationConsentRequired => ErrorCode::EvaluationConsentRequired,
            Self::OfflineIsolationUnavailable => ErrorCode::OfflineIsolationUnavailable,
        }
    }
}

pub(crate) fn evaluate_admission(
    ctx: &AdmissionContext,
    req: &GateRequest<'_>,
) -> Result<GateDecision, GateError> {
    let host = &ctx.host;
    let profile = req.profile;
    // Tier 1: Linux, AMD, Intel macOS and CPU-only production inference are
    // out of scope and never overridable.
    let in_scope_host = matches!(
        (host.os, host.arch, &host.accelerator),
        (HostOs::Windows, _, HostAccelerator::NvidiaCuda { .. })
            | (HostOs::Macos, HostArch::Aarch64, HostAccelerator::AppleMps)
    );
    let Some(target) = profile.target.as_ref().filter(|_| in_scope_host) else {
        return Err(GateError::IncompatibleProfile);
    };
    // Tier 2: known incompatibility, an unassessed MPS profile, or a target
    // that differs from this host.
    let target_matches = match (&target.accelerator, &host.accelerator) {
        (TargetAccelerator::NvidiaCuda, HostAccelerator::NvidiaCuda { driver_version }) => {
            target.min_driver_version.as_deref().is_none_or(|required| {
                driver_version
                    .as_deref()
                    .is_some_and(|found| driver_at_least(found, required))
            })
        }
        (TargetAccelerator::AppleMps, HostAccelerator::AppleMps) => profile.mps_assessment_permits,
        _ => false,
    };
    if profile.known_incompatibility
        || !target_matches
        || target.os != host.os
        || target.arch != host.arch
    {
        return Err(GateError::IncompatibleProfile);
    }
    // Tier 3: declaration validity and declared access prerequisites.
    if !profile.declaration_valid {
        return Err(GateError::InvalidDeclaration);
    }
    if let AccessPrerequisite::TokenRequired { provider_id } = &profile.access
        && req.needs_acquisition
        && req.acquisition_provider != Some(provider_id.as_str())
    {
        return Err(GateError::AcquisitionPrerequisiteMissing);
    }
    // Tier 4: tested support, or a request-specific qualification that needs
    // the grant, consent and native offline isolation, in that order.
    if profile.tested_support {
        return Ok(GateDecision::TestedSupport);
    }
    if !req.holds_qualify_grant {
        return Err(GateError::Forbidden);
    }
    if !req.evaluation_consent {
        return Err(GateError::EvaluationConsentRequired);
    }
    if host.offline_isolation != OfflineIsolationStatus::Ready {
        return Err(GateError::OfflineIsolationUnavailable);
    }
    Ok(GateDecision::Qualification)
}

/// Compare dotted numeric driver versions; anything unparsable fails closed.
pub(super) fn driver_at_least(found: &str, required: &str) -> bool {
    fn parts(version: &str) -> Option<Vec<u64>> {
        version
            .split('.')
            .map(|part| {
                (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| part.parse().ok())
                    .flatten()
            })
            .collect()
    }
    let (Some(found), Some(required)) = (parts(found), parts(required)) else {
        return false;
    };
    let len = found.len().max(required.len());
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    for i in 0..len {
        match at(&found, i).cmp(&at(&required, i)) {
            std::cmp::Ordering::Greater => return true,
            std::cmp::Ordering::Less => return false,
            std::cmp::Ordering::Equal => {}
        }
    }
    true
}

#[cfg(test)]
#[path = "gate_tests.rs"]
mod tests;
