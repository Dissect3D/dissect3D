//! Ordinary authorization from the already validated, pinned receipt closure.

pub(crate) use super::declarations::evidence_attachment::HardwareClass;
use super::declarations::evidence_attachment::valid_kit_version;
use super::{Catalog, ModelRecord};

pub(crate) const ACTIVE_CONFORMANCE_KIT_VERSION: &str = "1.4";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConformanceValidityEffect {
    Valid,
    RevalidationRequired,
    Invalidated,
}

pub(crate) fn evaluate_kit_validity(recorded: &str, active: &str) -> ConformanceValidityEffect {
    use ConformanceValidityEffect::*;
    if !valid_kit_version(recorded) || !valid_kit_version(active) {
        return Invalidated;
    }
    if recorded == active {
        Valid
    } else if recorded.split_once('.').map(|(major, _)| major)
        == active.split_once('.').map(|(major, _)| major)
    {
        RevalidationRequired
    } else {
        Invalidated
    }
}

/// Intake already binds each passing receipt to the exact immutable model,
/// runtime, adapter and component closure. A receipt defines the tested scope
/// when no legacy profiles are listed. An explicit list still restricts scope
/// and can never authorize a profile without a matching receipt.
pub(crate) fn evaluate_trusted_receipt_applicability(
    catalog: &Catalog,
    model: &ModelRecord,
    runtime_ref: &str,
    variant: Option<&str>,
    task: Option<(&str, &str)>,
    hardware: Option<&HardwareClass>,
) -> bool {
    let (Some(variant), Some(hardware)) = (variant, hardware) else {
        return false;
    };
    let platform = match hardware {
        HardwareClass::NvidiaCuda { .. } => "windows-x86_64-nvidia_cuda",
        HardwareClass::AppleMps { .. } => "macos-aarch64-apple_mps",
    };
    let Some(profiles) = model.declaration["tested_profiles"].as_array() else {
        return false;
    };
    catalog.evidence_attachments().iter().any(|receipt| {
        receipt.support_ref == model.support_ref
            && receipt.runtime_ref == runtime_ref
            && receipt.variant == variant
            && task.is_none_or(|(id, version)| {
                receipt.task_id == id && receipt.task_version == version
            })
            && receipt.host_scope == *hardware
            && evaluate_kit_validity(
                &receipt.conformance_kit_version,
                ACTIVE_CONFORMANCE_KIT_VERSION,
            ) == ConformanceValidityEffect::Valid
            && (profiles.is_empty()
                || profiles.iter().any(|profile| {
                    profile["runtime_ref"] == runtime_ref
                        && profile["variant"] == variant
                        && profile["platform"] == platform
                        && profile["task"]["id"] == receipt.task_id
                        && profile["task"]["version"] == receipt.task_version
                        && profile["evidence_ids"]
                            .as_array()
                            .is_some_and(|ids| !ids.is_empty())
                }))
    })
}
