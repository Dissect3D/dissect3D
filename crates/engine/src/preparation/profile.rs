//! Resolve a preparation selector against the immutable catalog and derive
//! the declaration facts the admission gate compares with the host.

use super::SubmitError;
use super::gate::{
    AccessPrerequisite, HostAccelerator, HostArch, HostFacts, HostOs, ProfileFacts, ProfileTarget,
    TargetAccelerator,
};
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::support::{Catalog, ModelRecord, RuntimeRecord};
use dissect3d_api::{DeclarationValue as Value, PreparationTarget};

pub(super) struct ResolvedProfile {
    pub(super) target: ResolvedPreparationTarget,
    pub(super) facts: ProfileFacts,
}

pub(super) fn resolve(
    catalog: &Catalog,
    target: &PreparationTarget,
    host: &HostFacts,
) -> Result<ResolvedProfile, SubmitError> {
    match target {
        PreparationTarget::Runtime { selector } => {
            let runtime = catalog.runtime(selector).ok_or(SubmitError::NotFound)?;
            Ok(ResolvedProfile {
                target: ResolvedPreparationTarget::Runtime {
                    runtime_id: runtime.id.clone(),
                },
                facts: runtime_facts(runtime, None),
            })
        }
        PreparationTarget::Model {
            selector,
            runtime_selector,
            variant,
        } => {
            let model = catalog.model(selector).ok_or(SubmitError::NotFound)?;
            let runtime = model_runtime(catalog, model, runtime_selector.as_deref())?;
            let variant = model_variant(model, runtime, variant.as_deref())?;
            let tested = tested_support(model, runtime, variant.as_deref(), host);
            Ok(ResolvedProfile {
                target: ResolvedPreparationTarget::Model {
                    model_id: model.id.clone(),
                    runtime_id: runtime.id.clone(),
                    variant,
                },
                facts: ProfileFacts {
                    tested_support: tested,
                    ..runtime_facts(runtime, Some(model))
                },
            })
        }
    }
}

fn declared_runtime_refs(model: &ModelRecord) -> Vec<&str> {
    model.declaration["runtime_refs"]
        .as_array()
        .map(|refs| refs.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn model_runtime<'a>(
    catalog: &'a Catalog,
    model: &ModelRecord,
    selector: Option<&str>,
) -> Result<&'a RuntimeRecord, SubmitError> {
    let declared = declared_runtime_refs(model);
    let runtime = match selector {
        Some(selector) => catalog.runtime(selector).ok_or(SubmitError::NotFound)?,
        None => {
            let reference = match model.declaration["default_runtime_ref"].as_str() {
                Some(reference) => reference,
                None if declared.len() == 1 => declared[0],
                None => return Err(SubmitError::AmbiguousSelection),
            };
            catalog.runtime(reference).ok_or(SubmitError::NotFound)?
        }
    };
    if !declared.contains(&runtime.runtime_ref.as_str()) {
        return Err(SubmitError::InvalidInput);
    }
    Ok(runtime)
}

fn model_variant(
    model: &ModelRecord,
    runtime: &RuntimeRecord,
    selector: Option<&str>,
) -> Result<Option<String>, SubmitError> {
    let Some(variant) = selector.or_else(|| model.declaration["default_variant"].as_str()) else {
        return Ok(None);
    };
    let declared = model.declaration["variants"]
        .as_array()
        .and_then(|variants| variants.iter().find(|item| item["id"] == variant))
        .ok_or(SubmitError::InvalidInput)?;
    let runs_here = declared["runtime_refs"]
        .as_array()
        .is_some_and(|refs| refs.iter().any(|item| item == runtime.runtime_ref.as_str()));
    if !runs_here {
        return Err(SubmitError::InvalidInput);
    }
    Ok(Some(variant.to_owned()))
}

/// The canonical platform token a tested profile names for this host.
pub(super) fn host_platform_token(host: &HostFacts) -> Option<&'static str> {
    match (host.os, &host.accelerator) {
        (HostOs::Windows, HostAccelerator::NvidiaCuda { .. }) => Some("windows-x86_64-nvidia_cuda"),
        (HostOs::Macos, HostAccelerator::AppleMps) => Some("macos-aarch64-apple_mps"),
        _ => None,
    }
}

/// Ordinary use needs a declared tested profile for this exact runtime,
/// variant and host platform. Qualification never adds one.
fn tested_support(
    model: &ModelRecord,
    runtime: &RuntimeRecord,
    variant: Option<&str>,
    host: &HostFacts,
) -> bool {
    let (Some(platform), Some(variant)) = (host_platform_token(host), variant) else {
        return false;
    };
    model.declaration["tested_profiles"]
        .as_array()
        .is_some_and(|profiles| {
            profiles.iter().any(|profile| {
                profile["runtime_ref"] == runtime.runtime_ref.as_str()
                    && profile["variant"] == variant
                    && profile["platform"] == platform
            })
        })
}

/// Declaration facts of one runtime (and model, for model operations).
/// Declaration facts from the runtime's closed realization (C-03) and, for a
/// model, its asset closures. A runtime without a realization is a CPU-only
/// profile. C-03 declares no MI-015/MI-016 assessment or known-incompatibility
/// source, so no MPS profile is permitted and none is marked incompatible
/// here (fail closed until a per-model source is specified).
fn runtime_facts(runtime: &RuntimeRecord, model: Option<&ModelRecord>) -> ProfileFacts {
    use crate::support::declarations::{
        AccessPrerequisite as Declared, DeclaredAccelerator, DeclaredArch, DeclaredOs,
    };
    let target = runtime.realization.as_ref().map(|realization| {
        let declared = &realization.accelerator_target;
        ProfileTarget {
            accelerator: match declared.kind {
                DeclaredAccelerator::NvidiaCuda => TargetAccelerator::NvidiaCuda,
                DeclaredAccelerator::AppleMps => TargetAccelerator::AppleMps,
            },
            os: match declared.os {
                DeclaredOs::Windows => HostOs::Windows,
                DeclaredOs::Macos => HostOs::Macos,
            },
            arch: match declared.arch {
                DeclaredArch::X86_64 => HostArch::X86_64,
                DeclaredArch::Aarch64 => HostArch::Aarch64,
            },
            min_driver_version: declared.min_driver_version.clone(),
        }
    });
    let mut providers: Vec<&str> = model
        .into_iter()
        .flat_map(|model| model.asset_closures.iter())
        .filter(|closure| closure.access_prerequisite == Declared::TokenRequired)
        .map(|closure| closure.provider_id.as_str())
        .collect();
    providers.sort_unstable();
    providers.dedup();
    // The catalog refuses several token-gated providers; stay closed anyway.
    let (access, declaration_valid) = match providers.as_slice() {
        [] => (AccessPrerequisite::None, true),
        [provider] => (
            AccessPrerequisite::TokenRequired {
                provider_id: (*provider).to_owned(),
            },
            true,
        ),
        _ => (AccessPrerequisite::None, false),
    };
    ProfileFacts {
        target,
        mps_assessment_permits: false,
        known_incompatibility: false,
        declaration_valid,
        access,
        tested_support: false,
    }
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
