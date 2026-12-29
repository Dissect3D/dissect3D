//! Resolve a preparation selector against the immutable catalog and derive
//! the declaration facts the admission gate compares with the host.

use super::SubmitError;
use super::gate::{
    AccessPrerequisite, HostArch, HostFacts, HostOs, ProfileFacts, ProfileTarget, TargetAccelerator,
};
use crate::domain::preparation::ResolvedPreparationTarget;
use crate::support::{Catalog, ModelRecord, RuntimeRecord};
use dissect3d_api::{DeclarationValue as Value, PreparationTarget};

pub(super) struct ResolvedProfile {
    pub(super) target: ResolvedPreparationTarget,
    pub(super) facts: ProfileFacts,
    pub(super) incompatible_declaration: bool,
}

pub(super) fn license<'a>(
    catalog: &'a Catalog,
    target: &ResolvedPreparationTarget,
) -> Result<Option<&'a str>, SubmitError> {
    use dissect3d_api::license_notice;
    let (model, runtime_id) = match target {
        ResolvedPreparationTarget::Runtime { runtime_id } => (None, runtime_id),
        ResolvedPreparationTarget::Model {
            model_id,
            runtime_id,
            ..
        } => (
            Some(catalog.model(model_id).ok_or(SubmitError::NotFound)?),
            runtime_id,
        ),
    };
    let runtime = catalog.runtime(runtime_id).ok_or(SubmitError::NotFound)?;
    let terms = license_notice(&runtime.declaration);
    if let Some(model) = model {
        let model_terms = license_notice(&model.declaration);
        if terms.is_some() && terms != model_terms {
            return Err(SubmitError::IncompatibleContract);
        }
        return Ok(model_terms);
    }
    Ok(terms)
}

pub(super) fn resolve(
    catalog: &Catalog,
    target: &PreparationTarget,
    host: &HostFacts,
) -> Result<ResolvedProfile, SubmitError> {
    resolve_for_task(catalog, target, host, None)
}

pub(super) fn resolve_for_task(
    catalog: &Catalog,
    target: &PreparationTarget,
    host: &HostFacts,
    task: Option<&dissect3d_api::SubmittedTask>,
) -> Result<ResolvedProfile, SubmitError> {
    match target {
        PreparationTarget::Runtime { selector } => {
            let runtime = catalog.runtime(selector).ok_or(SubmitError::NotFound)?;
            Ok(ResolvedProfile {
                target: ResolvedPreparationTarget::Runtime {
                    runtime_id: runtime.id.clone(),
                },
                facts: runtime_facts(runtime, None),
                incompatible_declaration: incompatible_declaration(catalog, runtime, None),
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
            let tested = crate::support::evidence::evaluate_trusted_receipt_applicability(
                catalog,
                model,
                &runtime.runtime_ref,
                variant.as_deref(),
                task.map(|task| (task.id.as_str(), task.version.as_str())),
                host.hardware_class.as_ref(),
            );
            Ok(ResolvedProfile {
                target: ResolvedPreparationTarget::Model {
                    model_id: model.id.clone(),
                    runtime_id: runtime.id.clone(),
                    variant,
                },
                facts: ProfileFacts {
                    tested_support: tested,
                    known_incompatibility: task.is_some()
                        && runtime.declaration["execution_kind"] == "managed_python"
                        && runtime.realization.as_ref().is_some_and(|realization| {
                            !crate::domain::adapter_platform::supports_host_python(
                                &realization.python_spec.version,
                            )
                        }),
                    ..runtime_facts(runtime, Some(model))
                },
                incompatible_declaration: incompatible_declaration(catalog, runtime, Some(model)),
            })
        }
    }
}

pub(super) fn incompatible_declaration(
    catalog: &Catalog,
    runtime: &RuntimeRecord,
    model: Option<&ModelRecord>,
) -> bool {
    if runtime.realization.is_none() || runtime.declaration["execution_kind"] != "managed_python" {
        return false;
    }
    if !runtime.realized_interpreter_matches_declaration() {
        return true;
    }
    let has_part_set =
        |model: &ModelRecord| model.tasks.iter().any(|task| task.output_policy.is_some());
    !runtime.has_part_set_fallback_lengths()
        && match model {
            Some(model) => has_part_set(model),
            None => catalog.models.values().any(|model| {
                has_part_set(model)
                    && declared_runtime_refs(model).contains(&runtime.runtime_ref.as_str())
            }),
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

/// Facts from the runtime's realization and, for model operations, its asset
/// closures. A runtime without a realization permits CPU only. Both MPS
/// assessment and known incompatibility default to false until those facts
/// have a declaration source.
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

#[cfg(test)]
#[path = "profile_evidence_tests.rs"]
pub(super) mod evidence_tests;

#[cfg(test)]
#[path = "profile_g02_tests.rs"]
mod profile_g02_tests;

#[cfg(test)]
#[path = "receipt_only_tests.rs"]
mod receipt_only_tests;
