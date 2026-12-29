//! Guided preparation before ordinary foreground job submission.

use super::observe::{interrupted_error, observe};
use super::{create_operation, declared_token_providers, failure, with_operation};
use crate::commands::CommandError;
use crate::commands::execution::request::ExecutionRequest;
use crate::commands::execution::{execution_client_error, usage_error};
use crate::commands::foreground::resolve_job_selection;
use crate::commands::observe::signals::ObservationSignals;
use crate::commands::observe::{ObserveTimeout, reconnect::ReconnectContext};
use crate::output::write_stderr_line;
use dissect3d_api::{
    Client, ClientError, DiscoveryObservation, OperationId, OperationState,
    PreparationOperationKind, PreparationOperationPhase, PreparationOperationSnapshot,
    PreparationTarget, RuntimeLookup,
};
use std::io::{BufRead, IsTerminal, Read};

pub(crate) fn require_network_consent(
    allowed: bool,
    non_interactive: bool,
) -> Result<(), CommandError> {
    if !allowed
        && (non_interactive || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal())
    {
        return Err(usage_error(
            "Pass --allow-network-prepare to permit network acquisition with run --prepare in noninteractive mode",
        ));
    }
    Ok(())
}

fn confirm_network(allowed: bool) -> Result<(), CommandError> {
    write_stderr_line(
        "Phase 1: preparation may download declared runtime and model files. The engine checks access, profile compatibility and any required qualification consent.",
    );
    if allowed {
        return Ok(());
    }
    write_stderr_line("Allow network acquisition for preparation? [y/N]");
    read_confirmation("Network preparation was not authorized")
}

fn read_confirmation(declined: &'static str) -> Result<(), CommandError> {
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .take(16)
        .read_line(&mut answer)
        .map_err(|_| usage_error("Could not read preparation consent"))?;
    let response = answer.trim();
    if answer.len() < 16
        && (response.eq_ignore_ascii_case("y") || response.eq_ignore_ascii_case("yes"))
    {
        Ok(())
    } else {
        Err(usage_error(declined))
    }
}

pub(super) async fn confirm_license(
    signals: Option<&mut ObservationSignals>,
) -> Result<(), CommandError> {
    write_stderr_line("Accept these terms and confirm your use is permitted? [y/N]");
    let read = || read_confirmation("License terms were not accepted");
    if let Some(signals) = signals {
        read_license_until_interrupted(read, signals.interrupted()).await
    } else {
        read()
    }
}

async fn read_license_until_interrupted(
    read: impl FnOnce() -> Result<(), CommandError> + Send + 'static,
    interrupt: impl Future<Output = ()>,
) -> Result<(), CommandError> {
    let (reply, answer) = tokio::sync::oneshot::channel();
    // Stdin can remain blocked after a signal. Runtime shutdown must not join its reader.
    std::thread::Builder::new()
        .spawn(move || {
            let _ = reply.send(read());
        })
        .map_err(|_| usage_error("Could not read preparation consent"))?;
    tokio::select! {
        biased;
        () = interrupt => Err(failure("interrupted", "Interrupted before accepting license terms", 18)),
        answer = answer => answer.map_err(|_| usage_error("Could not read preparation consent"))?,
    }
}

pub(in crate::commands) async fn prepare_for_run(
    client: &mut Client,
    reconnect: &ReconnectContext,
    definition: &mut ExecutionRequest,
    allow_network: bool,
    timeout: Option<ObserveTimeout>,
) -> Result<(OperationId, ObservationSignals), CommandError> {
    let (task, model) = resolve_job_selection(client, definition).await?;
    let [observation] = model.item.summary.observations.as_slice() else {
        return Err(invalid_selection());
    };
    let runtime_ref = observation.selection["runtime_ref"]
        .as_str()
        .ok_or_else(invalid_selection)?;
    let variant = observation.selection["variant"]
        .as_str()
        .ok_or_else(invalid_selection)?;
    let runtime = client
        .runtime(RuntimeLookup {
            selector: runtime_ref.to_owned(),
        })
        .await
        .map_err(execution_client_error)?;
    if runtime.catalog_revision != model.catalog_revision
        || runtime.item.summary.runtime_ref != runtime_ref
    {
        return Err(invalid_selection());
    }
    let target = PreparationTarget::Model {
        selector: model.item.summary.id.clone(),
        runtime_selector: Some(runtime.item.summary.id),
        variant: Some(variant.to_owned()),
    };
    if !declared_token_providers(
        &serde_json::to_value(&model.item.declaration).map_err(|_| invalid_selection())?,
    )
    .is_empty()
    {
        return Err(failure(
            "acquisition_prerequisite_missing",
            "This model requires an upstream credential. Use models prepare with a protected acquisition credential",
            6,
        ));
    }
    confirm_network(allow_network)?;
    let mut signals = ObservationSignals::install()?;
    let receipt = create_operation(
        client,
        PreparationOperationKind::ModelsPrepare,
        target.clone(),
        definition.evaluation_consent,
        super::LicenseChoice::Decline,
        None,
        None,
    )
    .await?;
    let operation = receipt.operation_id;
    let result = async {
        if receipt.target != target {
            return Err(invalid_selection());
        }
        let snapshot = observe(client, reconnect, &operation, timeout, &mut signals).await?;
        let active = activation(&snapshot, &target)?;
        definition.model = model.item.summary.support_ref;
        definition.task = Some(task);
        definition.runtime = Some(runtime_ref.to_owned());
        definition.variant = Some(variant.to_owned());
        let (_, fresh) = tokio::select! {
            biased;
            () = signals.interrupted() => {
                let mut error = interrupted_error();
                let context = error.context.get_or_insert_with(Default::default);
                context.data = Some(serde_json::json!({
                    "watch_command": format!("dissect3d operations watch {}", operation.as_str())
                }));
                return Err(error);
            }
            fresh = resolve_job_selection(client, definition) => fresh?,
        };
        let [observation] = fresh.item.summary.observations.as_slice() else {
            return Err(invalid_selection());
        };
        if fresh.catalog_revision != model.catalog_revision
            || fresh.item.summary.id != model.item.summary.id
            || !matches_activation(observation, runtime_ref, active)
        {
            return Err(failure(
                "not_prepared",
                "Fresh discovery did not confirm the activated configuration is ready",
                6,
            ));
        }
        Ok(())
    }
    .await;
    result.map_err(|error| with_operation(error, &operation))?;
    Ok((operation, signals))
}

fn invalid_selection() -> CommandError {
    execution_client_error(ClientError::Incompatible)
}

fn activation<'a>(
    snapshot: &'a PreparationOperationSnapshot,
    target: &PreparationTarget,
) -> Result<&'a str, CommandError> {
    if snapshot.kind != PreparationOperationKind::ModelsPrepare
        || &snapshot.target != target
        || snapshot.state != OperationState::Succeeded
        || !matches!(
            snapshot.phase,
            PreparationOperationPhase::Activated | PreparationOperationPhase::AlreadyPrepared
        )
    {
        return Err(invalid_selection());
    }
    snapshot
        .active_realization_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or_else(invalid_selection)
}

fn matches_activation(
    observation: &DiscoveryObservation,
    runtime_ref: &str,
    realization: &str,
) -> bool {
    observation.selection["runtime_ref"] == runtime_ref
        && observation.installation.realization.as_deref() == Some(realization)
        && observation.installation.status == "installed"
        && observation.readiness.status == "ready"
        && observation.readiness.freshness == "fresh"
}

pub(in crate::commands) fn preparation_failure(mut error: CommandError) -> CommandError {
    let context = error.context.get_or_insert_with(Default::default);
    context.accepted = Some(serde_json::Value::Bool(false));
    let data = context.data.get_or_insert_with(|| serde_json::json!({}));
    data["run_phase"] = serde_json::json!("preparation");
    error
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "license_prompt_regressions.rs"]
mod license_prompt_regressions;
