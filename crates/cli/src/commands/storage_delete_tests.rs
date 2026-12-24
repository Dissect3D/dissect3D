use super::*;
use crate::commands::observe::operation::OperationSource;
use crate::commands::observe::reconnect::ReconnectFailure;
use crate::output::ObservationEndReason;
use dissect3d_api::{StorageDeleteTarget, TimestampMs};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

const RESULT_ID: &str = "res_0123456789abcdef0123456789abcdef";
const INPUT_ID: &str = "inp_0123456789abcdef0123456789abcdef";
const OPERATION_ID: &str = "op_0123456789abcdef0123456789abcdef";

static OBSERVATION_TEST_LOCK: Mutex<()> = Mutex::new(());

fn observation_lock() -> MutexGuard<'static, ()> {
    OBSERVATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn operation_id() -> OperationId {
    OperationId::parse(OPERATION_ID).unwrap()
}

fn snapshot(kind: &str, state: OperationState, phase: &str) -> StorageDeleteOperationSnapshot {
    let target = if kind == RESULTS_DELETE_KIND {
        StorageDeleteTarget::Result {
            result_id: RESULT_ID.to_owned(),
        }
    } else {
        StorageDeleteTarget::Input {
            input_id: INPUT_ID.to_owned(),
        }
    };
    StorageDeleteOperationSnapshot {
        api_version: "1.0".into(),
        operation_id: operation_id(),
        kind: kind.to_owned(),
        target,
        state,
        phase: phase.to_owned(),
        created_at_ms: TimestampMs::new(1).unwrap(),
        updated_at_ms: TimestampMs::new(2).unwrap(),
        error: None,
    }
}

fn missing_engine_config(root: &tempfile::TempDir) -> (ConfigFile, std::path::PathBuf) {
    let config_path = root.path().join("client.json");
    let missing = root.path().join("missing-engine");
    let config: ConfigFile = serde_json::from_value(serde_json::json!({
        "connection": {"data_root": missing}
    }))
    .unwrap();
    (config, config_path)
}

struct FakeDeleteSource {
    snapshot: StorageDeleteOperationSnapshot,
    fetches: u32,
}

impl FakeDeleteSource {
    fn queued() -> Self {
        Self {
            snapshot: snapshot(RESULTS_DELETE_KIND, OperationState::Queued, "accepted"),
            fetches: 0,
        }
    }
}

impl OperationSource for FakeDeleteSource {
    type Snapshot = StorageDeleteOperationSnapshot;

    fn description(&self) -> &'static str {
        "storage deletion operation"
    }

    fn state(&self, snapshot: &Self::Snapshot) -> OperationState {
        snapshot.state
    }

    async fn fetch(&mut self, _: &OperationId) -> Result<Self::Snapshot, ClientError> {
        self.fetches += 1;
        Ok(self.snapshot.clone())
    }

    async fn reconnect(
        &mut self,
        _: Option<Duration>,
        _: Option<&Self::Snapshot>,
    ) -> Result<(), ReconnectFailure> {
        Ok(())
    }

    fn map_read_error(&self, error: ClientError) -> CommandError {
        storage_delete_error(error)
    }

    fn terminal_failure(&self, snapshot: &Self::Snapshot) -> CommandError {
        terminal_delete_failure(snapshot)
    }

    fn interrupted_error(&self) -> CommandError {
        observation_interrupted()
    }

    fn timeout_error(&self) -> CommandError {
        observation_timeout()
    }

    fn watch_command(&self, _: &OperationId) -> Option<String> {
        None
    }
}

#[test]
fn target_ids_must_be_the_exact_lowercase_prefixed_shape() {
    assert!(valid_target_id(DeleteKind::Result, RESULT_ID));
    assert!(valid_target_id(DeleteKind::Input, INPUT_ID));
    for bad in [
        "res_short",
        "inp_0123456789abcdef0123456789abcdef",
        "res_0123456789abcdef0123456789abcdeF",
        "res_0123456789abcdef0123456789abcdef0",
        "../res_0123456789abcdef0123456789abcdef",
    ] {
        assert!(!valid_target_id(DeleteKind::Result, bad), "{bad}");
    }
    assert!(!valid_target_id(
        DeleteKind::Input,
        "res_0123456789abcdef0123456789abcdef"
    ));
}

#[test]
fn interactive_decline_prompts_with_target_and_scope_then_stops() {
    let root = tempfile::TempDir::new().unwrap();
    let (config, config_path) = missing_engine_config(&root);
    let mut prompted = None;
    let error = run_request(
        DeleteKind::Result,
        RESULT_ID.into(),
        false,
        None,
        false,
        Terminals {
            stdin: true,
            stderr: true,
        },
        |prompt| {
            prompted = Some(prompt.to_owned());
            Ok("n\n".into())
        },
        &config,
        &config_path,
        ClientLimits::default(),
    )
    .expect_err("a declined deletion must not proceed");
    let prompt = prompted.expect("interactive confirmation was requested");
    assert!(prompt.contains(RESULT_ID), "{prompt}");
    assert!(prompt.contains("results.delete"), "{prompt}");
    assert!(prompt.contains("storage.delete.v1"), "{prompt}");
    assert!(prompt.contains("[y/N]"), "{prompt}");
    assert_eq!((error.category, error.exit_code), ("usage_error", 2));
    let context = error.context.expect("usage context");
    assert_eq!(context.accepted, Some(serde_json::Value::Bool(false)));
    assert!(context.operation_id.is_none());
}

#[test]
fn empty_or_long_answers_decline_and_an_explicit_yes_reaches_connection() {
    for answer in ["\n", "ye\n", "y-extra-long-answer\n"] {
        let root = tempfile::TempDir::new().unwrap();
        let (config, config_path) = missing_engine_config(&root);
        let error = run_request(
            DeleteKind::Input,
            INPUT_ID.into(),
            false,
            None,
            false,
            Terminals {
                stdin: true,
                stderr: true,
            },
            |_| Ok(answer.into()),
            &config,
            &config_path,
            ClientLimits::default(),
        )
        .expect_err("declined confirmation");
        assert_eq!((error.category, error.exit_code), ("usage_error", 2));
    }

    let root = tempfile::TempDir::new().unwrap();
    let (config, config_path) = missing_engine_config(&root);
    let error = run_request(
        DeleteKind::Result,
        RESULT_ID.into(),
        false,
        None,
        false,
        Terminals {
            stdin: true,
            stderr: true,
        },
        |_| Ok("yes\n".into()),
        &config,
        &config_path,
        ClientLimits::default(),
    )
    .expect_err("confirmed deletion reaches the unconfigured connection path");
    assert_eq!(
        (error.category, error.exit_code),
        ("engine_unavailable", 3),
        "confirmation must precede connection preparation"
    );
}

#[test]
fn noninteractive_and_non_tty_invocations_refuse_without_prompting_or_connecting() {
    for (non_interactive, terminals) in [
        (
            true,
            Terminals {
                stdin: true,
                stderr: true,
            },
        ),
        (
            false,
            Terminals {
                stdin: false,
                stderr: true,
            },
        ),
        (
            false,
            Terminals {
                stdin: true,
                stderr: false,
            },
        ),
    ] {
        let root = tempfile::TempDir::new().unwrap();
        let (config, config_path) = missing_engine_config(&root);
        let error = run_request(
            DeleteKind::Result,
            RESULT_ID.into(),
            false,
            None,
            non_interactive,
            terminals,
            |_| panic!("noninteractive invocation must not prompt"),
            &config,
            &config_path,
            ClientLimits::default(),
        )
        .expect_err("noninteractive without --yes");
        assert_eq!((error.category, error.exit_code), ("usage_error", 2));
        assert_eq!(
            error.context.expect("context").accepted,
            Some(serde_json::Value::Bool(false))
        );
    }
}

#[test]
fn explicit_yes_skips_prompt_and_is_not_a_reference_override() {
    let root = tempfile::TempDir::new().unwrap();
    let (config, config_path) = missing_engine_config(&root);
    let error = run_request(
        DeleteKind::Result,
        RESULT_ID.into(),
        true,
        None,
        true,
        Terminals {
            stdin: false,
            stderr: false,
        },
        |_| panic!("--yes must not prompt"),
        &config,
        &config_path,
        ClientLimits::default(),
    )
    .expect_err("--yes reaches connection preparation");
    assert_eq!((error.category, error.exit_code), ("engine_unavailable", 3));

    // `--yes` only bypasses the local prompt. An engine protection remains a
    // typed rejection mapped to exit 19 with no accepted operation.
    let rejected = pre_accept_error(ClientError::Rejected(ErrorCode::ReferenceProtected));
    assert_eq!(
        (rejected.category, rejected.exit_code),
        ("reference_protected", 19)
    );
    assert_eq!(
        rejected.context.expect("context").accepted,
        Some(serde_json::Value::Bool(false))
    );
}

#[test]
fn capability_and_authorization_failures_map_to_contracted_exits() {
    assert_eq!(
        pre_accept_error(ClientError::Rejected(ErrorCode::OperationUnavailable)).exit_code,
        5
    );
    assert_eq!(
        pre_accept_error(ClientError::Rejected(ErrorCode::OperationUnavailable)).category,
        "operation_unavailable"
    );
    for (error, category, exit) in [
        (ErrorCode::Unauthorized, "unauthorized", 4),
        (ErrorCode::Forbidden, "forbidden", 4),
        (ErrorCode::OriginDenied, "access_denied", 4),
        (ErrorCode::HostDenied, "access_denied", 4),
        (ErrorCode::InvalidRequest, "invalid_request", 2),
        (ErrorCode::LengthRequired, "invalid_request", 2),
        (ErrorCode::UnsupportedMediaType, "invalid_request", 2),
        (ErrorCode::PayloadTooLarge, "invalid_request", 2),
        (ErrorCode::TransferLimit, "invalid_request", 2),
        (ErrorCode::InvalidInput, "invalid_request", 2),
        (ErrorCode::UnsupportedParameter, "invalid_request", 2),
        (ErrorCode::IncompatibleContract, "incompatible", 5),
        (ErrorCode::IncompatibleProfile, "incompatible", 5),
        (ErrorCode::StoreIncompatible, "incompatible", 5),
        (ErrorCode::RequiredFeatureUnsupported, "incompatible", 5),
        (ErrorCode::NotFound, "not_found", 19),
        (ErrorCode::ReferenceProtected, "reference_protected", 19),
        (ErrorCode::IdempotencyConflict, "idempotency_conflict", 19),
        (ErrorCode::DataDeleted, "data_deleted", 19),
        (ErrorCode::InputUnavailable, "not_found", 19),
        (ErrorCode::EngineRecovering, "engine_unavailable", 3),
        (ErrorCode::EngineStopping, "engine_unavailable", 3),
        (ErrorCode::Busy, "engine_busy", 19),
        (ErrorCode::CapacityExceeded, "engine_busy", 19),
        (ErrorCode::PersistenceUnavailable, "storage_unavailable", 19),
        (ErrorCode::StoreUnavailable, "storage_unavailable", 19),
        (ErrorCode::StorageUnavailable, "storage_unavailable", 19),
        (ErrorCode::StorageIntegrityFault, "storage_unavailable", 19),
    ] {
        let mapped = storage_delete_error(ClientError::Rejected(error));
        assert_eq!(
            (mapped.category, mapped.exit_code),
            (category, exit),
            "{error:?}"
        );
    }
    for (error, category, exit) in [
        (ClientError::Transport, "engine_unavailable", 3),
        (ClientError::Incompatible, "incompatible", 5),
        (ClientError::InvalidMaterial, "invalid_response", 5),
        (ClientError::InvalidResponse, "invalid_response", 5),
        (ClientError::TransferLimit, "invalid_response", 5),
    ] {
        let mapped = storage_delete_error(error);
        assert_eq!(
            (mapped.category, mapped.exit_code),
            (category, exit),
            "{error:?}"
        );
    }

    let transport = pre_accept_error(ClientError::Transport);
    assert!(
        transport
            .context
            .as_deref()
            .and_then(|context| context.accepted.clone())
            .is_none(),
        "a transport failure after sending may have committed"
    );
}

#[test]
fn success_envelope_reports_operation_identity_and_already_deleted_phase() {
    for (kind, expected_entity) in [
        (RESULTS_DELETE_KIND, "result"),
        (STORAGE_INPUTS_DELETE_KIND, "input"),
    ] {
        for phase in ["delete_committed", "already_deleted"] {
            let value = finished(&snapshot(kind, OperationState::Succeeded, phase))
                .ok()
                .expect("successful snapshot");
            assert_eq!(value["accepted"], true);
            assert_eq!(value["operation_id"], OPERATION_ID);
            assert_eq!(value["state"], "succeeded");
            assert_eq!(value["phase"], phase);
            assert_eq!(value["kind"], kind);
            let message = value["message"].as_str().unwrap();
            assert!(message.contains(expected_entity), "{message}");
            if phase == "already_deleted" {
                assert!(message.contains("already"), "{message}");
            }
        }
    }
}

#[test]
fn terminal_failures_preserve_operation_identity_and_snapshot() {
    for (state, category, phase) in [
        (OperationState::Failed, "delete_failed", "failed"),
        (
            OperationState::Interrupted,
            "operation_interrupted",
            "interrupted",
        ),
    ] {
        let error = terminal_delete_failure(&snapshot(STORAGE_INPUTS_DELETE_KIND, state, phase));
        assert_eq!((error.category, error.exit_code), (category, 19));
        let context = error.context.expect("context");
        assert_eq!(context.operation_id.as_deref(), Some(OPERATION_ID));
        assert_eq!(context.accepted, Some(serde_json::Value::Bool(true)));
        let data = context.data.expect("recorded snapshot");
        assert_eq!(data["operation_id"], OPERATION_ID);
        assert_eq!(data["state"], phase);
    }
}

#[test]
fn observation_timeout_keeps_operation_id_and_stale_metadata() {
    let _guard = observation_lock();
    let runtime = tokio_runtime();
    let error = runtime.block_on(async {
        let mut signals = ObservationSignals::install()
            .ok()
            .expect("signal listeners");
        let mut source = FakeDeleteSource::queued();
        observe_operation(
            &mut source,
            &operation_id(),
            Some(ObserveTimeout::from_ms(1_000).ok().expect("valid timeout")),
            &mut signals,
        )
        .await
    });
    let error = after_acceptance(error.expect_err("queued operation must time out"));
    assert_eq!(
        (error.category, error.exit_code),
        ("observation_timeout", 14)
    );
    let context = error.context.expect("context");
    assert_eq!(context.accepted, Some(serde_json::Value::Bool(true)));
    assert_eq!(context.operation_id.as_deref(), Some(OPERATION_ID));
    assert_eq!(
        context
            .observation
            .expect("observation metadata")
            .end_reason,
        ObservationEndReason::ObservationTimeout
    );
    assert!(context.observation.unwrap().stale);
    assert!(
        context
            .warnings
            .iter()
            .any(|warning| warning == "last_known_state_may_be_stale")
    );
    assert_eq!(
        context.data.expect("last snapshot")["operation_id"],
        OPERATION_ID
    );
}

#[cfg(unix)]
#[test]
fn ctrl_c_detaches_with_exit_18_and_reports_operation_id() {
    let _guard = observation_lock();
    let runtime = tokio_runtime();
    let error = runtime.block_on(async {
        let mut signals = ObservationSignals::install()
            .ok()
            .expect("signal listeners");
        let output = std::process::Command::new("kill")
            .args(["-INT", &std::process::id().to_string()])
            .output()
            .expect("send SIGINT to this test process");
        assert!(output.status.success());
        let mut source = FakeDeleteSource::queued();
        tokio::time::timeout(
            Duration::from_secs(5),
            observe_operation(
                &mut source,
                &operation_id(),
                Some(ObserveTimeout::from_ms(5_000).ok().expect("valid timeout")),
                &mut signals,
            ),
        )
        .await
        .expect("Ctrl+C must interrupt observation")
    });
    let error = after_acceptance(error.expect_err("Ctrl+C detaches observation"));
    assert_eq!(
        (error.category, error.exit_code),
        ("observation_interrupted", 18)
    );
    let context = error.context.expect("context");
    assert_eq!(context.accepted, Some(serde_json::Value::Bool(true)));
    assert_eq!(context.operation_id.as_deref(), Some(OPERATION_ID));
    let observation = context.observation.expect("observation metadata");
    assert_eq!(observation.end_reason, ObservationEndReason::Interrupted);
    assert!(observation.stale);
    assert!(
        context
            .warnings
            .iter()
            .any(|warning| warning == "last_known_state_may_be_stale")
    );
}
