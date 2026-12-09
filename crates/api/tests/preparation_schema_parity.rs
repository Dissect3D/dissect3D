use dissect3d_api::{
    ACQUISITION_AUTH_HEADER, AuthorizeScopesReceipt, AuthorizeScopesRequest, EngineInfo, ErrorCode,
    OperationPage, PreparationOperationReceipt, PreparationOperationRequest,
    PreparationOperationSnapshot, decode_json,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

fn round_trip<T: DeserializeOwned + Serialize>(
    wire: Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let record = decode_json::<T>(&serde_json::to_vec(&wire)?)?;
    assert_eq!(serde_json::to_value(record)?, wire);
    Ok(())
}

#[test]
fn preparation_requests_match_the_closed_wire_shapes() {
    for (kind, target, options) in [
        (
            "models.prepare",
            json!({"kind":"model","selector":"m","runtime_selector":"r","variant":"v"}),
            json!({"evaluation_consent":true}),
        ),
        (
            "models.verify",
            json!({"kind":"model","selector":"m"}),
            json!({"evaluation_consent":false}),
        ),
        (
            "runtimes.prepare",
            json!({"kind":"runtime","selector":"r"}),
            json!({}),
        ),
        (
            "runtimes.verify",
            json!({"kind":"runtime","selector":"r"}),
            json!({}),
        ),
    ] {
        round_trip::<PreparationOperationRequest>(json!({
            "api_version":"1.0","kind":kind,"target":target,"options":options,"required_features":[]
        }))
        .unwrap();
    }
}

#[test]
fn operation_replies_round_trip_without_losing_progress_or_findings() {
    let id = "op_0123456789abcdef0123456789abcdef";
    let target = json!({"kind":"runtime","selector":"fixture/runtime"});
    round_trip::<PreparationOperationReceipt>(json!({
        "api_version":"1.0","accepted":true,"operation_id":id,"target":target,"state":"queued","replayed":false
    })).unwrap();
    let active = json!({
        "api_version":"1.0","operation_id":id,"kind":"runtimes.verify","target":target,
        "state":"succeeded","phase":"verified","created_at_ms":42,"updated_at_ms":43,
        "error":null,"findings":[{"code":"probe_ok","field":"runtime","guidance":"Probe passed"}],
        "active_realization_id":"realization-1","progress":{"components":1,"bytes":8192}
    });
    round_trip::<PreparationOperationSnapshot>(active.clone()).unwrap();
    let mut pending = active.clone();
    pending["kind"] = json!("runtimes.prepare");
    pending["state"] = json!("queued");
    pending["phase"] = json!("accepted");
    pending["active_realization_id"] = Value::Null;
    pending["progress"] = Value::Null;
    let shutdown = json!({
        "api_version":"1.0","operation_id":id,"kind":"engine.shutdown",
        "target":{"kind":"engine","instance_id":"eng_0123456789abcdef0123456789abcdef"},
        "state":"succeeded","phase":"shutdown_committed","created_at_ms":40,"updated_at_ms":41,"error":null
    });
    let unload = json!({
        "api_version":"1.0","operation_id":id,"kind":"models.unload",
        "target":{"kind":"all_loaded"},"state":"succeeded","phase":"unload_committed",
        "created_at_ms":40,"updated_at_ms":41,"error":null
    });
    round_trip::<OperationPage>(json!({
        "items":[active,pending,shutdown,unload],"next_cursor":"opaque+/="
    }))
    .unwrap();
}

#[test]
fn capability_is_additive_and_authorize_scopes_is_closed() {
    let mut info = json!({
        "api_version":"1.0","engine_version":"dev",
        "installation_id":"ins_0123456789abcdef0123456789abcdef",
        "instance_id":"eng_0123456789abcdef0123456789abcdef",
        "phase":"ready","supported_operations":[],"granted_operations":[],"required_features":[],
        "limits":{},"platform":{"os":"macos","architecture":"aarch64"}
    });
    round_trip::<EngineInfo>(info.clone()).unwrap();
    info["preparation"] = json!({
        "contract_version":"prep-1.0","supported_kinds":["models.prepare","models.verify","runtimes.prepare","runtimes.verify"],
        "supported_provisioners":[],"offline_isolation_status":"setup_required","offline_policy_revision":"policy-v1"
    });
    round_trip::<EngineInfo>(info.clone()).unwrap();
    info["preparation"] = json!(["prep-1.0", ["models.prepare"], [], "ready", null, null]);
    assert!(decode_json::<EngineInfo>(&serde_json::to_vec(&info).unwrap()).is_err());
    let scopes = json!(["preparation.v1", "evaluation.qualify"]);
    round_trip::<AuthorizeScopesRequest>(json!({"scopes":scopes})).unwrap();
    round_trip::<AuthorizeScopesReceipt>(json!({
        "authorization_id":"authz_0123456789abcdef0123456789abcdef",
        "scopes":scopes,"granted_operations":["models.prepare","evaluation.qualify"]
    }))
    .unwrap();
    assert!(
        decode_json::<AuthorizeScopesRequest>(
            br#"{"scopes":["preparation.v1"],"secret":"canary"}"#
        )
        .is_err()
    );
}

#[test]
fn error_and_header_tokens_are_exact() {
    for (code, token) in [
        (
            ErrorCode::OperationCursorExpired,
            "operation_cursor_expired",
        ),
        (
            ErrorCode::EvaluationConsentRequired,
            "evaluation_consent_required",
        ),
        (
            ErrorCode::AcquisitionPrerequisiteMissing,
            "acquisition_prerequisite_missing",
        ),
        (
            ErrorCode::OfflineIsolationUnavailable,
            "offline_isolation_unavailable",
        ),
        (ErrorCode::AlreadyPrepared, "already_prepared"),
        (ErrorCode::IntegrityCheckFailed, "integrity_check_failed"),
    ] {
        assert_eq!(serde_json::to_value(code).unwrap(), token);
        assert_eq!(
            serde_json::from_value::<ErrorCode>(json!(token)).unwrap(),
            code
        );
    }
    assert_eq!(ACQUISITION_AUTH_HEADER, "Dissect3D-Acquisition-Auth");
}

#[test]
fn progress_member_cannot_exceed_its_wire_budget() {
    let mut wire = json!({
        "api_version":"1.0","operation_id":"op_0123456789abcdef0123456789abcdef",
        "kind":"models.prepare","target":{"kind":"model","selector":"m"},"phase":"staging",
        "state":"running","created_at_ms":42,"updated_at_ms":43,"error":null,
        "findings":[],"active_realization_id":null,"progress":null
    });
    wire["progress"] = json!({"component":"a".repeat(16_368)});
    let allowed: PreparationOperationSnapshot =
        decode_json(&serde_json::to_vec(&wire).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_vec(allowed.progress.as_ref().unwrap())
            .unwrap()
            .len(),
        16_384
    );
    let mut too_large = allowed;
    too_large.progress = Some(json!({"component":"a".repeat(16_369)}));
    assert!(serde_json::to_vec(&too_large).is_err());
    wire["progress"] = too_large.progress.unwrap();
    assert!(
        decode_json::<PreparationOperationSnapshot>(&serde_json::to_vec(&wire).unwrap()).is_err()
    );
    assert!(
        decode_json::<OperationPage>(
            &serde_json::to_vec(&json!({"items":[wire],"next_cursor":null})).unwrap()
        )
        .is_err()
    );
}

#[test]
fn verification_cannot_use_activation_phase() {
    let mut wire = json!({
        "api_version":"1.0","operation_id":"op_0123456789abcdef0123456789abcdef",
        "kind":"models.prepare","target":{"kind":"model","selector":"m"},"phase":"activated",
        "state":"succeeded","created_at_ms":42,"updated_at_ms":43,"error":null,
        "findings":[],"active_realization_id":"installed","progress":null
    });
    let mut snapshot: PreparationOperationSnapshot =
        decode_json(&serde_json::to_vec(&wire).unwrap()).unwrap();
    wire["kind"] = json!("models.verify");
    assert!(
        decode_json::<PreparationOperationSnapshot>(&serde_json::to_vec(&wire).unwrap()).is_err()
    );
    snapshot.kind = dissect3d_api::PreparationOperationKind::ModelsVerify;
    assert!(serde_json::to_vec(&snapshot).is_err());
}

#[test]
fn operation_responses_require_objects_and_explicit_nullable_members() {
    assert!(decode_json::<OperationPage>(br#"[[],null]"#).is_err());
    assert!(decode_json::<OperationPage>(br#"{"items":[]}"#).is_err());
    assert!(decode_json::<PreparationOperationReceipt>(
        br#"["1.0",true,"op_0123456789abcdef0123456789abcdef",{"kind":"runtime","selector":"r"},"queued",false]"#
    ).is_err());
    let mut snapshot = json!({
        "api_version":"1.0","operation_id":"op_0123456789abcdef0123456789abcdef",
        "kind":"runtimes.verify","target":{"kind":"runtime","selector":"r"},"phase":"accepted",
        "state":"queued","created_at_ms":42,"updated_at_ms":42,"error":null,
        "findings":[],"active_realization_id":null,"progress":null
    });
    for field in ["active_realization_id", "progress"] {
        snapshot.as_object_mut().unwrap().remove(field);
        assert!(
            decode_json::<PreparationOperationSnapshot>(&serde_json::to_vec(&snapshot).unwrap())
                .is_err()
        );
        snapshot[field] = Value::Null;
    }
}
