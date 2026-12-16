use super::*;
use serde_json::{Value, json};

const JOB: &str = "job_cccccccccccccccccccccccccccccccc";
const PATH: &str = "get /v1/jobs/job_cccccccccccccccccccccccccccccccc/observation ";

fn advertised(capability: Option<Value>) -> Exchange {
    let mut response = info();
    let mut body: Value = serde_json::from_slice(response.response.as_ref().unwrap()).unwrap();
    if let Some(capability) = capability {
        body["attempt_observations"] = capability;
    }
    response.response = Some(serde_json::to_vec(&body).unwrap());
    response
}

#[tokio::test]
async fn observation_does_not_probe_unsupported_capabilities() {
    for capability in [
        None,
        Some(json!({"contract_version":"ao-2.0", "retention_limit":{"future":true}, "extra":1})),
        Some(json!({"contract_version":"ao-1.0", "retention_limit":256, "extra":1})),
        Some(json!({"contract_version":"ao-1.0", "retention_limit":255})),
    ] {
        let (client, task) = peer(vec![advertised(capability)]).await;
        assert!(matches!(
            client
                .execution_job_observation(&JobId::parse(JOB).unwrap())
                .await,
            Err(ClientError::Rejected(ErrorCode::OperationUnavailable))
        ));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn observation_requires_exact_wire_correlation_and_returns_the_original_object() {
    let vectors: Value = serde_json::from_slice(include_bytes!(
        "../../../api/tests/fixtures/attempt-observation-vectors.json"
    ))
    .unwrap();
    let mut observation = vectors["valid"]["cuda"].clone();
    observation["observation"]["installation_id"] = json!("ins_0123456789abcdef0123456789abcdef");
    observation["observation"]["instance_id"] = json!("eng_0123456789abcdef0123456789abcdef");
    let valid = serde_json::to_string_pretty(&observation).unwrap();
    observation["observation"]["job_id"] = json!("job_00000000000000000000000000000000");
    let wrong = observation.to_string();
    for (payload, expected) in [(valid, true), (wrong, false)] {
        let (client, server) = peer(vec![
            advertised(Some(
                json!({"contract_version":"ao-1.0","retention_limit":256}),
            )),
            Exchange {
                path: PATH,
                negotiated: true,
                body: vec![],
                response: Some(payload.as_bytes().to_vec()),
                status: 200,
            },
        ])
        .await;
        let result = client
            .execution_job_observation(&JobId::parse(JOB).unwrap())
            .await;
        if expected {
            assert_eq!(result.unwrap().get(), payload);
        } else {
            assert!(matches!(result, Err(ClientError::InvalidResponse)));
        }
        server.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observation_cli_negotiates_before_request_and_lifts_job_id() {
    use super::cli_results::command_with_peer;
    for (capability, status) in [
        (None, 5),
        (
            Some(json!({"contract_version":"ao-2.0","future":{"anything":true}})),
            5,
        ),
        (
            Some(json!({"contract_version":"ao-1.0","retention_limit":256})),
            0,
        ),
    ] {
        let expected = json!({"observation_version":"1.0","available":false,"unavailable_reason":"not_launched","observation":null});
        let wire = expected.to_string();
        let output = command_with_peer(
            &["--json", "jobs", "observation", JOB],
            false,
            move |listener, tls, instance, _, _| async move {
                let mut information = advertised(capability);
                let mut body: Value =
                    serde_json::from_slice(information.response.as_ref().unwrap()).unwrap();
                body["instance_id"] = json!(instance);
                information.response = Some(serde_json::to_vec(&body).unwrap());
                let mut exchanges = vec![information];
                if status == 0 {
                    exchanges.push(Exchange {
                        path: PATH,
                        negotiated: true,
                        body: vec![],
                        response: Some(wire.into_bytes()),
                        status: 200,
                    });
                }
                serve_exchanges(listener, tls, exchanges).await
            },
        )
        .await;
        assert_eq!(
            output.status.code(),
            Some(status),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(envelope["command"], "jobs observation");
        if status == 0 {
            assert_eq!(envelope["job_id"], JOB);
            assert_eq!(envelope["data"], expected);
        } else {
            assert_eq!(envelope["error"]["category"], "operation_unavailable");
        }
    }
}
