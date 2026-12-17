#![expect(
    clippy::disallowed_methods,
    reason = "The regression inspects the durable attempt count in its disposable fixture"
)]

use super::*;
use dissect3d_api::JobsQuery;
use std::{sync::Arc, time::Duration};

const TIE: &[u8] = include_bytes!("../../tests/fixtures/alpha-admission/half-way-conflict.png");
const CONTROL: &[u8] = include_bytes!("../../tests/fixtures/alpha-admission/dark-control.png");

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opencv_alpha_rejection_creates_no_job_or_attempt() {
    let mut fixture = Fixture::new();
    let tie = fixture.capture_with_media(TIE, "image/png");
    let control = fixture.capture_with_media(CONTROL, "image/png");
    let model = fixture.prepared.catalog.models.values_mut().next().unwrap();
    model.test_only = false;
    let binding = &mut model.tasks[0];
    binding.task_shape = Some(crate::domain::adapter_platform::TaskShape::ImagePartCount);
    binding.binding["validator"] =
        serde_json::json!({"id":PART_SET_VALIDATOR_ID,"revision":PART_SET_VALIDATOR_REVISION})
            .into();
    binding.binding["constraints"] = serde_json::json!([{
        "kind": "alpha_valid",
        "fields": ["inputs.image", "parameters.prep"],
        "validator": {"id": "dissect3d.png-alpha.opencv-4-11", "revision": "1"},
        "description": "Require a valid PNG alpha histogram after OpenCV area resize."
    }])
    .into();
    for schema in &mut binding.schemas {
        match schema.document["id"].as_str().unwrap() {
            "test.mesh" => {
                schema.document["schema"] = serde_json::json!({
                    "type":"object", "required":["image"], "additionalProperties":false,
                    "properties":{"image":{"type":"array","minItems":1,"maxItems":1,
                        "items":{"type":"string"},"x-role":"image",
                        "x-media-types":["image/png"],"x-representations":["rgba"]}}
                })
                .into();
            }
            "test.parameters" => {
                schema.document["schema"] = serde_json::json!({
                    "type":"object", "required":["num_parts"], "additionalProperties":false,
                    "properties":{"num_parts":{"type":"integer","minimum":1,"maximum":16},
                        "prep":{"type":"string","enum":["none","alpha_crop"],"default":"none"}}
                })
                .into();
            }
            _ => {}
        }
    }
    let request = |input: &InputIdentity, mode: &str| {
        serde_json::json!({
            "api_version":"1.0","support_ref":"test.mesh-copy@fixture-r1",
            "task":{"id":"dissect3d.test.mesh-copy","version":"1.0"},
            "inputs":{"image":[{"input_id": input.input_id}]},
            "parameters":{"num_parts":1,"prep":mode},
            "required_features":[], "evaluation_consent":false
        })
        .to_string()
        .into_bytes()
    };
    let bad = request(&tie, "alpha_crop");
    fixture.prepared.readiness.resolved = resolve_request(
        &fixture.prepared.catalog,
        &decode_job_request(&bad).unwrap(),
    )
    .unwrap();
    let store = Arc::new(fixture.store);
    let server = crate::http::HttpServer::bind_with_prepared_catalog(
        &fixture.root,
        store.clone(),
        CorePolicy::default(),
        Arc::new(fixture.prepared.catalog),
        fixture.prepared.readiness,
    )
    .await
    .unwrap();
    let host = server.endpoint().to_string();
    let router = server.test_router();
    let (inputs, jobs) = server.test_recovery_states();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let serving = tokio::spawn(server.run(shutdown));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !inputs.is_reconciled() || !jobs.is_reconciled() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let response = component_request(
        router.clone(),
        &host,
        "POST",
        "/v1/jobs",
        bad,
        Some("opencv-alpha-tie"),
    )
    .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 65_536)
        .await
        .unwrap();
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, 422, "{error}");
    assert_eq!(error["error"]["code"], "invalid_input");
    let page = store
        .list_jobs(fixture.context.clone(), JobsQuery::default())
        .unwrap();
    assert!(page.items.is_empty());
    let db = rusqlite::Connection::open(fixture.root.path().join("metadata.sqlite3")).unwrap();
    let attempts: i64 = db
        .query_row("SELECT count(*) FROM job_attempts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(attempts, 0);
    for (label, input, mode) in [
        ("opencv-alpha-control", &control, "alpha_crop"),
        ("opencv-alpha-none", &tie, "none"),
    ] {
        let response = component_request(
            router.clone(),
            &host,
            "POST",
            "/v1/jobs",
            request(input, mode),
            Some(label),
        )
        .await;
        assert_eq!(response.status(), 201, "{label}");
    }
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
}
