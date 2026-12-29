//! The same integration is available through model and direct runtime preparation.
use super::*;

const NOTICE: &str = "Accept license: Fixture v1";

fn catalog(notice: &str) -> Catalog {
    let mut catalog = crate::support::fixture_catalog();
    let rights = dissect3d_api::decode_json::<dissect3d_api::DeclarationValue>(
        &serde_json::to_vec(&json!([{"access_prerequisites":[notice]}])).unwrap(),
    )
    .unwrap();
    catalog.models.get_mut(MODEL).unwrap().declaration["rights"] = rights.clone();
    catalog.runtimes.get_mut(RUNTIME).unwrap().declaration["rights"] = rights;
    catalog
}

#[tokio::test]
async fn license_acceptance_is_explicit_durable_and_scoped() {
    let profile = || Some(cuda_profile(true, AccessPrerequisite::None));
    let host = Host::start_composed(windows_host(), profile(), catalog(NOTICE), None).await;
    let runtime = || json!({"kind":"runtime","selector":RUNTIME});
    let key = "license-check";
    let (status, err) = host
        .prepare(
            0x41,
            key,
            "models.prepare",
            model(),
            json!({"evaluation_consent":true}),
            None,
        )
        .await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "license_acceptance_required");
    let (status, _) = host
        .prepare(
            0x41,
            key,
            "models.prepare",
            model(),
            json!({"license_acceptance":"wrong"}),
            None,
        )
        .await;
    assert_eq!(status, 400);
    let (status, _) = host
        .prepare(0x41, key, "runtimes.prepare", runtime(), json!({}), None)
        .await;
    assert_eq!(status, 409);
    let (status, receipt) = host
        .prepare(
            0x41,
            key,
            "models.prepare",
            model(),
            json!({"license_acceptance":NOTICE}),
            None,
        )
        .await;
    assert_eq!(status, 201, "{receipt}");
    assert_eq!(receipt["replayed"], false);
    let host = host
        .reopen(windows_host(), profile(), catalog(NOTICE), None, |_| {})
        .await;
    let (status, replay) = host
        .prepare(0x41, key, "models.prepare", model(), json!({}), None)
        .await;
    assert_eq!(status, 200, "{replay}");
    assert_eq!(receipt["operation_id"], replay["operation_id"]);
    let (status, _) = host
        .prepare(
            0x41,
            "fresh",
            "runtimes.prepare",
            runtime(),
            json!({}),
            None,
        )
        .await;
    assert_eq!(status, 201);
    let (status, _) = host
        .prepare(0x44, "other", "models.prepare", model(), json!({}), None)
        .await;
    assert_eq!(status, 409);
    let host = host
        .reopen(
            windows_host(),
            profile(),
            catalog("Accept license: Fixture v2"),
            None,
            |_| {},
        )
        .await;
    let (status, _) = host
        .prepare(0x41, "changed", "models.prepare", model(), json!({}), None)
        .await;
    assert_eq!(status, 409);
}
