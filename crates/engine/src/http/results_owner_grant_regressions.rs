use super::*;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn};
use futures_util::StreamExt;

#[tokio::test]
async fn revoked_owner_credential_refuses_first_legacy_artifact_chunk() {
    let host = TestHost::start().await;
    host.enroll_execution(CLIENT_A, "enr_11111111111111111111111111111111", SECRET_A);
    host.enroll_execution(CLIENT_B, "enr_22222222222222222222222222222222", SECRET_B);
    let bytes = b"selected artifact bytes";
    let seeded = seed_committed_result(
        &host.path,
        host.root(),
        SeedSpec {
            client_id: CLIENT_A,
            acceptance_seq: 1,
            pub_seq: 1,
            n: 7,
            artifact_bytes: bytes.to_vec(),
            override_features: None,
            override_version: None,
        },
    );
    let identity = host.store().identity().unwrap();
    host.store()
        .authorize_scopes(
            crate::store::reauthorization::VerifiedAuthorization {
                owner: current_owner_identity().unwrap(),
                installation_id: identity.installation_id,
                instance_id: identity.instance_id,
                client_id: ClientId::parse(CLIENT_B).unwrap(),
                token_digest: dissect3d_api::TokenDigest::new(Sha256::digest(SECRET_B).into()),
                authorization_id: "aut_33333333333333333333333333333333".into(),
            },
            &[crate::credentials::ScopeBundle::OwnerRead],
        )
        .unwrap();
    let b = TestHost::bearer(CLIENT_B, SECRET_B);
    let http = host.raw_http();
    let manifest = || {
        http.get(format!(
            "{}/v1/results/{}/manifest",
            host.base_url, seeded.result_id
        ))
        .header(header::AUTHORIZATION, &b)
    };
    let response = manifest().send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        seeded.manifest_bytes
    );

    let mut server = HttpServer::bind(host.root(), host.store().clone(), CorePolicy::default())
        .await
        .unwrap();
    server.publication_recovery = None;
    let gate_url = server.base_url();
    let (at_body, body_ready) = oneshot::channel();
    let (resume, can_send) = oneshot::channel();
    let gate = Arc::new(tokio::sync::Mutex::new(Some((at_body, can_send))));
    server.router = server
        .router
        .layer(from_fn(move |request: Request, next: Next| {
            let gate = gate.clone();
            async move {
                let response = next.run(request).await;
                if response.status() != StatusCode::OK {
                    return response;
                }
                let (at_body, can_send) = gate.lock().await.take().unwrap();
                let (parts, body) = response.into_parts();
                let stream = futures_util::stream::once(async move {
                    at_body.send(()).unwrap();
                    can_send.await.unwrap();
                    body.into_data_stream()
                })
                .flatten();
                axum::response::Response::from_parts(parts, Body::from_stream(stream))
            }
        }));
    let (shutdown, stop) = oneshot::channel();
    let listener = tokio::spawn(server.run(stop));
    let get = http
        .get(format!("{gate_url}/v1/artifacts/{}", seeded.artifact_id))
        .header(header::AUTHORIZATION, &b)
        .timeout(Duration::from_secs(8));
    let read = tokio::spawn(async move { get.send().await?.bytes().await });

    // The verified response already exists, but the first chunk has yet to be polled.
    tokio::time::timeout(Duration::from_secs(3), body_ready)
        .await
        .unwrap()
        .unwrap();
    host.client(CLIENT_B, SECRET_B).revoke_self().await.unwrap();
    resume.send(()).unwrap();
    assert!(read.await.unwrap().is_err());
    let denied = manifest().send().await.unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(!denied.headers().contains_key("x-content-sha256"));

    shutdown.send(()).unwrap();
    listener.await.unwrap().unwrap();
}
