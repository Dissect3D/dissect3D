use super::*;

#[path = "release_check_regressions.rs"]
mod release_check_regressions;
use dissect3d_platform::RootPurpose;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn spawn_manifest_server(
    body: String,
    delay: Duration,
) -> (
    String,
    Vec<u8>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Dissect3D Release Test CA");
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
    let ca_der = ca_cert.der().to_vec();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut leaf_params = CertificateParams::default();
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("leaf cert");

    let server_config = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(ca_der.clone()),
        ],
        PrivateKeyDer::try_from(leaf_key.serialize_der()).expect("leaf key der"),
    )
    .expect("server config");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let acceptor = TlsAcceptor::from(Arc::new(server_config));

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let body = body.clone();
            let hits = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = tls.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (
        format!("https://127.0.0.1:{port}/release-manifest.json"),
        ca_der,
        hits,
        handle,
    )
}

#[tokio::test]
async fn dev_and_opt_out_suppress_all_network_traffic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = Arc::new(
        OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData)
            .expect("engine root"),
    );
    let (url, ca_der, hits, server) = spawn_manifest_server("{}".to_owned(), Duration::ZERO).await;

    for (version, opt_out, expected) in [
        ("0.1.0-dev", false, UpdateCheckState::DisabledDev),
        ("0.1.0", true, UpdateCheckState::DisabledOptOut),
    ] {
        let checker = ReleaseChecker::new(
            Arc::clone(&root),
            ReleaseCheckConfig {
                current_version: version.to_owned(),
                host_target: "windows-x86_64".to_owned(),
                feed_url: url.clone(),
                opt_out,
                custom_ca_der: Some(ca_der.clone()),
                now_ms_override: None,
            },
        );
        assert_eq!(checker.status().check_state, expected);
        let (_tx, rx) = oneshot::channel();
        checker.run_background(rx).await;
    }

    assert_eq!(hits.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn background_check_is_non_blocking_caches_24h_and_cancels_on_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = Arc::new(
        OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData)
            .expect("engine root"),
    );
    root.ensure_private_directory(&RelativePath::parse("run").expect("run"))
        .expect("run dir");
    let manifest = format!(
        r#"{{
            "manifest_version": "1.0",
            "channel": "stable",
            "version": "0.1.1",
            "release_notes_url": "https://github.com/Dissect3D/dissect3D/releases/tag/v0.1.1",
            "artifacts": {{
                "windows-x86_64": {{
                    "archive": {{
                        "url": "https://github.com/Dissect3D/dissect3D/releases/download/v0.1.1/dissect3d-0.1.1-windows-x86_64.zip",
                        "sha256": "{SAMPLE_SHA}"
                    }}
                }}
            }}
        }}"#
    );
    let (url, ca_der, hits, server) =
        spawn_manifest_server(manifest, Duration::from_millis(200)).await;

    let clock = Arc::new(|| 1_798_156_800_000u64);
    let checker = ReleaseChecker::new(
        Arc::clone(&root),
        ReleaseCheckConfig {
            current_version: "0.1.0".to_owned(),
            host_target: "windows-x86_64".to_owned(),
            feed_url: url.clone(),
            opt_out: false,
            custom_ca_der: Some(ca_der.clone()),
            now_ms_override: Some(clock.clone()),
        },
    );
    // Initial status returns immediately while upstream is delayed.
    assert_eq!(checker.status().check_state, UpdateCheckState::Unchecked);

    let (stop_tx, stop_rx) = oneshot::channel();
    let task = tokio::spawn(Arc::clone(&checker).run_background(stop_rx));

    // Wait for background refresh to complete.
    for _ in 0..40 {
        if checker.status().check_state == UpdateCheckState::UpdateAvailable {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let status = checker.status();
    assert_eq!(status.check_state, UpdateCheckState::UpdateAvailable);
    assert_eq!(status.latest_version.as_deref(), Some("0.1.1"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Shutdown cancels the background loop cleanly.
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("background task cancelled promptly")
        .expect("no panic");

    // Reopening with the same clock hits the 24h cache without any new network request.
    let checker2 = ReleaseChecker::new(
        Arc::clone(&root),
        ReleaseCheckConfig {
            current_version: "0.1.0".to_owned(),
            host_target: "windows-x86_64".to_owned(),
            feed_url: url.clone(),
            opt_out: false,
            custom_ca_der: Some(ca_der.clone()),
            now_ms_override: Some(clock.clone()),
        },
    );
    assert_eq!(
        checker2.status().check_state,
        UpdateCheckState::UpdateAvailable
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // After upgrading to 0.1.1 with preserved cache, status immediately re-evaluates to up_to_date.
    let checker_upgraded = ReleaseChecker::new(
        Arc::clone(&root),
        ReleaseCheckConfig {
            current_version: "0.1.1".to_owned(),
            host_target: "windows-x86_64".to_owned(),
            feed_url: url,
            opt_out: false,
            custom_ca_der: Some(ca_der),
            now_ms_override: Some(clock),
        },
    );
    assert_eq!(
        checker_upgraded.status().check_state,
        UpdateCheckState::UpToDate
    );
    server.abort();
}

#[test]
fn store_has_active_jobs_reports_false_when_idle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = OwnedRoot::create_private(&dir.path().join("engine"), RootPurpose::EngineData)
        .expect("engine root");
    let lease = dissect3d_platform::AuthorityLease::acquire(&root).expect("authority lease");
    let store = crate::Store::open(root, lease, &crate::CorePolicy::default()).expect("open store");
    assert_eq!(store.has_active_jobs(), Ok(false));
    let identity = store.identity().expect("identity");
    store
        .complete_shutdown(identity.instance_id)
        .expect("complete shutdown");
    assert_eq!(store.has_active_jobs(), Ok(false));
}
