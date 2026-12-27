use super::*;

#[path = "local_set_regressions.rs"]
mod local_set_regressions;
use dissect3d_platform::{AuthorityLease, RootPurpose};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

const SECRET: &str = "hf_canary_8c1f2e";

/// One scripted response.
#[derive(Clone)]
enum Script {
    Body(Vec<Vec<u8>>),
    /// Send these chunks, then never send another.
    StallAfter(Vec<Vec<u8>>),
    Status(u16),
    /// Wait for the gate, then send the body.
    Gated(Vec<Vec<u8>>),
}

struct FakeTransport {
    scripts: Mutex<Vec<Script>>,
    calls: AtomicUsize,
    starts: Mutex<Vec<tokio::time::Instant>>,
    gate: Arc<Notify>,
}

impl FakeTransport {
    fn new(scripts: Vec<Script>) -> Arc<Self> {
        Arc::new(Self {
            scripts: Mutex::new(scripts),
            calls: AtomicUsize::new(0),
            starts: Mutex::new(Vec::new()),
            gate: Arc::new(Notify::new()),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Transport for FakeTransport {
    fn get(
        &self,
        _url: Url,
        _credential: Option<Arc<OriginCredential>>,
    ) -> BoxFuture<'static, Result<ChunkStream, TransportError>> {
        self.starts
            .lock()
            .unwrap()
            .push(tokio::time::Instant::now());
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let script = {
            let scripts = self.scripts.lock().unwrap();
            scripts[call.min(scripts.len() - 1)].clone()
        };
        let gate = Arc::clone(&self.gate);
        async move {
            let ok = |chunks: Vec<Vec<u8>>| -> ChunkStream {
                Box::pin(futures_util::stream::iter(chunks.into_iter().map(Ok)))
            };
            match script {
                Script::Body(chunks) => Ok(ok(chunks)),
                Script::StallAfter(chunks) => Ok(Box::pin(
                    futures_util::stream::iter(chunks.into_iter().map(Ok))
                        .chain(futures_util::stream::pending()),
                ) as ChunkStream),
                Script::Status(code) => Err(TransportError::Status(code)),
                Script::Gated(chunks) => {
                    gate.notified().await;
                    Ok(ok(chunks))
                }
            }
        }
        .boxed()
    }
}

struct Fixture {
    store: Arc<Store>,
    _parent: tempfile::TempDir,
    root: Arc<OwnedRoot>,
    shutdown: watch::Sender<bool>,
}

fn fixture() -> Fixture {
    let parent = tempfile::tempdir().unwrap();
    let root = Arc::new(
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap(),
    );
    let owned = OwnedRoot::open(root.path(), RootPurpose::EngineData).unwrap();
    let lease = AuthorityLease::acquire(&owned).unwrap();
    let store = Arc::new(Store::open(owned, lease, &crate::CorePolicy::default()).unwrap());
    let (shutdown, _) = watch::channel(false);
    Fixture {
        store,
        _parent: parent,
        root,
        shutdown,
    }
}

fn engine(fixture: &Fixture, transport: Arc<dyn Transport>) -> Arc<AcquisitionEngine> {
    Arc::new(AcquisitionEngine::new(
        Arc::clone(&fixture.root),
        Arc::clone(&fixture.store),
        transport,
        AcquisitionConfig::default(),
        fixture.shutdown.subscribe(),
    ))
}

fn spec(bytes: &[u8]) -> BlobFetchSpec {
    BlobFetchSpec {
        url: Url::parse("https://huggingface.co/org/model/resolve/x/model.bin").unwrap(),
        sha256: Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        byte_length: bytes.len() as u64,
    }
}

fn blob_files(fixture: &Fixture) -> Vec<String> {
    let directory = fixture.root.path().join("blobs/sha256");
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[tokio::test]
async fn inflight_dedup_runs_single_fetch_and_survives_caller_drop() {
    let fixture = fixture();
    let body = b"one shard, many callers".to_vec();
    let transport = FakeTransport::new(vec![Script::Gated(vec![body.clone()])]);
    let engine = engine(&fixture, transport.clone());
    let callers: Vec<_> = (0..3)
        .map(|_| {
            let engine = Arc::clone(&engine);
            let spec = spec(&body);
            tokio::spawn(async move { engine.acquire_blob_dedup(spec, None).await })
        })
        .collect();
    while transport.calls() == 0 {
        tokio::task::yield_now().await;
    }
    // Two callers leave (a client disconnect); the fetch is not cancelled.
    callers[0].abort();
    callers[1].abort();
    transport.gate.notify_one();
    let mut callers = callers.into_iter();
    let survivor = callers.nth(2).unwrap().await.unwrap().unwrap();
    assert_eq!(transport.calls(), 1);
    assert_eq!(survivor.length(), body.len() as u64);
    // Every caller may leave: the fetch still finishes and publishes.
    let lone = b"nobody waits for this".to_vec();
    let transport = FakeTransport::new(vec![Script::Gated(vec![lone.clone()])]);
    let engine = self::engine(&fixture, transport.clone());
    let caller = {
        let engine = Arc::clone(&engine);
        let spec = spec(&lone);
        tokio::spawn(async move { engine.acquire_blob_dedup(spec, None).await })
    };
    while transport.calls() == 0 {
        tokio::task::yield_now().await;
    }
    caller.abort();
    transport.gate.notify_one();
    let sha = spec(&lone).sha256;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !blob_files(&fixture).contains(&sha) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // A later caller reuses the published blob without fetching.
    assert_eq!(
        engine
            .acquire_blob_dedup(spec(&lone), None)
            .await
            .unwrap()
            .sha256(),
        sha
    );
    assert_eq!(transport.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn virtual_clock_stall_timeout_and_retry_bounds() {
    let fixture = fixture();
    let body = vec![3_u8; 4096];
    // Every attempt stalls after one chunk: three attempts, then Stalled.
    let transport = FakeTransport::new(vec![Script::StallAfter(vec![body[..100].to_vec()])]);
    let engine = engine(&fixture, transport.clone());
    let started = tokio::time::Instant::now();
    assert_eq!(
        engine.acquire_blob_dedup(spec(&body), None).await,
        Err(AcquisitionError::Stalled)
    );
    assert_eq!(transport.calls(), 4);
    assert!(started.elapsed() >= Duration::from_secs(127));
    assert!(blob_files(&fixture).is_empty());
    // Two transient failures, then success within the bound.
    let transport = FakeTransport::new(vec![
        Script::StallAfter(vec![]),
        Script::Status(503),
        Script::Body(vec![body[..1000].to_vec(), body[1000..].to_vec()]),
    ]);
    let engine = self::engine(&fixture, transport.clone());
    let blob = engine.acquire_blob_dedup(spec(&body), None).await.unwrap();
    assert_eq!((transport.calls(), blob.length()), (3, 4096));
    // Permanent refusals are never retried.
    for (status, error) in [
        (401, AcquisitionError::Unauthorized),
        (403, AcquisitionError::Unauthorized),
        (404, AcquisitionError::NotFound),
    ] {
        let transport = FakeTransport::new(vec![Script::Status(status)]);
        let engine = self::engine(&fixture, transport.clone());
        assert_eq!(
            engine.acquire_blob_dedup(spec(b"other"), None).await,
            Err(error)
        );
        assert_eq!(transport.calls(), 1);
    }
}

#[tokio::test]
async fn sha256_mismatch_and_truncated_stream_delete_partial_file() {
    let fixture = fixture();
    let body = b"the declared bytes".to_vec();
    let transport = FakeTransport::new(vec![Script::Body(vec![b"the DECLARED bytes".to_vec()])]);
    let engine = engine(&fixture, transport.clone());
    assert_eq!(
        engine.acquire_blob_dedup(spec(&body), None).await,
        Err(AcquisitionError::DigestMismatch)
    );
    assert_eq!(transport.calls(), 1, "a digest mismatch is not retried");
    assert!(blob_files(&fixture).is_empty());
    let transport = FakeTransport::new(vec![Script::Body(vec![body[..5].to_vec()])]);
    let engine = self::engine(&fixture, transport.clone());
    assert_eq!(
        engine.acquire_blob_dedup(spec(&body), None).await,
        Err(AcquisitionError::LengthMismatch)
    );
    assert!(blob_files(&fixture).is_empty());
    let transport = FakeTransport::new(vec![Script::Body(vec![body.clone(), b"+".to_vec()])]);
    let engine = self::engine(&fixture, transport.clone());
    assert_eq!(
        engine.acquire_blob_dedup(spec(&body), None).await,
        Err(AcquisitionError::LengthMismatch)
    );
    assert!(blob_files(&fixture).is_empty());
}

#[tokio::test]
async fn low_space_refuses_before_fetching() {
    let fixture = fixture();
    let transport = FakeTransport::new(vec![Script::Body(vec![b"x".to_vec()])]);
    let engine = engine(&fixture, transport.clone());
    let mut huge = spec(b"x");
    huge.byte_length = u64::MAX / 4;
    assert_eq!(
        engine.acquire_blob_dedup(huge, None).await,
        Err(AcquisitionError::InsufficientSpace)
    );
    assert_eq!(
        transport.calls(),
        0,
        "capacity refusal must precede the request"
    );
    assert!(blob_files(&fixture).is_empty());
}

#[tokio::test(start_paused = true)]
async fn shutdown_drains_the_writer_without_publishing_or_retaining_partial_data() {
    let fixture = fixture();
    let body = vec![9_u8; 2048];
    let transport = FakeTransport::new(vec![Script::StallAfter(vec![body[..1024].to_vec()])]);
    let engine = engine(&fixture, transport.clone());
    let fetch = {
        let engine = Arc::clone(&engine);
        let spec = spec(&body);
        tokio::spawn(async move { engine.acquire_blob_dedup(spec, None).await })
    };
    let partial = format!("{}.partial", spec(&body).sha256);
    tokio::time::timeout(Duration::from_secs(5), async {
        while std::fs::metadata(fixture.root.path().join("blobs/sha256").join(&partial))
            .map_or(true, |metadata| metadata.len() != 1024)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    fixture.shutdown.send(true).unwrap();
    assert!(
        engine
            .drain_until(Instant::now() + Duration::from_secs(5))
            .await
    );
    assert_eq!(fetch.await.unwrap(), Err(AcquisitionError::Cancelled));
    assert_eq!(
        engine.acquire_blob_dedup(spec(b"too late"), None).await,
        Err(AcquisitionError::Cancelled)
    );
    assert!(blob_files(&fixture).is_empty());
}

#[tokio::test]
async fn invalid_specs_are_refused_before_any_request() {
    let fixture = fixture();
    let transport = FakeTransport::new(vec![Script::Body(vec![b"x".to_vec()])]);
    let engine = engine(&fixture, transport.clone());
    let mut cases = Vec::new();
    for url in [
        "http://example.com/a",
        "file:///etc/passwd",
        "ftp://example.com/a",
    ] {
        let mut value = spec(b"x");
        value.url = Url::parse(url).unwrap();
        cases.push(value);
    }
    let mut upper = spec(b"x");
    upper.sha256 = upper.sha256.to_uppercase();
    cases.push(upper);
    let mut empty = spec(b"x");
    empty.byte_length = 0;
    cases.push(empty);
    for case in cases {
        assert_eq!(
            engine.acquire_blob_dedup(case, None).await,
            Err(AcquisitionError::InvalidSource)
        );
    }
    assert_eq!(transport.calls(), 0);
}

/// A loopback HTTP/1.1 server answering one scripted response per
/// connection and recording each request head.
async fn server(
    responses: Vec<String>,
) -> (Url, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        for response in responses {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if socket.read(&mut byte).await.unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            record
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).to_ascii_lowercase());
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.shutdown().await.ok();
        }
    });
    (url, seen, task)
}

fn redirect_to(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

fn ok(body: &[u8]) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body)
    )
}

fn credential(provider: &str, source: &Url) -> Option<Arc<OriginCredential>> {
    OriginCredential::for_declared_source(
        &super::super::AcquisitionAuth {
            provider_id: "huggingface".into(),
            secret: RedactedString::from(SECRET),
        },
        provider,
        source,
    )
}

fn loopback_engine(fixture: &Fixture) -> AcquisitionEngine {
    let config = AcquisitionConfig {
        allow_loopback_http: true,
        ..AcquisitionConfig::default()
    };
    AcquisitionEngine::new(
        Arc::clone(&fixture.root),
        Arc::clone(&fixture.store),
        Arc::new(HttpTransport::new(&config).unwrap()),
        config,
        fixture.shutdown.subscribe(),
    )
}

fn loopback_spec(url: Url, body: &[u8]) -> BlobFetchSpec {
    BlobFetchSpec { url, ..spec(body) }
}

#[tokio::test]
async fn redirect_strips_acquisition_auth_on_cross_origin() {
    let fixture = fixture();
    let engine = loopback_engine(&fixture);
    let body = b"cdn bytes".to_vec();
    // Another port is another origin.
    let (cdn, cdn_seen, _cdn) = server(vec![ok(&body)]).await;
    let signed = cdn.join("signed/blob").unwrap();
    // A same-origin hop keeps the credential; the cross-origin hop drops it.
    let (origin, origin_seen, _origin) =
        server(vec![redirect_to("/second"), redirect_to(signed.as_str())]).await;
    let source = origin.join("first").unwrap();
    let blob = engine
        .acquire_blob_dedup(
            loopback_spec(source.clone(), &body),
            credential("huggingface", &source),
        )
        .await
        .unwrap();
    assert_eq!(blob.length(), body.len() as u64);
    let bearer = format!("authorization: bearer {SECRET}");
    let origin_seen = origin_seen.lock().unwrap().clone();
    assert_eq!(origin_seen.len(), 2);
    assert!(origin_seen.iter().all(|head| head.contains(&bearer)));
    let cdn_seen = cdn_seen.lock().unwrap().clone();
    assert_eq!(cdn_seen.len(), 1);
    assert!(!cdn_seen[0].contains("authorization"));
    assert!(!cdn_seen[0].contains(SECRET));
}

#[tokio::test]
async fn credentials_never_reach_other_providers_or_diagnostics() {
    let fixture = fixture();
    let engine = loopback_engine(&fixture);
    let body = b"open weights".to_vec();
    let (origin, seen, _server) = server(vec![ok(&body)]).await;
    let source = origin.join("file").unwrap();
    // A credential for another provider is never bound to this source.
    assert!(credential("civitai", &source).is_none());
    engine
        .acquire_blob_dedup(loopback_spec(source.clone(), &body), None)
        .await
        .unwrap();
    assert!(!seen.lock().unwrap()[0].contains("authorization"));
    // Refusals and the bound credential format without secret or URL.
    let bound = credential("huggingface", &source).unwrap();
    let rendered = format!("{bound:?}");
    assert!(!rendered.contains(SECRET), "{rendered}");
    let (failing, _seen, _server) = server(vec![
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
    ])
    .await;
    let target = failing.join("gated?token=query-canary").unwrap();
    let error = engine
        .acquire_blob_dedup(
            loopback_spec(target.clone(), b"gated"),
            credential("huggingface", &target),
        )
        .await
        .unwrap_err();
    assert_eq!(error, AcquisitionError::Unauthorized);
    let rendered = format!("{error:?}");
    assert!(!rendered.contains("query-canary") && !rendered.contains(SECRET));
}

#[tokio::test]
async fn too_many_redirects_are_refused() {
    let fixture = fixture();
    let engine = loopback_engine(&fixture);
    let (origin, seen, _server) = server(vec![redirect_to("/loop"); 6]).await;
    let source = origin.join("loop").unwrap();
    assert_eq!(
        engine
            .acquire_blob_dedup(loopback_spec(source, b"never"), None)
            .await,
        Err(AcquisitionError::InvalidSource)
    );
    assert_eq!(seen.lock().unwrap().len(), 6);
    assert!(blob_files(&fixture).is_empty());
}

#[test]
fn https_downgrades_and_plain_http_are_refused() {
    let strict = AcquisitionConfig::default();
    assert!(!acceptable_scheme(
        &Url::parse("http://127.0.0.1/a").unwrap(),
        strict.allow_loopback_http
    ));
    assert!(!acceptable_scheme(
        &Url::parse("http://example.com/a").unwrap(),
        true
    ));
    assert!(acceptable_scheme(
        &Url::parse("http://127.0.0.1:9/a").unwrap(),
        true
    ));
    assert!(acceptable_scheme(
        &Url::parse("https://cdn.example/a").unwrap(),
        false
    ));
}

#[test]
fn provider_urls_stay_on_the_endpoint_and_revision() {
    let endpoint = Url::parse("https://huggingface.co").unwrap();
    let revision = ResolvedRevision::from_pin("0123456789abcdef0123456789abcdef01234567").unwrap();
    let path = dissect3d_platform::RelativePath::parse("transformer/model 1%2F#?.bin").unwrap();
    let url = resolve_file_url(&endpoint, "org/model", &revision, &path).unwrap();
    assert_eq!(url.origin(), endpoint.origin());
    assert_eq!(url.query(), None);
    assert_eq!(url.fragment(), None);
    assert!(
        url.path().starts_with(
            "/org/model/resolve/0123456789abcdef0123456789abcdef01234567/transformer/"
        )
    );
    for repo in [
        "org",
        "org/model/extra",
        "../x",
        "org/..",
        "org/mo del",
        "@evil.com/x",
    ] {
        assert_eq!(
            resolve_file_url(&endpoint, repo, &revision, &path),
            Err(AcquisitionError::InvalidSource),
            "{repo}"
        );
    }
}

#[tokio::test]
async fn development_refs_resolve_once_to_a_commit() {
    let fixture = fixture();
    let commit = "89abcdef0123456789abcdef0123456789abcdef";
    let transport = FakeTransport::new(vec![
        Script::Body(vec![format!("{{\"sha\":\"{commit}\"}}").into_bytes()]),
        Script::Body(vec![b"{\"sha\":\"main\"}".to_vec()]),
        Script::Status(404),
    ]);
    let engine = engine(&fixture, transport.clone());
    let endpoint = Url::parse("https://huggingface.co").unwrap();
    let resolved = engine
        .resolve_immutable_revision_once(&endpoint, "org/model", "main", None)
        .await
        .unwrap();
    assert_eq!(resolved.as_str(), commit);
    assert_eq!(
        engine
            .resolve_immutable_revision_once(&endpoint, "org/model", "main", None)
            .await,
        Err(AcquisitionError::InvalidSource)
    );
    assert_eq!(
        engine
            .resolve_immutable_revision_once(&endpoint, "org/model", "main", None)
            .await,
        Err(AcquisitionError::NotFound)
    );
    assert_eq!(transport.calls(), 3);
    assert!(blob_files(&fixture).is_empty());
}

#[tokio::test]
async fn joined_callers_must_match_the_verified_length() {
    let fixture = fixture();
    let bytes = b"a shared blob";
    let transport = FakeTransport::new(vec![Script::Gated(vec![bytes.to_vec()])]);
    let engine = engine(&fixture, transport.clone());
    let declared = spec(bytes);
    let mut wrong = declared.clone();
    wrong.byte_length += 1;
    let first = engine.acquire_blob_dedup(declared.clone(), None);
    tokio::pin!(first);
    assert!(futures_util::poll!(&mut first).is_pending());
    let second = engine.acquire_blob_dedup(wrong, None);
    tokio::pin!(second);
    let early = futures_util::poll!(&mut second);
    transport.gate.notify_one();
    assert_eq!(first.await.unwrap().length(), declared.byte_length);
    let second = match early {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => second.await,
    };
    assert_eq!(second, Err(AcquisitionError::LengthMismatch));
    assert_eq!(transport.calls(), 1);
}

#[tokio::test(start_paused = true)]
async fn transient_responses_retry_at_one_two_and_four_seconds() {
    let fixture = fixture();
    let transport = FakeTransport::new(vec![Script::Status(503)]);
    let engine = engine(&fixture, transport.clone());
    assert_eq!(
        engine.acquire_blob_dedup(spec(b"unavailable"), None).await,
        Err(AcquisitionError::Network)
    );
    let starts = transport.starts.lock().unwrap();
    let deltas: Vec<_> = starts.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert_eq!(deltas, [1, 2, 4].map(Duration::from_secs));
    assert!(blob_files(&fixture).is_empty());
}

#[tokio::test]
async fn loopback_resolves_one_revision_for_multiple_confined_shards() {
    let fixture = fixture();
    let engine = loopback_engine(&fixture);
    let commit = "89abcdef0123456789abcdef0123456789abcdef";
    let (endpoint, seen, server_task) = server(vec![
        ok(format!("{{\"sha\":\"{commit}\"}}").as_bytes()),
        ok(b"first shard"),
        ok(b"damaged"),
    ])
    .await;
    let resolved = engine
        .resolve_immutable_revision_once(&endpoint, "org/model", "main", None)
        .await
        .unwrap();
    for invalid in [
        "../escape",
        "/etc/passwd",
        "C:\\Windows\\escape.dll",
        "sub/../escape",
    ] {
        assert!(dissect3d_platform::RelativePath::parse(invalid).is_err());
    }
    let first = dissect3d_platform::RelativePath::parse("sub/shard 1.bin").unwrap();
    let second = dissect3d_platform::RelativePath::parse("sub/shard-2.bin").unwrap();
    let first = resolve_file_url(&endpoint, "org/model", &resolved, &first).unwrap();
    let second = resolve_file_url(&endpoint, "org/model", &resolved, &second).unwrap();
    let valid = loopback_spec(first, b"first shard");
    let (first, joined) = tokio::join!(
        engine.acquire_blob_dedup(valid.clone(), None),
        engine.acquire_blob_dedup(valid.clone(), None),
    );
    assert_eq!(first.unwrap(), joined.unwrap());
    assert_eq!(
        engine
            .acquire_blob_dedup(loopback_spec(second, b"precise"), None)
            .await,
        Err(AcquisitionError::DigestMismatch),
    );
    server_task.await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].starts_with("get /api/models/org/model/revision/main "));
    assert!(seen[1].starts_with(&format!(
        "get /org/model/resolve/{commit}/sub/shard%201.bin "
    )));
    assert!(seen[2].starts_with(&format!("get /org/model/resolve/{commit}/sub/shard-2.bin ")));
    assert_eq!(blob_files(&fixture), [valid.sha256]);
}
