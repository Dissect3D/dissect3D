//! Local bootstrap and separate CLI processes enforce the durable trust pin.

use super::{
    CLIENT_ID, INSTALLATION_ID, MockEngine, Ordering, OwnedRoot, RelativePath, RootPurpose,
    SECRET_HEX, Value, json, run_cli,
};
use sha2::{Digest, Sha256};

#[test]
fn legacy_profile_verification_and_changed_anchor_precede_authenticated_requests() {
    let engine = MockEngine::start_unpinned("0.1.0-dev");
    for args in [
        &["--json", "auth", "status"][..],
        &["--json", "auth", "setup"],
        &["--json", "auth", "authorize", "--execution-access"],
    ] {
        let output = engine.run_cli(args);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        let body: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(body["error"]["category"], "trust_confirmation_required");
    }
    let denied = engine.run_cli(&["--json", "auth", "verify-trust"]);
    assert_eq!(denied.status.code(), Some(2), "{denied:?}");
    assert_eq!(engine.http_hits.load(Ordering::SeqCst), 0);

    let confirmed = engine.run_cli(&[
        "--json",
        "--non-interactive",
        "auth",
        "verify-trust",
        "--yes",
    ]);
    assert!(confirmed.status.success(), "{confirmed:?}");
    let body: Value = serde_json::from_slice(&confirmed.stdout).unwrap();
    assert_eq!(body["data"]["installation_id"], INSTALLATION_ID);
    assert_eq!(engine.http_hits.load(Ordering::SeqCst), 0);
    let status = engine.run_cli(&["--json", "auth", "status"]);
    assert!(status.status.success(), "{status:?}");
    assert_eq!(engine.http_hits.load(Ordering::SeqCst), 1);

    let root =
        OwnedRoot::open(&engine._root.path().join("engine"), RootPurpose::EngineData).unwrap();
    let path = RelativePath::parse("run/endpoint.json").unwrap();
    let original = root.read_file(&path, 65_536).unwrap();
    let mut changed: Value = serde_json::from_slice(&original).unwrap();
    let anchor = b"changed installation anchor";
    changed["trust_anchor_der"] = json!(anchor);
    changed["trust_anchor_sha256"] = json!(Sha256::digest(anchor).to_vec());
    root.write_atomic(&path, &serde_json::to_vec(&changed).unwrap())
        .unwrap();
    for args in [
        &["--json", "auth", "status"][..],
        &["--json", "auth", "verify-trust", "--yes"],
    ] {
        let output = engine.run_cli(args);
        assert_eq!(output.status.code(), Some(5), "{output:?}");
        let body: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(body["error"]["category"], "incompatible");
        assert_eq!(engine.http_hits.load(Ordering::SeqCst), 1);
    }
    root.write_atomic(&path, &original).unwrap();
    let status = engine.run_cli(&["--json", "auth", "status"]);
    assert!(status.status.success(), "{status:?}");
    assert_eq!(engine.http_hits.load(Ordering::SeqCst), 2);
}

#[test]
fn explicit_credential_file_requires_its_own_profile_pin() {
    let engine = MockEngine::start("0.1.0-dev");
    let owner = engine._root.path().join("external");
    let protected = OwnedRoot::create_private(&owner, RootPurpose::ClientConfig).unwrap();
    let token_name = RelativePath::parse("token.txt").unwrap();
    protected
        .write_atomic(&token_name, format!("{CLIENT_ID}.{SECRET_HEX}").as_bytes())
        .unwrap();
    let alternate = engine._root.path().join("alternate.json");
    std::fs::write(
        &alternate,
        serde_json::to_vec(&json!({
            "connection": {
                "data_root": engine._root.path().join("engine"),
                "credential_file": owner.join("token.txt"),
                "installation_id": INSTALLATION_ID,
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let status = run_cli(&alternate, &["--json", "auth", "status"]);
    assert_eq!(status.status.code(), Some(4), "{status:?}");
    let body: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(body["error"]["category"], "trust_confirmation_required");
    assert_eq!(engine.http_hits.load(Ordering::SeqCst), 0);
    let confirmed = run_cli(&alternate, &["--json", "auth", "verify-trust", "--yes"]);
    assert!(confirmed.status.success(), "{confirmed:?}");
    assert_eq!(engine.http_hits.load(Ordering::SeqCst), 0);
    let status = run_cli(&alternate, &["--json", "auth", "status"]);
    assert!(status.status.success(), "{status:?}");
    assert_eq!(engine.http_hits.load(Ordering::SeqCst), 1);
}
