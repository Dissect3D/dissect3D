//! Runtime preparation must probe the effective catalog fallback policy.
use super::*;
use crate::support::{CatalogError, ControlledPackage, DiscoveryLimits};

const REFERENCE_RUNTIME: &str = "test.python-cpu@1.0";

fn runtime_document(image: &[u8], top: &[String], nested: &[String], probe: bool) -> Value {
    let mut document: Value = serde_json::from_str(include_str!(
        "../../../../adapters/reference/image-part-count/runtime.json"
    ))
    .unwrap();
    let (architecture, target) = if cfg!(windows) {
        (
            "x86_64-pc-windows-msvc",
            json!({"kind":"nvidia_cuda","os":"windows","arch":"x86_64"}),
        )
    } else {
        (
            "aarch64-apple-darwin",
            json!({"kind":"apple_mps","os":"macos","arch":"aarch64"}),
        )
    };
    let sha256 = digest(image);
    document["interpreter"] = json!({"version":"3.11.9","sha256":sha256});
    document["declared_cpu_fallbacks"] = json!(top);
    document["realization"] = json!({
        "kind":"curated_bundle",
        "python_spec":{
            "version":"3.11.9","abi":"cp311","architecture":architecture,"sha256":sha256
        },
        "components":[{
            "role":"bundle","name":"fixture","provider_id":"fixture","filename":"fixture.zip",
            "source_uri":"https://127.0.0.1/fixture.zip","version":"1.0","sha256":sha256,
            "byte_length":image.len(),"license_id":"MIT","provenance":"controlled probe fixture"
        }],
        "accelerator_target":target,
        "declared_cpu_fallbacks": nested,
        "verify_probes": if probe { json!([{"kind":"fallback_guard_check"}]) } else { json!([]) }
    });
    document
}

fn load_runtime(document: &Value) -> Result<Catalog, CatalogError> {
    let document = serde_json::to_vec(document).unwrap();
    let index_bytes = serde_json::to_vec(&json!({
        "schema_version":"1.0",
        "required_features":[],
        "documents":[{
            "kind":"runtime","ref":REFERENCE_RUNTIME,"sha256":digest(&document),
            "byte_length":document.len()
        }],
        "aliases":[]
    }))
    .unwrap();
    Catalog::load_controlled_packages(
        vec![ControlledPackage {
            index_bytes,
            document_bytes: vec![document],
        }],
        DiscoveryLimits::default(),
    )
}

#[test]
fn catalog_keeps_fallback_source_and_limit_rules() {
    let check = |top: &[String], nested: &[String], accepted: bool| {
        let result = load_runtime(&runtime_document(b"probe", top, nested, true));
        assert_eq!(result.is_ok(), accepted, "{result:?}");
        if let Ok(catalog) = result {
            let runtime = catalog.runtime(REFERENCE_RUNTIME).unwrap();
            assert_eq!(
                runtime.declared_cpu_fallbacks,
                if top.is_empty() { nested } else { top }
            );
            assert_eq!(
                runtime.realization.as_ref().unwrap().declared_cpu_fallbacks,
                nested
            );
        }
    };
    let a = ["a".into(), "b".into()];
    let b = ["b".into(), "a".into()];
    check(&a, &a, true);
    check(&a, &b, false);
    let duplicates = vec!["a".into(); 64];
    check(&duplicates, &[], true);
    check(&[], &duplicates, true);
    let excessive = vec!["a".into(); 65];
    check(&excessive, &[], false);
    check(&[], &excessive, false);
    for (length, top_ok, nested_ok) in [
        (0, false, false),
        (256, true, true),
        (257, true, false),
        (4096, true, false),
        (4097, false, false),
    ] {
        let value = ["a".repeat(length)];
        check(&value, &[], top_ok);
        check(&[], &value, nested_ok);
    }
    let escaped = ["検証\n\u{0} \" \\".into()];
    check(&escaped, &[], true);
    check(&[], &escaped, false);
}

#[cfg(windows)]
fn witness(expected: &[String]) -> Vec<u8> {
    let mut image = Launcher::Guarded.image();
    image.extend_from_slice(b"\nfallback-policy:");
    image.extend(serde_json::to_vec(expected).unwrap());
    image
}

#[cfg(unix)]
fn witness(expected: &[String]) -> Vec<u8> {
    // The shell stands in for the selected interpreter and compares the
    // serialized list exactly. JSON escapes line feeds before transport.
    let expected = serde_json::to_string(expected)
        .unwrap()
        .replace('\'', "'\\''");
    format!(
        r#"#!/bin/sh
[ "$1 $2 $3" = '-I -B -c' ] || exit 2
case "$4" in *UndeclaredFallbackError*) ;; *) exit 2 ;; esac
if [ "$#" = 5 ]; then supplied=$5; else IFS= read -r supplied; fi
[ "$PYTORCH_ENABLE_MPS_FALLBACK" = 0 ] &&
[ "$DISSECT3D_DISALLOW_UNDECLARED_FALLBACK" = 1 ] &&
[ "$HF_HUB_OFFLINE" = 1 ] && [ "$TRANSFORMERS_OFFLINE" = 1 ] &&
[ -z "${{HTTPS_PROXY+x}}${{PYTHONPATH+x}}${{PYTHONHOME+x}}" ] &&
[ "$supplied" = '{expected}' ]
"#
    )
    .into_bytes()
}

async fn start_policy(
    top: &[String],
    nested: &[String],
    expected: &[String],
    declared_probe: bool,
) -> (Host, Catalog, Url) {
    let image = witness(expected);
    let document = runtime_document(&image, top, nested, declared_probe);
    let catalog = load_runtime(&document).unwrap();
    // This is the resolved runtime field read by the production worker launch.
    assert_eq!(
        catalog
            .runtime(REFERENCE_RUNTIME)
            .unwrap()
            .declared_cpu_fallbacks,
        if top.is_empty() { nested } else { top }
    );
    let provider = Url::parse("http://127.0.0.1/").unwrap();
    let host = start_catalog(provider.clone(), catalog.clone()).await;
    // Populate the public content-addressed cache through its verified writer
    // to retain the closed HTTPS declaration with no network access.
    let root = host.store.preparation_root();
    let mut blob = root
        .begin_blob(&digest(&image), image.len() as u64)
        .unwrap();
    blob.write_chunk(&image).unwrap();
    blob.finish().unwrap();
    (host, catalog, provider)
}

async fn operation(host: &Host, key: &str, kind: &str, status: u16) -> Value {
    let (actual, receipt) = host
        .prepare(
            0x41,
            key,
            kind,
            json!({"kind":"runtime","selector":REFERENCE_RUNTIME}),
            json!({}),
            (kind == "runtimes.prepare").then(|| credential("huggingface", CANARY)),
        )
        .await;
    assert_eq!(actual, status, "{receipt}");
    settled(host, &receipt).await
}

async fn check_policy(top: &[String], nested: &[String]) {
    let expected = if top.is_empty() { nested } else { top };
    let (host, catalog, provider) = start_policy(top, nested, expected, true).await;
    let active = operation(&host, "prepare-policy", "runtimes.prepare", 201).await;
    assert_eq!(active["phase"], "activated", "{active}");
    let path = format!("/v1/runtimes/{REFERENCE_RUNTIME}");
    let (_, prepared) = host.get(0x41, &path).await;
    let prepared = &prepared["item"]["observations"][0]["readiness"];
    assert_eq!(prepared["status"], "ready");

    let verified = operation(&host, "verify-policy", "runtimes.verify", 201).await;
    assert_eq!(verified["phase"], "verified", "{verified}");
    assert_eq!(
        active["active_realization_id"],
        verified["active_realization_id"]
    );
    let (_, view) = host.get(0x41, &path).await;
    let observed = &view["item"]["observations"][0]["readiness"];
    assert_eq!(observed["status"], "ready", "{view}");
    for field in ["configuration_id", "fingerprint"] {
        assert_eq!(prepared[field], observed[field], "{field}");
    }
    assert_ne!(prepared["check_id"], observed["check_id"]);

    let (facts, profile) = controlled_host();
    let host = host
        .reopen(facts, Some(profile), catalog, Some(provider), |_| ())
        .await;
    assert_eq!(
        operation(&host, "prepare-policy", "runtimes.prepare", 200).await,
        active
    );
    assert_eq!(
        operation(&host, "verify-policy", "runtimes.verify", 200).await,
        verified
    );
    let (_, reopened) = host.get(0x41, &path).await;
    let reopened = &reopened["item"]["observations"][0]["readiness"];
    for field in ["configuration_id", "fingerprint", "check_id"] {
        assert_eq!(reopened[field], observed[field], "{field}");
        assert!(!reopened[field].is_null(), "{field}");
    }
}

#[tokio::test]
async fn top_level_runtime_policy_reaches_prepare_and_verify() {
    check_policy(&["fixture.op".into()], &[]).await;
}

#[tokio::test]
async fn top_level_policy_exceeds_windows_command_line_limit() {
    let mut names: Vec<_> = ('a'..='i').map(|ch| ch.to_string().repeat(4096)).collect();
    names.push("étape \"\\\n\u{0} ' gpu".into());
    check_policy(&names, &[]).await;
}

#[tokio::test]
async fn nested_runtime_policy_keeps_prepare_and_verify_behavior() {
    check_policy(&[], &["fixture.op".into()]).await;
}

#[tokio::test]
async fn explicit_verify_probes_effective_policy_when_no_probe_is_declared() {
    let effective = ["fixture.op".into()];
    let (host, _, _) = start_policy(&effective, &[], &effective, false).await;
    let active = operation(&host, "prepare-policy", "runtimes.prepare", 201).await;
    assert_eq!(active["phase"], "activated", "{active}");
    let verified = operation(&host, "verify-policy", "runtimes.verify", 201).await;
    assert_eq!(verified["phase"], "verified", "{verified}");
}

#[tokio::test]
async fn explicit_verify_settles_when_probe_rejects_the_list() {
    let (host, _, _) = start_policy(&["fixture.op".into()], &[], &["other.op".into()], false).await;
    let active = operation(&host, "prepare-policy", "runtimes.prepare", 201).await;
    assert_eq!(active["phase"], "activated", "{active}");
    let verified = operation(&host, "verify-policy", "runtimes.verify", 201).await;
    assert_eq!(verified["phase"], "failed", "{verified}");
    assert_eq!(verified["findings"][0]["code"], "runtime_integrity_failed");
}
