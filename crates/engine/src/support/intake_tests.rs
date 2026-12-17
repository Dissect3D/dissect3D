use super::{CATALOG_PIN_BYTES_MAX, CATALOG_PIN_FILE, load_deployment_catalog};
use crate::support::{Catalog, CatalogError, ControlledPackage, DiscoveryLimits, digest};
use serde_json::{Value, json};
use std::{fs, path::Path};
use tempfile::TempDir;

const SUPPORT: &str = "example.curated-model@1.0";
const RUNTIME: &str = "example.curated-runtime@1.0";
const CATALOG_DIR: &str = "releases/catalog";
const EXAMPLE_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const MAX_SEQUENCE: u64 = (1 << 53) - 1;

fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(value).unwrap();
    bytes.push(b'\n');
    bytes
}

struct Bundle {
    index: Value,
    documents: Vec<Vec<u8>>,
}

impl Bundle {
    fn new(support_test_only: bool, runtime_test_only: bool) -> Self {
        let mut bundle = Self {
            index: json!({
                "schema_version": "1.0", "required_features": [], "documents": [],
                "aliases": [{"kind": "model", "name": "current", "target": SUPPORT}],
            }),
            documents: Vec::new(),
        };
        for (reference, bytes) in [
            (
                "test.mesh@1.0",
                include_bytes!("../../tests/fixtures/support-discovery/schema-0.json").as_slice(),
            ),
            (
                "test.parameters@1.0",
                include_bytes!("../../tests/fixtures/support-discovery/schema-3.json").as_slice(),
            ),
            (
                "test.output@1.0",
                include_bytes!("../../tests/fixtures/support-discovery/schema-4.json").as_slice(),
            ),
        ] {
            bundle.add("schema", reference, bytes.to_vec());
        }
        let source = "https://example.invalid/curated";
        let rights = |component| {
            json!({
                "id": "mit", "component_ids": [component], "license": "MIT", "source": source,
                "notices": [], "access_prerequisites": [], "distribution": "allowed", "unresolved": [],
            })
        };
        let mut runtime: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/support-discovery/runtime-6.json"
        ))
        .unwrap();
        runtime["runtime_ref"] = json!(RUNTIME);
        runtime["description"] = json!("Unprepared managed runtime");
        runtime["test_only"] = json!(runtime_test_only);
        runtime["execution_kind"] = json!("managed_python");
        runtime["interpreter"] = json!({"version": "3.11.13", "sha256": EXAMPLE_SHA});
        runtime["dependencies"] = json!([{
            "id": "adapter-host", "version": "1.0", "build": "fixture", "source": source,
            "sha256": EXAMPLE_SHA, "rights_id": "mit",
        }]);
        runtime["rights"] = json!([rights("adapter-host")]);
        bundle.add("runtime", RUNTIME, encode(&runtime));

        let mut support: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/support-discovery/support-7.json"
        ))
        .unwrap();
        support["support_ref"] = json!(SUPPORT);
        support["description"] = json!("Unprepared curated model");
        support["test_only"] = json!(support_test_only);
        support["code"]["upstream_repository"] = json!(source);
        support["code"]["executed_repository"] = json!(source);
        support["assets"] = json!([{
            "id": "weights", "kind": "weights", "source": source, "revision": "fixture",
            "sha256": EXAMPLE_SHA, "byte_length": 1, "prerequisites": [], "rights_id": "mit",
        }]);
        support["rights"] = json!([rights("weights")]);
        support["runtime_refs"] = json!([RUNTIME]);
        support["default_runtime_ref"] = json!(RUNTIME);
        support["variants"][0]["runtime_refs"] = json!([RUNTIME]);
        bundle.add("support", SUPPORT, encode(&support));
        bundle
    }

    fn add(&mut self, kind: &str, reference: &str, bytes: Vec<u8>) {
        self.index["documents"].as_array_mut().unwrap().push(json!({
            "kind": kind, "ref": reference, "sha256": digest(&bytes), "byte_length": bytes.len(),
        }));
        self.documents.push(bytes);
    }

    fn deploy(&self, dir: &Path) -> Value {
        let catalog_dir = dir.join(CATALOG_DIR);
        let blobs = catalog_dir.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();
        let index = encode(&self.index);
        fs::write(catalog_dir.join("index.json"), &index).unwrap();
        for bytes in &self.documents {
            fs::write(blobs.join(digest(bytes)), bytes).unwrap();
        }
        let pin = json!({
            "schema_version": "1.0", "required_features": [], "catalog_dir": CATALOG_DIR,
            "index": {"sha256": digest(&index), "byte_length": index.len()},
        });
        write_pin(dir, &pin);
        pin
    }
}

fn write_pin(dir: &Path, pin: &Value) {
    fs::write(dir.join(CATALOG_PIN_FILE), encode(pin)).unwrap();
}

fn read_catalog(dir: &Path) -> Result<Catalog, CatalogError> {
    load_deployment_catalog(dir, DiscoveryLimits::default())
}

#[test]
fn absent_pin_keeps_empty_catalog_even_when_bundle_files_exist() {
    let dir = TempDir::new().unwrap();
    Bundle::new(false, false).deploy(dir.path());
    fs::remove_file(dir.path().join(CATALOG_PIN_FILE)).unwrap();
    let catalog = read_catalog(dir.path()).unwrap();
    assert_eq!(catalog.revision, Catalog::empty().revision);
    assert!(catalog.models.is_empty());
    assert!(catalog.runtimes.is_empty());
    assert!(catalog.tasks.is_empty());
}

#[test]
fn pinned_bundle_uses_original_document_bytes_for_exact_identities() {
    let dir = TempDir::new().unwrap();
    let bundle = Bundle::new(false, false);
    let mut pin = bundle.deploy(dir.path());
    pin["sequence"] = json!(1);
    pin["feed_provenance"] = Value::Null;
    pin["signature"] = Value::Null;
    write_pin(dir.path(), &pin);
    // Unreferenced deployment files have no effect on the selected snapshot.
    fs::write(
        dir.path().join(CATALOG_DIR).join("unrelated.json"),
        b"not json",
    )
    .unwrap();
    let catalog = read_catalog(dir.path()).unwrap();
    let runtime_sha = digest(&bundle.documents[3]);
    let support_sha = digest(&bundle.documents[4]);
    let model = catalog.model("current").unwrap();
    assert_eq!(
        model.id,
        format!(
            "mdl_{}",
            digest(format!("support\n{SUPPORT}\n{support_sha}\n").as_bytes())
        )
    );
    assert_eq!(
        catalog.runtime(RUNTIME).unwrap().id,
        format!(
            "rtp_{}",
            digest(format!("runtime\n{RUNTIME}\n{runtime_sha}\n").as_bytes())
        )
    );
    let task = &model.tasks[0];
    assert_eq!(
        task.id,
        format!(
            "tsk_{}",
            digest(
                format!(
                    "task\n{}@{}\n{SUPPORT}\n{support_sha}\n",
                    task.task.id(),
                    task.task.version()
                )
                .as_bytes()
            )
        )
    );
    let mut rows: Vec<_> = bundle.index["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            format!(
                "D\t{}\t{}\t{}\n",
                entry["kind"].as_str().unwrap(),
                entry["ref"].as_str().unwrap(),
                entry["sha256"].as_str().unwrap()
            )
        })
        .collect();
    rows.sort();
    let revision = digest(
        format!(
            "dissect3d-catalog-v1\n{}A\tmodel\tcurrent\t{SUPPORT}\n",
            rows.concat()
        )
        .as_bytes(),
    );
    assert_eq!(catalog.revision, revision);
    assert_eq!(read_catalog(dir.path()).unwrap().revision, revision);
}

#[test]
fn optional_pin_fields_accept_omission_null_and_safe_unsigned_sequences() {
    let dir = TempDir::new().unwrap();
    let mut pin = Bundle::new(false, false).deploy(dir.path());
    assert!(read_catalog(dir.path()).is_ok());
    for sequence in [Value::Null, json!(0), json!(MAX_SEQUENCE)] {
        pin["sequence"] = sequence;
        pin["feed_provenance"] = Value::Null;
        pin["signature"] = Value::Null;
        write_pin(dir.path(), &pin);
        assert!(read_catalog(dir.path()).is_ok());
    }
}

#[test]
fn pin_rejects_unrecognized_fields_features_and_invalid_optional_values() {
    let dir = TempDir::new().unwrap();
    let pin = Bundle::new(false, false).deploy(dir.path());
    for (key, value) in [
        ("unknown", Value::Null),
        ("required_features", json!(["future"])),
        ("schema_version", json!("2.0")),
        ("sequence", json!(MAX_SEQUENCE + 1)),
        ("sequence", json!(-1)),
        ("sequence", json!(1.0)),
        ("feed_provenance", json!({})),
        ("signature", json!({})),
    ] {
        let mut invalid = pin.clone();
        invalid[key] = value;
        write_pin(dir.path(), &invalid);
        assert_eq!(
            read_catalog(dir.path()).unwrap_err(),
            CatalogError::InvalidPackage,
            "{key}"
        );
    }
    let mut duplicate = serde_json::to_string(&pin).unwrap();
    duplicate.insert_str(1, "\"sequence\":null,\"sequence\":null,");
    fs::write(dir.path().join(CATALOG_PIN_FILE), duplicate).unwrap();
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::InvalidPackage
    );
}

#[test]
fn pin_read_cap_accepts_exact_limit_and_refuses_one_extra_byte() {
    let dir = TempDir::new().unwrap();
    let pin = Bundle::new(false, false).deploy(dir.path());
    let mut bytes = encode(&pin);
    bytes.resize(CATALOG_PIN_BYTES_MAX, b' ');
    fs::write(dir.path().join(CATALOG_PIN_FILE), &bytes).unwrap();
    assert!(read_catalog(dir.path()).is_ok());
    bytes.push(b' ');
    fs::write(dir.path().join(CATALOG_PIN_FILE), bytes).unwrap();
    assert!(read_catalog(dir.path()).is_err());
}

#[test]
fn escapes_in_catalog_directory_fail_closed() {
    let dir = TempDir::new().unwrap();
    let mut pin = Bundle::new(false, false).deploy(dir.path());
    for path in [
        "../escape",
        "/absolute",
        "C:/absolute",
        "releases/catalog:ads",
        "//host/share",
    ] {
        pin["catalog_dir"] = json!(path);
        write_pin(dir.path(), &pin);
        assert_eq!(
            read_catalog(dir.path()).unwrap_err(),
            CatalogError::InvalidPackage,
            "{path}"
        );
    }
}

#[test]
fn selected_catalog_requires_exact_present_index() {
    let dir = TempDir::new().unwrap();
    let pin = Bundle::new(false, false).deploy(dir.path());
    for (key, value) in [
        ("sha256", json!(EXAMPLE_SHA)),
        ("sha256", json!("F".repeat(64))),
        ("sha256", json!("a".repeat(63))),
        (
            "byte_length",
            json!(pin["index"]["byte_length"].as_u64().unwrap() + 1),
        ),
        (
            "byte_length",
            json!(pin["index"]["byte_length"].as_u64().unwrap() - 1),
        ),
        ("unknown", json!(false)),
    ] {
        let mut invalid = pin.clone();
        invalid["index"][key] = value;
        write_pin(dir.path(), &invalid);
        assert_eq!(
            read_catalog(dir.path()).unwrap_err(),
            CatalogError::InvalidPackage,
            "{key}"
        );
    }
    write_pin(dir.path(), &pin);
    fs::remove_file(dir.path().join(CATALOG_DIR).join("index.json")).unwrap();
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::InvalidPackage
    );
}

#[test]
fn selected_catalog_requires_exact_present_blob() {
    let dir = TempDir::new().unwrap();
    let bundle = Bundle::new(false, false);
    bundle.deploy(dir.path());
    let original = &bundle.documents[0];
    let path = dir
        .path()
        .join(CATALOG_DIR)
        .join("blobs/sha256")
        .join(digest(original));
    let mut tampered = original.clone();
    tampered[0] = b' ';
    fs::write(&path, tampered).unwrap();
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::InvalidPackage
    );
    fs::write(&path, &original[..original.len() - 1]).unwrap();
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::InvalidPackage
    );
    fs::remove_file(path).unwrap();
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::InvalidPackage
    );
}

#[test]
fn rejects_duplicate_and_conflicting_index_identities() {
    let dir = TempDir::new().unwrap();
    let mut bundle = Bundle::new(false, false);
    let support = bundle.documents[4].clone();
    bundle.add("support", SUPPORT, support.clone());
    bundle.deploy(dir.path());
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::ConflictingIdentity
    );
    let mut changed: Value = serde_json::from_slice(&support).unwrap();
    changed["description"] = json!("Conflicting declaration");
    bundle.index["documents"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    bundle.documents.pop().unwrap();
    bundle.add("support", SUPPORT, encode(&changed));
    bundle.deploy(dir.path());
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::ConflictingIdentity
    );
}

#[test]
fn preflights_aggregate_byte_budget_before_opening_blobs() {
    let dir = TempDir::new().unwrap();
    let bundle = Bundle::new(false, false);
    bundle.deploy(dir.path());
    let byte_length =
        encode(&bundle.index).len() + bundle.documents.iter().map(Vec::len).sum::<usize>();
    let mut limits = DiscoveryLimits {
        catalog_bytes_max: byte_length,
        ..DiscoveryLimits::default()
    };
    assert!(load_deployment_catalog(dir.path(), limits).is_ok());
    fs::remove_dir_all(dir.path().join(CATALOG_DIR).join("blobs")).unwrap();
    limits.catalog_bytes_max -= 1;
    assert_eq!(
        load_deployment_catalog(dir.path(), limits).unwrap_err(),
        CatalogError::LimitExceeded
    );

    let mut bundle = bundle;
    bundle.index["documents"][0]["byte_length"] =
        json!(DiscoveryLimits::default().catalog_bytes_max);
    bundle.deploy(dir.path());
    assert_eq!(
        read_catalog(dir.path()).unwrap_err(),
        CatalogError::LimitExceeded
    );
}

#[test]
fn rejects_test_only_models_and_runtimes_that_the_controlled_loader_accepts() {
    let dir = TempDir::new().unwrap();
    for (test_model, test_runtime) in [(true, false), (false, true)] {
        let bundle = Bundle::new(test_model, test_runtime);
        bundle.deploy(dir.path());
        // Prove the files are otherwise valid and exercise the deployment policy.
        let package = ControlledPackage {
            index_bytes: encode(&bundle.index),
            document_bytes: bundle.documents,
        };
        let controlled =
            Catalog::load_controlled_packages(vec![package], DiscoveryLimits::default()).unwrap();
        assert_eq!(controlled.model(SUPPORT).unwrap().test_only, test_model);
        assert_eq!(controlled.runtime(RUNTIME).unwrap().test_only, test_runtime);
        assert_eq!(
            read_catalog(dir.path()).unwrap_err(),
            CatalogError::InvalidPackage
        );
    }
}

#[test]
fn selected_catalog_checks_the_entire_receipt_closure_before_returning() {
    // Exercise evidence intake through the pinned deployment loader used at startup.
    let directory = tempfile::tempdir().unwrap();
    for (test_only, version, accepted) in [
        (false, "1.0", true),
        (false, "99.0", false),
        (true, "1.0", false),
    ] {
        let target = directory.path().join(format!("{test_only}-{version}"));
        let mut bundle = Bundle::new(test_only, false);
        let mut receipt: Value = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/evidence_attachment_v1.json"
        ))
        .unwrap();
        for (kind, reference) in [("support", SUPPORT), ("runtime", RUNTIME)] {
            let document = bundle.index["documents"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["kind"] == kind && entry["ref"] == reference)
                .unwrap();
            receipt[format!("{kind}_ref")] = json!(reference);
            receipt[format!("{kind}_doc_sha256")] = document["sha256"].clone();
        }
        receipt["asset_digests"] = json!([EXAMPLE_SHA]);
        receipt["runtime_component_digests"] = json!([EXAMPLE_SHA]);
        receipt["host_scope"] = json!({
            "accelerator_kind": "apple_mps", "arch": "aarch64", "os": "macos",
            "os_build": "24G830", "soc_model": "Apple M1"
        });
        receipt["receipt_version"] = json!(version);
        bundle.add("evidence_attachment", "receipt@1.0", encode(&receipt));
        bundle.deploy(&target);
        let catalog = load_deployment_catalog(&target, DiscoveryLimits::default());
        if accepted {
            assert_eq!(catalog.unwrap().evidence_attachments().len(), 1);
        } else {
            assert!(matches!(catalog, Err(CatalogError::InvalidPackage)));
        }
    }
}
