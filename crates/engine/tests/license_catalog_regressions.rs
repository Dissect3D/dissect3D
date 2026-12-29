//! License markers must be unambiguous in each catalog declaration.
#![expect(clippy::expect_used, reason = "fixtures must be present")]

use dissect3d_engine::check_controlled_packages;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

fn package(kind: &str, notices: &[&str], split: bool) -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/support-discovery");
    let mut index: Value =
        serde_json::from_slice(&std::fs::read(root.join("index.json")).expect("index"))
            .expect("json");
    let mut documents = Vec::new();
    for (position, entry) in index["documents"]
        .as_array_mut()
        .expect("documents")
        .iter_mut()
        .enumerate()
    {
        let entry_kind = entry["kind"].as_str().expect("kind");
        let mut bytes =
            std::fs::read(root.join(format!("{entry_kind}-{position}.json"))).expect("fixture");
        if (kind == "runtime" && position == 6) || (kind == "support" && position == 7) {
            let mut doc: Value = serde_json::from_slice(&bytes).expect("document");
            let right = |id: &str, values: &[&str]| json!({"id": id, "component_ids": [], "license": "test", "notices": [], "source": "https://example.org/terms", "access_prerequisites": values, "distribution": "unknown", "unresolved": []});
            doc["rights"] = if split {
                json!([
                    right("first", &notices[..1]),
                    right("second", &notices[1..])
                ])
            } else {
                json!([right("first", notices)])
            };
            bytes = serde_json::to_vec(&doc).expect("serialize");
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            entry["sha256"] = json!(digest);
            entry["byte_length"] = json!(bytes.len());
        }
        documents.push(bytes);
    }
    vec![(serde_json::to_vec(&index).expect("index"), documents)]
}

#[test]
fn catalog_refuses_multiple_notices_in_both_declaration_types() {
    for kind in ["runtime", "support"] {
        for split in [false, true] {
            for second in ["Accept license: A v1", "Accept license: B v1"] {
                assert!(
                    check_controlled_packages(package(
                        kind,
                        &["Accept license: A v1", second],
                        split
                    ))
                    .is_err(),
                    "{kind} split={split}"
                );
            }
        }
        assert!(
            check_controlled_packages(package(
                kind,
                &["Accept license: A v1", "Other prerequisite"],
                false
            ))
            .is_ok(),
            "{kind} single notice"
        );
        assert!(
            check_controlled_packages(package(kind, &["Other prerequisite"], false)).is_ok(),
            "{kind} legacy notice"
        );
    }
}
