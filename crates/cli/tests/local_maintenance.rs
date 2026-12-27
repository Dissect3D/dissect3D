//! Exercise local maintenance through the shipped command pair.
use dissect3d_platform::{AuthorityLease, OwnedRoot, RootPurpose};
use serde_json::Value;
use std::process::Command;

#[test]
fn local_policy_preview_apply_and_exclusion_use_the_selected_root() {
    let temporary = tempfile::tempdir().unwrap();
    let config = temporary.path().join("settings.json");
    let root =
        OwnedRoot::create_private(&temporary.path().join("selected"), RootPurpose::EngineData)
            .unwrap();
    let run = |args: &[&str], expected: i32| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_dissect3d"))
            .env("DISSECT3D_CONFIG_FILE", &config)
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(expected), "{args:?} {envelope}");
        envelope
    };
    run(
        &[
            "config",
            "set",
            "connection.data_root",
            root.path().to_str().unwrap(),
        ],
        0,
    );
    let read = || run(&["storage", "retention"], 0)["data"]["current_days"].clone();
    assert_eq!(read(), 30);
    let preview = run(&["storage", "retention", "--keep"], 0);
    assert_eq!(preview["data"]["preview"]["eligible_bytes"], 0);
    assert_eq!(read(), 30);
    run(&["storage", "retention", "--keep", "--yes"], 0);
    assert_eq!(read(), "keep");
    let lease = AuthorityLease::acquire(&root).unwrap();
    run(&["storage", "retention", "--days", "7", "--yes"], 5);
    for group in ["models", "runtimes"] {
        run(&[group, "remove", "x", "--anything"], 2);
        run(&[group, "remove", "x", "--yes"], 5);
    }
    drop(lease);
    assert_eq!(read(), "keep");
    run(&["storage", "retention", "--days", "7", "--yes"], 0);
    assert_eq!(read(), 7);
    run(&["storage", "retention", "--yes"], 2);
    run(&["storage", "retention", "--days", "0", "--yes"], 2);
    assert_eq!(read(), 7);
}
