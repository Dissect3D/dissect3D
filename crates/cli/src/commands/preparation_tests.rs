use super::*;
use clap::CommandFactory;
use dissect3d_platform::{OwnedRoot, RelativePath, RootPurpose};

const CANARY: &str = "d3d_canary_cli_unit_42";

fn help(path: &[&str]) -> String {
    let mut command = crate::args::Cli::command();
    let mut current = &mut command;
    for name in path {
        current = current
            .find_subcommand_mut(name)
            .unwrap_or_else(|| panic!("subcommand {name}"));
    }
    current.render_long_help().to_string()
}

#[test]
fn operations_help_never_offers_to_stop_an_operation() {
    for path in [
        &["operations"][..],
        &["operations", "list"],
        &["operations", "show"],
        &["operations", "watch"],
    ] {
        let text = help(path).to_lowercase();
        assert!(!text.contains("cancel"), "{path:?}: {text}");
    }
}

#[test]
fn prepare_help_offers_consent_and_protected_credentials_but_no_secret_argument() {
    for path in [&["models", "prepare"][..], &["runtimes", "prepare"]] {
        let text = help(path);
        assert!(text.contains("--allow-evaluation"), "{path:?}");
        assert!(text.contains("--acquisition-credentials-file"), "{path:?}");
        assert!(text.contains("--acquisition-credentials-stdin"), "{path:?}");
        assert!(!text.contains("--token"), "{path:?}");
    }
    for path in [&["models", "verify"][..], &["runtimes", "verify"]] {
        let text = help(path);
        assert!(text.contains("--allow-evaluation"), "{path:?}");
        assert!(!text.contains("--acquisition-credentials"), "{path:?}");
    }
}

#[test]
fn a_secret_is_one_nonempty_line() {
    let read = |contents: &[u8]| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("private/cred");
        let root = OwnedRoot::create_private(path.parent().unwrap(), RootPurpose::ClientConfig);
        root.unwrap()
            .write_atomic(&RelativePath::parse("cred").unwrap(), contents)
            .unwrap();
        read_acquisition_secret(&AcquisitionCredentialArgs {
            acquisition_credentials_file: Some(path),
            acquisition_credentials_stdin: false,
        })
    };
    for ok in [
        CANARY.to_string(),
        format!("{CANARY}\n"),
        format!("{CANARY}\r\n"),
    ] {
        let secret = read(ok.as_bytes()).ok().flatten().unwrap();
        assert_eq!(secret.expose_secret(), CANARY);
        assert!(!format!("{secret:?}").contains(CANARY));
    }
    for bad in [&b""[..], b"\n", b"two\nlines", b"tab\there", b"\xff\xfe"] {
        let error = read(bad).err().unwrap();
        assert_eq!((error.category, error.exit_code), ("invalid_input", 2));
        assert!(!error.message.contains(CANARY));
    }
}

#[cfg(unix)]
#[test]
fn missing_or_unsafe_credential_files_exit_6_without_echoing_contents() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let readable = dir.path().join("readable");
    std::fs::write(&readable, CANARY).unwrap();
    std::fs::set_permissions(&readable, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&readable, &link).unwrap();
    for path in [dir.path().join("absent"), readable, link] {
        let error = read_acquisition_secret(&AcquisitionCredentialArgs {
            acquisition_credentials_file: Some(path.clone()),
            acquisition_credentials_stdin: false,
        })
        .err()
        .unwrap();
        assert_eq!(error.exit_code, 6, "{path:?}");
        assert!(error.category.starts_with("acquisition_credentials_"));
        let rendered = format!("{} {}", error.category, error.message);
        assert!(!rendered.contains(CANARY));
        assert!(!rendered.contains(&path.display().to_string()));
    }
}

#[test]
fn the_provider_is_the_single_declared_token_provider() {
    // The accepted CR-CAT-04 asset shape: provider beside a string prerequisite.
    let declaration = serde_json::json!({
        "assets": [
            {"id": "a", "provider_id": "hf", "access_prerequisite": "token_required"},
            {"id": "b", "provider_id": "gh", "access_prerequisite": "none"},
            {"id": "c", "provider_id": "hf", "access_prerequisite": "token_required"},
            {"id": "d", "access_prerequisite": {"kind": "token_required", "provider_id": "obj"}}
        ]
    });
    assert_eq!(declared_token_providers(&declaration), ["hf"]);
    assert_eq!(single_provider(vec!["hf".into()]).ok().unwrap(), "hf");
    let none = single_provider(Vec::new()).err().unwrap();
    assert_eq!(none.exit_code, 2);
    let many = single_provider(vec!["hf".into(), "gh".into()])
        .err()
        .unwrap();
    assert_eq!(many.exit_code, 2);
}

#[test]
fn engine_rejections_map_to_the_plan_exit_codes() {
    use ErrorCode as C;
    for (code, exit) in [
        (C::EvaluationConsentRequired, 6),
        (C::NotPrepared, 6),
        (C::AcquisitionPrerequisiteMissing, 6),
        (C::IncompatibleProfile, 5),
        (C::OperationUnavailable, 5),
        (C::IncompatibleContract, 5),
        (C::Forbidden, 4),
        (C::Unauthorized, 4),
        (C::AlreadyPrepared, 19),
        (C::IdempotencyConflict, 19),
        (C::OperationCursorExpired, 19),
        (C::NotFound, 19),
        (C::AmbiguousSelection, 19),
        (C::CapacityExceeded, 7),
        (C::InvalidInput, 2),
        (C::EngineStopping, 3),
    ] {
        assert_eq!(
            preparation_error(ClientError::Rejected(code)).exit_code,
            exit,
            "{code:?}"
        );
    }
    assert_eq!(preparation_error(ClientError::Transport).exit_code, 3);
    assert_eq!(preparation_error(ClientError::Incompatible).exit_code, 5);
}

#[test]
fn deferred_lifecycle_commands_are_unavailable() {
    let error = deferred_lifecycle();
    assert_eq!(
        (error.category, error.exit_code),
        ("operation_unavailable", 5)
    );
}

#[test]
fn generated_keys_are_valid_and_distinct() {
    let one = new_key().ok().unwrap();
    let two = new_key().ok().unwrap();
    assert_ne!(one.as_str(), two.as_str());
    assert!(one.as_str().starts_with("prep-"));
}
