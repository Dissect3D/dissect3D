use super::*;

#[path = "python_module_declaration_tests.rs"]
mod python_module_declaration_tests;

/// Manifest paths that escape the installation root or use ambiguous syntax.
const PROHIBITED_MANIFEST_PATHS: [&str; 8] = [
    "../escape.safetensors",
    "transformer/../../escape.safetensors",
    "/etc/passwd",
    "\\Windows\\System32\\evil.dll",
    "C:\\Windows\\evil.dll",
    "\\\\server\\share\\evil.bin",
    "model.safetensors:hidden_ads",
    "./model.safetensors",
];
const INVALID_BLOB_DIGESTS: [&str; 4] = [
    "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "md5:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "sha256:../evil",
];
type Mutation = Box<dyn Fn(&mut serde_json::Value)>;

const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn json(value: serde_json::Value) -> Value {
    decode_json(&serde_json::to_vec(&value).unwrap()).unwrap()
}

fn realization() -> serde_json::Value {
    serde_json::json!({
        "kind": "wheel_closure",
        "python_spec": {
            "version": "3.11.9", "abi": "cp311",
            "architecture": "x86_64-pc-windows-msvc", "sha256": DIGEST
        },
        "components": [{
            "role": "wheel",
            "name": "torch",
            "provider_id": "pytorch",
            "source_uri": "https://download.pytorch.org/whl/cu124/torch-2.4.1%2Bcu124-cp311-cp311-win_amd64.whl",
            "filename": "torch-2.4.1+cu124-cp311-cp311-win_amd64.whl",
            "version": "2.4.1+cu124",
            "sha256": DIGEST,
            "byte_length": 2_400_000_000_u64,
            "license_id": "bsd-3-clause",
            "provenance": "maintainer-recorded wheel"
        }],
        "accelerator_target": {
            "kind": "nvidia_cuda", "os": "windows", "arch": "x86_64",
            "min_driver_version": "550.54", "cuda_runtime_family": "cu124"
        },
        "declared_cpu_fallbacks": ["aten::_cdist_forward"],
        "verify_probes": [
            {"kind": "python_version", "exact": "3.11.9"},
            {"kind": "import_module", "module": "torch.cuda"},
            {"kind": "load_native_lib", "library": "cudart64_12.dll"},
            {"kind": "adapter_host_handshake"},
            {"kind": "fallback_guard_check"}
        ]
    })
}

#[test]
fn hybrid_requires_a_pinned_interpreter_and_binary_wheels() {
    let mut hybrid = realization();
    hybrid["kind"] = "hybrid".into();
    let mut interpreter = hybrid["components"][0].clone();
    interpreter["role"] = "interpreter_archive".into();
    interpreter["name"] = "python".into();
    interpreter["filename"] = "python.tar.gz".into();
    let mut overlay = interpreter.clone();
    overlay["role"] = "overlay".into();
    overlay["name"] = "maintainer-overlay".into();
    overlay["filename"] = "overlay.zip".into();
    hybrid["components"]
        .as_array_mut()
        .unwrap()
        .extend([interpreter, overlay]);
    assert!(validate_realization(&json(hybrid.clone()), ReleaseStage::Released).is_ok());
    for change in [
        (0, "role", "overlay"),
        (0, "filename", "torch-2.4.1-cp312-cp312-win_amd64.whl"),
        (
            0,
            "filename",
            "torch-2.4.1-cp311-cp311-manylinux_x86_64.whl",
        ),
        (
            1,
            "sha256",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (2, "role", "interpreter_archive"),
        (2, "filename", "patch-1.0-py3-none-any.whl"),
        (2, "role", "arbitrary"),
    ] {
        let mut invalid = hybrid.clone();
        invalid["components"][change.0][change.1] = change.2.into();
        assert!(
            validate_realization(&json(invalid), ReleaseStage::Released).is_err(),
            "{change:?}"
        );
    }
}

fn asset(extra: serde_json::Value) -> Value {
    let mut base = serde_json::json!({
        "id": "weights", "kind": "weights", "source": "https://huggingface.co/org/model",
        "revision": "r1", "sha256": DIGEST, "byte_length": 10, "prerequisites": [],
        "rights_id": "weights-rights"
    });
    for (key, value) in extra.as_object().unwrap() {
        base[key] = value.clone();
    }
    json(base)
}

fn closure_fields() -> serde_json::Value {
    serde_json::json!({
        "provider_id": "huggingface",
        "immutable_revision": COMMIT,
        "access_prerequisite": "token_required",
        "files": [
            {"relative_path": "transformer/diffusion_pytorch_model.safetensors", "sha256": DIGEST, "byte_length": 5},
            {"relative_path": "config.json", "sha256": DIGEST, "byte_length": 5}
        ]
    })
}

#[test]
fn every_prohibited_manifest_path_is_refused_and_ordinary_shards_pass() {
    for raw in PROHIBITED_MANIFEST_PATHS {
        assert!(validate_manifest_relative_path(raw).is_err(), "{raw}");
    }
    for raw in [
        "",
        "a//b",
        "a/",
        "con.txt",
        "dir/NUL",
        "trailing.",
        "trailing ",
        "nul\0byte",
        "line\nbreak",
        "a/./b",
    ] {
        assert!(validate_manifest_relative_path(raw).is_err(), "{raw:?}");
    }
    assert!(validate_manifest_relative_path(&"a".repeat(1025)).is_err());
    for raw in [
        "model.safetensors",
        "transformer/diffusion_pytorch_model-00001-of-00002.safetensors",
        "text_encoder/config.json",
    ] {
        assert!(validate_manifest_relative_path(raw).is_ok(), "{raw}");
    }
}

#[test]
fn a_complete_realization_decodes_with_every_probe_kind() {
    let descriptor = validate_realization(&json(realization()), ReleaseStage::Released).unwrap();
    assert_eq!(descriptor.kind, RealizationKind::WheelClosure);
    assert_eq!(descriptor.verify_probes.len(), 5);
    assert_eq!(
        descriptor.accelerator_target.kind,
        DeclaredAccelerator::NvidiaCuda
    );
    assert_eq!(descriptor.declared_cpu_fallbacks, ["aten::_cdist_forward"]);
}

#[test]
fn wheels_built_for_the_declared_windows_interpreter_are_accepted() {
    // Every tag shape of the representative PartCrafter Windows closure,
    // plus a platform-only wheel and a build number.
    for filename in [
        "torch_cluster-1.6.3+pt25cu124-cp311-cp311-win_amd64.whl",
        "safetensors-0.7.0-cp38-abi3-win_amd64.whl",
        "opencv_python-4.11.0.86-cp37-abi3-win_amd64.whl",
        "einops-0.8.2-py3-none-any.whl",
        "six-1.17.0-py2.py3-none-any.whl",
        "ruff-0.15.22-py3-none-win_amd64.whl",
        "torch-2.4.1-1-cp311-cp311-win_amd64.whl",
    ] {
        let mut value = realization();
        value["components"][0]["filename"] = filename.into();
        assert!(
            validate_realization(&json(value), ReleaseStage::Released).is_ok(),
            "{filename}"
        );
    }
}

#[test]
fn unsafe_or_floating_components_fail_closed() {
    let mutations: Vec<(&str, Mutation)> = vec![
        (
            "sdist",
            Box::new(|r| r["components"][0]["filename"] = "torch-2.4.1.tar.gz".into()),
        ),
        (
            "linux wheel",
            Box::new(|r| {
                r["components"][0]["filename"] =
                    "torch-2.4.1+cu124-cp311-cp311-linux_x86_64.whl".into()
            }),
        ),
        (
            "macos wheel",
            Box::new(|r| {
                r["components"][0]["filename"] =
                    "torch-2.4.1-cp311-none-macosx_11_0_arm64.whl".into()
            }),
        ),
        (
            "arm windows wheel",
            Box::new(|r| {
                r["components"][0]["filename"] = "torch-2.4.1-cp311-cp311-win_arm64.whl".into()
            }),
        ),
        (
            "newer interpreter wheel",
            Box::new(|r| {
                r["components"][0]["filename"] = "torch-2.4.1-cp312-cp312-win_amd64.whl".into()
            }),
        ),
        (
            "newer stable-abi wheel",
            Box::new(|r| {
                r["components"][0]["filename"] = "torch-2.4.1-cp312-abi3-win_amd64.whl".into()
            }),
        ),
        (
            "untagged wheel",
            Box::new(|r| r["components"][0]["filename"] = "torch.whl".into()),
        ),
        (
            "vcs",
            Box::new(|r| {
                r["components"][0]["source_uri"] = "git+https://github.com/x/y@main".into()
            }),
        ),
        (
            "http",
            Box::new(|r| r["components"][0]["source_uri"] = "http://example.com/a.whl".into()),
        ),
        (
            "file",
            Box::new(|r| r["components"][0]["source_uri"] = "file:///tmp/a.whl".into()),
        ),
        (
            "credential",
            Box::new(|r| r["components"][0]["source_uri"] = "https://u:p@example.com/a.whl".into()),
        ),
        (
            "editable",
            Box::new(|r| r["components"][0]["filename"] = "-e.whl".into()),
        ),
        (
            "range",
            Box::new(|r| r["components"][0]["version"] = ">=2.4".into()),
        ),
        (
            "wildcard",
            Box::new(|r| r["components"][0]["version"] = "2.*".into()),
        ),
        (
            "digest",
            Box::new(|r| r["components"][0]["sha256"] = INVALID_BLOB_DIGESTS[0].into()),
        ),
        (
            "empty",
            Box::new(|r| r["components"] = serde_json::json!([])),
        ),
        (
            "unknown probe",
            Box::new(|r| {
                r["verify_probes"][0] = serde_json::json!({"kind": "shell", "command": "rm -rf /"})
            }),
        ),
        (
            "probe extra field",
            Box::new(|r| {
                r["verify_probes"][3] =
                    serde_json::json!({"kind": "adapter_host_handshake", "command": "x"})
            }),
        ),
        (
            "probe version",
            Box::new(|r| r["verify_probes"][0]["exact"] = "3.12.0".into()),
        ),
        (
            "module",
            Box::new(|r| r["verify_probes"][1]["module"] = "os; import x".into()),
        ),
        (
            "library path",
            Box::new(|r| r["verify_probes"][2]["library"] = "../evil.dll".into()),
        ),
        (
            "python range",
            Box::new(|r| r["python_spec"]["version"] = "3.11".into()),
        ),
        ("unknown field", Box::new(|r| r["shell"] = "x".into())),
        ("unknown kind", Box::new(|r| r["kind"] = "conda_env".into())),
        (
            "mps on windows",
            Box::new(|r| r["accelerator_target"]["kind"] = "apple_mps".into()),
        ),
        (
            "cuda on macos",
            Box::new(|r| {
                r["accelerator_target"]["os"] = "macos".into();
                r["accelerator_target"]["arch"] = "aarch64".into();
                r["python_spec"]["architecture"] = "aarch64-apple-darwin".into();
            }),
        ),
        (
            "cpu target",
            Box::new(|r| r["accelerator_target"]["kind"] = "cpu".into()),
        ),
        (
            "linux target",
            Box::new(|r| r["accelerator_target"]["os"] = "linux".into()),
        ),
        (
            "undeclared assessment field",
            Box::new(|r| {
                r["accelerator_target"]["mps_assessment"] =
                    serde_json::json!({"assessment_id": "a", "permits": true})
            }),
        ),
        (
            "abi mismatch",
            Box::new(|r| r["python_spec"]["abi"] = "cp312".into()),
        ),
        (
            "python architecture",
            Box::new(|r| r["python_spec"]["architecture"] = "x86_64-unknown-linux-gnu".into()),
        ),
        (
            "missing abi",
            Box::new(|r| {
                r["python_spec"].as_object_mut().unwrap().remove("abi");
            }),
        ),
        (
            "fallback name",
            Box::new(|r| r["declared_cpu_fallbacks"][0] = "".into()),
        ),
        (
            "query token",
            Box::new(|r| {
                r["components"][0]["source_uri"] = "https://example.com/a.whl?token=x".into()
            }),
        ),
        (
            "driver letters",
            Box::new(|r| r["accelerator_target"]["min_driver_version"] = "latest".into()),
        ),
        (
            "duplicate component",
            Box::new(|r| {
                let first = r["components"][0].clone();
                r["components"].as_array_mut().unwrap().push(first);
            }),
        ),
    ];
    for (label, mutate) in mutations {
        let mut value = realization();
        mutate(&mut value);
        assert!(
            validate_realization(&json(value), ReleaseStage::Released).is_err(),
            "{label}"
        );
    }
}

#[test]
fn a_curated_bundle_accepts_archives_only() {
    let mut value = realization();
    value["kind"] = "curated_bundle".into();
    value["components"][0]["filename"] = "partcrafter-runtime-win64.tar.zst".into();
    assert!(validate_realization(&json(value.clone()), ReleaseStage::Released).is_ok());
    value["components"][0]["filename"] = "torch.whl".into();
    assert!(validate_realization(&json(value), ReleaseStage::Released).is_err());
}

#[test]
fn an_asset_without_closure_keys_keeps_its_earlier_meaning() {
    assert_eq!(
        validate_asset_closure(&asset(serde_json::json!({})), "mit", ReleaseStage::Released)
            .unwrap(),
        None
    );
}

#[test]
fn a_released_closure_pins_revision_and_every_file_digest() {
    let closure = validate_asset_closure(&asset(closure_fields()), "mit", ReleaseStage::Released)
        .unwrap()
        .unwrap();
    assert_eq!(closure.provider_id, "huggingface");
    assert_eq!(
        closure.access_prerequisite,
        AccessPrerequisite::TokenRequired
    );
    assert_eq!(closure.files.len(), 2);
    assert_eq!(closure.immutable_revision.as_deref(), Some(COMMIT));

    let mut missing_revision = closure_fields();
    missing_revision
        .as_object_mut()
        .unwrap()
        .remove("immutable_revision");
    let mut mutable = missing_revision.clone();
    mutable["mutable_ref"] = "main".into();
    let mut null_digest = closure_fields();
    null_digest["files"][0]["sha256"] = serde_json::Value::Null;
    let mut both = closure_fields();
    both["mutable_ref"] = "main".into();
    for (label, fields) in [
        ("no revision", missing_revision),
        ("mutable on released", mutable),
        ("missing digest", null_digest),
        ("both pins", both),
    ] {
        assert!(
            validate_asset_closure(&asset(fields), "mit", ReleaseStage::Released).is_err(),
            "{label}"
        );
    }
}

#[test]
fn a_development_closure_may_resolve_a_mutable_ref_once() {
    let mut fields = closure_fields();
    fields.as_object_mut().unwrap().remove("immutable_revision");
    fields["mutable_ref"] = "main".into();
    fields["files"][0]["sha256"] = serde_json::Value::Null;
    let closure = validate_asset_closure(&asset(fields), "mit", ReleaseStage::Development)
        .unwrap()
        .unwrap();
    assert_eq!(closure.mutable_ref.as_deref(), Some("main"));
    assert_eq!(closure.files[0].sha256, None);
}

#[test]
fn closure_paths_digests_and_identities_fail_closed() {
    for raw in PROHIBITED_MANIFEST_PATHS {
        let mut fields = closure_fields();
        fields["files"][0]["relative_path"] = raw.into();
        assert!(
            validate_asset_closure(&asset(fields), "mit", ReleaseStage::Released).is_err(),
            "{raw}"
        );
    }
    for raw in INVALID_BLOB_DIGESTS {
        let mut fields = closure_fields();
        fields["files"][0]["sha256"] = raw.into();
        assert!(
            validate_asset_closure(&asset(fields), "mit", ReleaseStage::Released).is_err(),
            "{raw}"
        );
    }
    let mutations: Vec<(&str, Mutation)> = vec![
        (
            "case duplicate",
            Box::new(|f| {
                f["files"][1]["relative_path"] =
                    "Transformer/diffusion_pytorch_model.safetensors".into()
            }),
        ),
        ("no files", Box::new(|f| f["files"] = serde_json::json!([]))),
        (
            "file extra key",
            Box::new(|f| f["files"][0]["url"] = "https://x".into()),
        ),
        (
            "provider charset",
            Box::new(|f| f["provider_id"] = "Hugging Face".into()),
        ),
        (
            "prerequisite",
            Box::new(|f| f["access_prerequisite"] = "password".into()),
        ),
        (
            "prerequisite object",
            Box::new(|f| f["access_prerequisite"] = serde_json::json!({"kind": "token_required"})),
        ),
        (
            "short revision",
            Box::new(|f| f["immutable_revision"] = "0123abc".into()),
        ),
        (
            "unicode path",
            Box::new(|f| f["files"][0]["relative_path"] = "mod\u{e9}le.bin".into()),
        ),
        (
            "windows reserved",
            Box::new(|f| f["files"][0]["relative_path"] = "model?.bin".into()),
        ),
        (
            "legacy path key",
            Box::new(|f| {
                f["files"][0] =
                    serde_json::json!({"path": "a.bin", "sha256": DIGEST, "byte_length": 1})
            }),
        ),
        (
            "missing provider",
            Box::new(|f| {
                f.as_object_mut().unwrap().remove("provider_id");
            }),
        ),
    ];
    for (label, mutate) in mutations {
        let mut fields = closure_fields();
        mutate(&mut fields);
        assert!(
            validate_asset_closure(&asset(fields), "mit", ReleaseStage::Released).is_err(),
            "{label}"
        );
    }
}

#[test]
fn release_stage_defaults_to_released_and_is_closed() {
    assert_eq!(
        release_stage(&json(serde_json::json!({}))).unwrap(),
        ReleaseStage::Released
    );
    assert_eq!(
        release_stage(&json(serde_json::json!({"release_stage": "development"}))).unwrap(),
        ReleaseStage::Development
    );
    assert!(release_stage(&json(serde_json::json!({"release_stage": "beta"}))).is_err());
}

#[test]
fn development_refs_cannot_traverse() {
    for reference in [
        "../../other/resolve/main",
        "a//b",
        "/main",
        "main/",
        "a/./b",
    ] {
        let mut fields = closure_fields();
        fields.as_object_mut().unwrap().remove("immutable_revision");
        fields["mutable_ref"] = reference.into();
        assert!(
            validate_asset_closure(&asset(fields), "mit", ReleaseStage::Development).is_err(),
            "{reference}"
        );
    }
}

#[test]
fn closures_need_a_license_and_a_source() {
    assert!(validate_asset_closure(&asset(closure_fields()), "", ReleaseStage::Released).is_err());
    let mut fields = closure_fields();
    fields["source"] = "".into();
    assert!(validate_asset_closure(&asset(fields), "mit", ReleaseStage::Released).is_err());
}

fn closure_with(provider: &str, access: &str, paths: &[&str]) -> AssetClosure {
    let mut fields = closure_fields();
    fields["provider_id"] = provider.into();
    fields["access_prerequisite"] = access.into();
    fields["files"] = paths
        .iter()
        .map(|path| serde_json::json!({"relative_path": path, "sha256": DIGEST, "byte_length": 1}))
        .collect();
    validate_asset_closure(&asset(fields), "mit", ReleaseStage::Released)
        .unwrap()
        .unwrap()
}

#[test]
fn support_closures_are_complete_disjoint_and_single_provider() {
    let a = closure_with("huggingface", "token_required", &["a/model.bin"]);
    let b = closure_with("huggingface", "token_required", &["b/model.bin"]);
    let open = closure_with("mirror", "none", &["c.bin"]);
    assert!(validate_support_closures(3, &[a.clone(), b.clone(), open.clone()]).is_ok());
    assert!(validate_support_closures(2, &[]).is_ok());
    // One asset of two left unclosed.
    assert!(validate_support_closures(2, std::slice::from_ref(&a)).is_err());
    // The same path, case-folded, in two assets.
    let upper = closure_with("mirror", "none", &["A/MODEL.bin"]);
    assert!(validate_support_closures(2, &[a.clone(), upper]).is_err());
    // A file and a folder with one name.
    let folder = closure_with("mirror", "none", &["a"]);
    assert!(validate_support_closures(2, &[a.clone(), folder]).is_err());
    // Two token-gated providers cannot share one request credential.
    let other = closure_with("civitai", "token_required", &["d.bin"]);
    assert!(validate_support_closures(2, &[a, other]).is_err());
}
