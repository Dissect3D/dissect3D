use super::*;

fn hybrid_module() -> serde_json::Value {
    let mut hybrid = realization();
    hybrid["kind"] = "hybrid".into();
    let mut interpreter = hybrid["components"][0].clone();
    interpreter["role"] = "interpreter_archive".into();
    interpreter["name"] = "python".into();
    interpreter["filename"] = "python.tar.gz".into();
    let module = serde_json::json!({
        "role": "python_module", "name": "example.models.block", "filename": "block.py",
        "provider_id": "publisher", "source_uri": "https://example.invalid/commit/src/block.py",
        "version": "1.0", "sha256": DIGEST, "byte_length": 1024 * 1024,
        "license_id": "example", "provenance": "pinned publisher source"
    });
    hybrid["components"]
        .as_array_mut()
        .unwrap()
        .extend([interpreter, module]);
    hybrid
}

#[test]
fn python_module_accepts_only_bounded_qualified_source_for_hybrid() {
    let hybrid = hybrid_module();
    assert!(validate_realization(&json(hybrid.clone()), ReleaseStage::Released).is_ok());

    for (field, invalid) in [
        ("name", "block".into()),
        ("name", "example..block".into()),
        ("name", "example.bad-name.block".into()),
        ("name", "example.con.block".into()),
        ("name", "example.9models.block".into()),
        ("name", "example.models.BLOCK".into()),
        ("filename", "block.pth".into()),
        ("filename", "subdir/block.py".into()),
        ("byte_length", 0.into()),
        ("byte_length", (1024 * 1024 + 1).into()),
        ("source_uri", "http://example.invalid/block.py".into()),
        (
            "source_uri",
            "https://example.invalid/block.py?token=secret".into(),
        ),
    ] {
        let mut invalid_hybrid = hybrid.clone();
        invalid_hybrid["components"][2][field] = invalid;
        assert!(
            validate_realization(&json(invalid_hybrid), ReleaseStage::Released).is_err(),
            "{field}"
        );
    }
    for hook in ["__init__", "__main__", "sitecustomize", "usercustomize"] {
        let mut invalid = hybrid.clone();
        invalid["components"][2]["name"] = format!("example.models.{hook}").into();
        invalid["components"][2]["filename"] = format!("{hook}.py").into();
        assert!(
            validate_realization(&json(invalid), ReleaseStage::Released).is_err(),
            "{hook}"
        );
    }
    for kind in ["wheel_closure", "curated_bundle"] {
        let mut invalid = hybrid.clone();
        invalid["kind"] = kind.into();
        invalid["components"].as_array_mut().unwrap().remove(1);
        assert!(
            validate_realization(&json(invalid), ReleaseStage::Released).is_err(),
            "{kind}"
        );
    }
    for (kind, filename) in [
        ("wheel_closure", "sample-1.0-py3-none-any.whl"),
        ("curated_bundle", "sample.zip"),
    ] {
        let mut invalid = hybrid.clone();
        invalid["kind"] = kind.into();
        let mut mislabeled = invalid["components"][2].clone();
        mislabeled["filename"] = filename.into();
        invalid["components"] = serde_json::json!([mislabeled]);
        assert!(
            validate_realization(&json(invalid), ReleaseStage::Released).is_err(),
            "{kind}"
        );
    }
}
