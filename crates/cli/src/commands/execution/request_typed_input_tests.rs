use super::*;
use crate::args::{Command, JobsCommand};

fn definition(args: &[&str]) -> JobDefinitionArgs {
    let cli = crate::parse_with_input_order(args).expect("parse CLI arguments");
    match cli.command {
        Some(Command::Jobs {
            command: JobsCommand::Submit(args),
        }) => *args,
        Some(Command::Run(args)) => args.definition,
        _ => panic!("expected a submission command"),
    }
}

#[test]
fn interleaved_arguments_keep_occurrence_order_and_path_separators() {
    let args = definition(&[
        "dissect3d",
        "run",
        "--model",
        "test_model",
        "--typed-input=image=image/png=a=b.png",
        "--input",
        "image=c=d.png",
        "--json",
        "--typed-input",
        "image=image/jpeg=e=f.jpg",
    ]);
    let base = std::env::temp_dir();
    let (request, _) = ExecutionRequest::from_args(&args, &base)
        .unwrap_or_else(|error| panic!("invalid argument definition: {}", error.message));
    let paths: Vec<_> = request.inputs["image"]
        .iter()
        .map(|input| input.path.clone())
        .collect();
    assert_eq!(
        paths,
        [
            base.join("a=b.png"),
            base.join("c=d.png"),
            base.join("e=f.jpg")
        ]
    );
    let media_types: Vec<_> = request.inputs["image"]
        .iter()
        .map(|input| input.media_type.as_str())
        .collect();
    assert_eq!(
        media_types,
        ["image/png", "application/octet-stream", "image/jpeg"]
    );
}

fn file_definition(version: &str, inputs: &str, policy: &str) -> String {
    format!(
        r#"{{
        "cli_request_version": "{version}",
        "model": "test_model",
        "inputs": {{"image": [{inputs}]}},
        "parameters": {{"scale": 0.1234567890123456789}},
        "required_features": [],
        "evaluation_consent": false{policy}
    }}"#
    )
}

#[test]
fn request_1_2_keeps_paths_parameters_and_execution_compatibility() {
    let base = std::env::temp_dir();
    let inputs = r#"{"path":"a=b.png","media_type":"image/png"},{"path":"other.png"}"#;
    for (policy, requires_execution) in [("", false), (r#", "execution":{}"#, true)] {
        let file = file_definition("1.2", inputs, policy);
        let request = ExecutionRequest::decode(file.as_bytes(), &base)
            .unwrap_or_else(|error| panic!("invalid 1.2 request: {}", error.message));
        assert_eq!(request.inputs["image"][0].path, base.join("a=b.png"));
        assert_eq!(request.inputs["image"][0].media_type, "image/png");
        assert_eq!(request.inputs["image"][1].path, base.join("other.png"));
        assert_eq!(
            request.inputs["image"][1].media_type,
            "application/octet-stream"
        );
        assert_eq!(
            serde_json::to_string(&request.parameters["scale"]).unwrap(),
            "0.1234567890123456789"
        );
        assert_eq!(
            request.requires_execution_contract(None),
            requires_execution
        );
        assert!(request.requires_execution_contract(Some("10")));
    }
}

#[test]
fn preflight_rejects_invalid_request_without_a_cli_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("request.json");
    let args = definition(&[
        "dissect3d",
        "jobs",
        "submit",
        "--request",
        path.to_str().unwrap(),
    ]);
    for (version, input, policy) in [
        ("1.0", r#"{"path":"a.png","media_type":"image/png"}"#, ""),
        ("1.1", r#"{"path":"a.png","media_type":"image/png"}"#, ""),
        ("1.0", r#"{"path":"a.png"}"#, r#", "execution":{}"#),
        ("1.2", r#"{"path":"a.png","media_type":null}"#, ""),
        (
            "1.2",
            r#"{"path":"a.png","media_type":"image/png","media_type":"image/png"}"#,
            "",
        ),
        (
            "1.2",
            r#"{"path":"a.png","media_type":"image/png; charset=utf-8"}"#,
            "",
        ),
        ("1.2", r#"{"path":"a.png","unexpected":"image/png"}"#, ""),
    ] {
        std::fs::write(&path, file_definition(version, input, policy)).unwrap();
        let error = preflight_args(&args).expect_err("invalid request must fail in preflight");
        assert_eq!(error.exit_code, 2);
        assert_eq!(error.category, "usage_error");
    }
}
