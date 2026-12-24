//! Local job definitions, per-occurrence input media types,
//! `--execution-timeout-ms` merge/conflict checks, and canonical revision-2
//! request body construction.

use super::usage_error;
use crate::args::JobDefinitionArgs;
use crate::commands::CommandError;
use crate::commands::input_size::{SizeError, checked_total};
use dissect3d_api::{
    EXECUTION_FEATURE, ExecutionJobRequest, ExecutionPolicy, ExecutionRecord,
    ExecutionSubmissionBody, InputId, InputRef, JobRequest, SubmissionValue, SubmittedTask,
    decode_submission_json, encode_job_request,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_DEFINITION_BYTES: usize = 65_536;
const DEFAULT_MEDIA_TYPE: &str = "application/octet-stream";

#[cfg(test)]
#[path = "request_typed_input_tests.rs"]
mod request_typed_input_tests;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LocalInput {
    path: PathBuf,
    #[serde(default = "default_media_type")]
    media_type: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UntypedLocalInput {
    path: PathBuf,
}

struct OrderedInputArg {
    position: usize,
    role: String,
    media_type: String,
    path: PathBuf,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RawRequestFile<Input> {
    cli_request_version: String,
    model: String,
    #[serde(default)]
    task: Option<SubmittedTask>,
    #[serde(default)]
    runtime: Option<String>,
    #[serde(default)]
    variant: Option<String>,
    inputs: BTreeMap<String, Vec<Input>>,
    parameters: BTreeMap<String, SubmissionValue>,
    required_features: Vec<String>,
    evaluation_consent: bool,
    #[serde(default)]
    execution: Option<ExecutionPolicy>,
}

impl<Input: Into<LocalInput>> From<RawRequestFile<Input>> for ExecutionRequest {
    fn from(raw: RawRequestFile<Input>) -> Self {
        Self {
            cli_request_version: raw.cli_request_version,
            model: raw.model,
            task: raw.task,
            runtime: raw.runtime,
            variant: raw.variant,
            inputs: raw
                .inputs
                .into_iter()
                .map(|(role, inputs)| (role, inputs.into_iter().map(Into::into).collect()))
                .collect(),
            parameters: raw.parameters,
            required_features: raw.required_features,
            evaluation_consent: raw.evaluation_consent,
            execution: raw.execution,
        }
    }
}

impl From<UntypedLocalInput> for LocalInput {
    fn from(input: UntypedLocalInput) -> Self {
        Self {
            path: input.path,
            media_type: default_media_type(),
        }
    }
}

fn default_media_type() -> String {
    DEFAULT_MEDIA_TYPE.to_owned()
}

fn validate_bare_media_type(value: &str) -> Result<(), CommandError> {
    let valid_token = |token: &str| {
        !token.is_empty()
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&byte))
    };
    if value.len() <= 128
        && let Some((kind, subtype)) = value.split_once('/')
        && valid_token(kind)
        && valid_token(subtype)
    {
        return Ok(());
    }
    Err(usage_error("Input media type must be a bare type/subtype"))
}

impl OrderedInputArg {
    fn parse(position: usize, expression: &str, typed: bool) -> Result<Self, CommandError> {
        let (role, value) = expression.split_once('=').ok_or_else(|| {
            usage_error(if typed {
                "Typed input must be formatted as ROLE=MEDIA_TYPE=PATH"
            } else {
                "Input must be formatted as ROLE=PATH"
            })
        })?;
        let (media_type, path) = if typed {
            value.split_once('=').ok_or_else(|| {
                usage_error("Typed input must be formatted as ROLE=MEDIA_TYPE=PATH")
            })?
        } else {
            (DEFAULT_MEDIA_TYPE, value)
        };
        Ok(Self {
            position,
            role: role.to_owned(),
            media_type: media_type.to_owned(),
            path: path.into(),
        })
    }
}

pub(crate) struct ExecutionRequest {
    pub(crate) cli_request_version: String,
    pub(crate) model: String,
    pub(crate) task: Option<SubmittedTask>,
    pub(crate) runtime: Option<String>,
    pub(crate) variant: Option<String>,
    inputs: BTreeMap<String, Vec<LocalInput>>,
    pub(crate) parameters: BTreeMap<String, SubmissionValue>,
    pub(crate) required_features: Vec<String>,
    pub(crate) evaluation_consent: bool,
    pub(crate) execution: Option<ExecutionPolicy>,
}

pub(crate) struct OpenExecutionInput<'a> {
    pub(crate) role: String,
    pub(crate) file: std::fs::File,
    pub(crate) length: u64,
    pub(crate) media_type: &'a str,
}

/// Parse `--execution-timeout-ms` as an integer in `1..=86,400,000`.
pub(crate) fn parse_execution_timeout(raw: Option<&str>) -> Result<Option<u64>, CommandError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let value: u64 = text
        .parse()
        .map_err(|_| usage_error("--execution-timeout-ms must be an integer in 1..=86400000"))?;
    if !(1..=86_400_000).contains(&value) {
        return Err(usage_error(
            "--execution-timeout-ms must be in 1..=86400000",
        ));
    }
    Ok(Some(value))
}

/// Merge request-file `execution` policy with CLI `--execution-timeout-ms`.
/// Supplying both is a mutually exclusive `usage_error` (exit `2`).
pub(crate) fn merge_timeout(
    request_policy: Option<ExecutionPolicy>,
    cli_timeout_ms: Option<u64>,
) -> Result<ExecutionPolicy, CommandError> {
    match (request_policy, cli_timeout_ms) {
        (Some(_), Some(_)) => Err(usage_error(
            "--execution-timeout-ms conflicts with execution policy in the request file",
        )),
        (None, Some(ms)) => {
            if !(1..=86_400_000).contains(&ms) {
                return Err(usage_error(
                    "--execution-timeout-ms must be in 1..=86400000",
                ));
            }
            Ok(ExecutionPolicy {
                timeout_ms: Some(ms),
            })
        }
        (Some(policy), None) => {
            policy
                .validate()
                .map_err(|_| usage_error("execution.timeout_ms must be in 1..=86400000"))?;
            Ok(policy)
        }
        (None, None) => Ok(ExecutionPolicy::default()),
    }
}

/// Validate the submission definition before loading config or opening input files.
pub(crate) fn preflight_args(args: &JobDefinitionArgs) -> Result<(), CommandError> {
    let cwd = std::env::current_dir()
        .map_err(|_| usage_error("Current working directory is unavailable"))?;
    ExecutionRequest::from_args(args, &cwd).map(|_| ())
}

impl ExecutionRequest {
    pub(crate) fn decode(bytes: &[u8], base: &Path) -> Result<Self, CommandError> {
        let fields: BTreeMap<String, SubmissionValue> =
            decode_submission_json(bytes, MAX_DEFINITION_BYTES)
                .map_err(|_| usage_error("Local job request file is invalid"))?;
        for optional in ["task", "runtime", "variant", "execution"] {
            if matches!(fields.get(optional), Some(SubmissionValue::Null)) {
                return Err(usage_error("Optional request fields cannot be null"));
            }
        }
        let invalid = |_| usage_error("Local job request file is invalid");
        let mut req = match fields.get("cli_request_version") {
            Some(SubmissionValue::String(version)) if matches!(version.as_str(), "1.0" | "1.1") => {
                decode_submission_json::<RawRequestFile<UntypedLocalInput>>(
                    bytes,
                    MAX_DEFINITION_BYTES,
                )
                .map(Self::from)
                .map_err(invalid)?
            }
            Some(SubmissionValue::String(version)) if version == "1.2" => {
                decode_submission_json::<RawRequestFile<LocalInput>>(bytes, MAX_DEFINITION_BYTES)
                    .map(Self::from)
                    .map_err(invalid)?
            }
            _ => return Err(usage_error("Unsupported cli_request_version")),
        };
        if req.cli_request_version == "1.0" && req.execution.is_some() {
            return Err(usage_error(
                "cli_request_version 1.0 does not allow an execution policy; use 1.1",
            ));
        }
        if let Some(policy) = &req.execution {
            policy
                .validate()
                .map_err(|_| usage_error("execution.timeout_ms must be in 1..=86400000"))?;
        }
        req.validate_and_resolve_paths(base)?;
        Ok(req)
    }

    pub(crate) fn from_args(
        args: &JobDefinitionArgs,
        cwd: &Path,
    ) -> Result<(Self, ExecutionPolicy), CommandError> {
        let cli_timeout = parse_execution_timeout(args.execution_timeout_ms.as_deref())?;
        if let Some(path) = &args.request {
            let full = cwd.join(path);
            let file = dissect3d_platform::open_regular_file(&full)
                .map_err(|_| usage_error("Request file could not be opened"))?;
            let mut bytes = Vec::new();
            file.take(MAX_DEFINITION_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| usage_error("Request file could not be read"))?;
            let base = full
                .parent()
                .ok_or_else(|| usage_error("Request file path is invalid"))?;
            let decoded = Self::decode(&bytes, base)?;
            let policy = merge_timeout(decoded.execution.clone(), cli_timeout)?;
            return Ok((decoded, policy));
        }
        if args.model.is_some() && args.input.is_empty() && args.typed_input.is_empty() {
            return Err(usage_error("Pass --input or --typed-input with --model"));
        }
        let mut ordered = args
            .input_positions
            .iter()
            .zip(&args.input)
            .map(|(&position, expression)| OrderedInputArg::parse(position, expression, false))
            .chain(
                args.typed_input_positions
                    .iter()
                    .zip(&args.typed_input)
                    .map(|(&position, expression)| {
                        OrderedInputArg::parse(position, expression, true)
                    }),
            )
            .collect::<Result<Vec<_>, _>>()?;
        ordered.sort_unstable_by_key(|input| input.position);
        let mut inputs: BTreeMap<String, Vec<LocalInput>> = BTreeMap::new();
        for input in ordered {
            inputs.entry(input.role).or_default().push(LocalInput {
                path: input.path,
                media_type: input.media_type,
            });
        }
        let task = match (&args.task, &args.task_version) {
            (Some(id), Some(version)) => Some(SubmittedTask {
                id: id.clone(),
                version: version.clone(),
            }),
            (None, None) => None,
            _ => return Err(usage_error("Both --task and --task-version are required")),
        };
        let parameters = match &args.parameters_json {
            Some(text) => decode_submission_json(text.as_bytes(), MAX_DEFINITION_BYTES)
                .map_err(|_| usage_error("--parameters-json must be a valid JSON object"))?,
            None => BTreeMap::new(),
        };
        let mut req = Self {
            cli_request_version: "1.0".into(),
            model: args
                .model
                .clone()
                .ok_or_else(|| usage_error("Either --request or --model is required"))?,
            task,
            runtime: args.runtime.clone(),
            variant: args.variant.clone(),
            inputs,
            parameters,
            required_features: Vec::new(),
            evaluation_consent: false,
            execution: None,
        };
        req.validate_and_resolve_paths(cwd)?;
        let policy = merge_timeout(None, cli_timeout)?;
        Ok((req, policy))
    }

    pub(crate) fn requires_execution_contract(&self, cli_timeout_ms: Option<&str>) -> bool {
        self.cli_request_version == "1.1"
            || self.execution.is_some()
            || cli_timeout_ms.is_some()
            || self
                .required_features
                .iter()
                .any(|feature| feature == EXECUTION_FEATURE)
    }

    pub(crate) fn select_task(
        &self,
        declared: &[SubmittedTask],
    ) -> Result<SubmittedTask, CommandError> {
        if let Some(task) = &self.task {
            return Ok(task.clone());
        }
        match declared {
            [task] => Ok(task.clone()),
            _ => Err(usage_error("Specify --task and --task-version")),
        }
    }

    pub(crate) fn validate_selected_task(&self, task: SubmittedTask) -> Result<(), CommandError> {
        let placeholder = InputId::parse(format!("inp_{}", "0".repeat(32)))
            .map_err(|_| usage_error("Invalid job request"))?;
        let inputs = self
            .inputs
            .iter()
            .map(|(role, list)| {
                (
                    role.clone(),
                    list.iter()
                        .map(|_| InputRef {
                            input_id: placeholder.clone(),
                        })
                        .collect(),
                )
            })
            .collect();
        let request = self.to_job_request(task, inputs);
        encode_job_request(&request).map_err(|_| usage_error("Invalid job request"))?;
        Ok(())
    }

    /// Validate that `required_features` is compatible with negotiated `we-0.1`
    /// before opening or uploading any local input files.
    pub(crate) fn validate_execution_features(&self) -> Result<(), CommandError> {
        if self.required_features.is_empty()
            || self.required_features.as_slice() == [EXECUTION_FEATURE]
        {
            Ok(())
        } else {
            Err(usage_error("Unsupported required_features for we-0.1"))
        }
    }

    pub(crate) fn open_inputs(&self) -> Result<Vec<OpenExecutionInput<'_>>, CommandError> {
        let mut opened = Vec::new();
        let mut total = 0u64;
        for (role, inputs) in &self.inputs {
            for input in inputs {
                let file = dissect3d_platform::open_regular_file(&input.path)
                    .map_err(|_| usage_error("Input file could not be opened"))?;
                let length = file
                    .metadata()
                    .map_err(|_| usage_error("Input file metadata is unavailable"))?
                    .len();
                total = checked_total(total, length).map_err(|error| match error {
                    SizeError::Overflow => usage_error("Input size exceeds limit"),
                    SizeError::OutOfBounds => usage_error("Input size is outside allowed bounds"),
                })?;
                opened.push(OpenExecutionInput {
                    role: role.clone(),
                    file,
                    length,
                    media_type: &input.media_type,
                });
            }
        }
        Ok(opened)
    }

    pub(crate) fn to_job_request(
        &self,
        task: SubmittedTask,
        inputs: BTreeMap<String, Vec<InputRef>>,
    ) -> JobRequest {
        JobRequest {
            api_version: dissect3d_api::API_VERSION.into(),
            support_ref: self.model.clone(),
            task,
            runtime_ref: self.runtime.clone(),
            variant: self.variant.clone(),
            inputs,
            parameters: self.parameters.clone(),
            required_features: self.required_features.clone(),
            evaluation_consent: self.evaluation_consent,
        }
    }

    pub(crate) fn to_execution_body(
        &self,
        task: SubmittedTask,
        inputs: BTreeMap<String, Vec<InputRef>>,
        execution: ExecutionPolicy,
    ) -> Result<ExecutionSubmissionBody, CommandError> {
        self.validate_execution_features()?;
        let mut request = self.to_job_request(task, inputs);
        if request.required_features.is_empty() {
            request.required_features.push(EXECUTION_FEATURE.to_owned());
        }
        ExecutionSubmissionBody::fresh(&ExecutionJobRequest { request, execution })
            .map_err(|_| usage_error("Execution job request is invalid"))
    }

    fn validate_and_resolve_paths(&mut self, base: &Path) -> Result<(), CommandError> {
        if !base.is_absolute() {
            return Err(usage_error("Base path must be absolute"));
        }
        self.validate_selected_task(self.task.clone().unwrap_or(SubmittedTask {
            id: "omitted".into(),
            version: "1.0".into(),
        }))?;
        for input in self.inputs.values_mut().flatten() {
            validate_bare_media_type(&input.media_type)?;
            let text = input
                .path
                .to_str()
                .ok_or_else(|| usage_error("Input path is invalid"))?;
            if text.is_empty() || text.chars().count() > 32768 || text.contains('\0') {
                return Err(usage_error("Input path is invalid"));
            }
            input.path = base.join(&input.path);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::args::{Command, JobsCommand};

    fn arguments(values: &[&str]) -> crate::args::JobDefinitionArgs {
        let cli = crate::parse_with_input_order(values).unwrap();
        match cli.command.unwrap() {
            Command::Jobs {
                command: JobsCommand::Submit(args),
            } => *args,
            Command::Run(args) => args.definition,
            _ => panic!("submission arguments"),
        }
    }

    #[test]
    fn argument_and_file_definitions_preserve_decimal_tokens_and_path_bases() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("request.json");
        std::fs::write(&file, br#"{"cli_request_version":"1.0","model":"test.mesh-copy@fixture-r1","task":{"id":"mesh.copy","version":"1.0"},"inputs":{"mesh":[{"path":"shape.obj"}]},"parameters":{"scale":1.000000000000000000000000001},"required_features":[],"evaluation_consent":false}"#).unwrap();
        let (definition, _) = ExecutionRequest::from_args(
            &arguments(&[
                "dissect3d",
                "jobs",
                "submit",
                "--request",
                file.to_str().unwrap(),
            ]),
            temp.path(),
        )
        .unwrap_or_else(|error| panic!("{}", error.message));
        let (direct, _) = ExecutionRequest::from_args(
            &arguments(&[
                "dissect3d",
                "run",
                "--detach",
                "--model",
                "test.mesh-copy@fixture-r1",
                "--task",
                "mesh.copy",
                "--task-version",
                "1.0",
                "--input",
                "mesh=shape.obj",
                "--parameters-json",
                r#"{"scale":1.000000000000000000000000001}"#,
            ]),
            temp.path(),
        )
        .unwrap_or_else(|error| panic!("{}", error.message));
        assert_eq!(definition.inputs, direct.inputs);
        let task = definition.task.clone().unwrap();
        assert_eq!(
            definition.to_job_request(task.clone(), BTreeMap::new()),
            direct.to_job_request(task, BTreeMap::new())
        );
        assert_eq!(
            definition.inputs["mesh"][0].path,
            temp.path().join("shape.obj")
        );
        let text = serde_json::to_string(&definition.parameters).unwrap();
        assert!(text.contains("1.000000000000000000000000001"));
    }

    #[test]
    fn local_definition_rejects_unknown_duplicate_null_and_out_of_budget_values() {
        let valid = r#"{"cli_request_version":"1.0","model":"x","inputs":{"mesh":[{"path":"a.obj"}]},"parameters":{},"required_features":[],"evaluation_consent":false}"#;
        let base = std::env::current_dir().unwrap();
        assert!(ExecutionRequest::decode(valid.as_bytes(), &base).is_ok());
        for invalid in [
            valid.replace("\"model\":\"x\"", "\"model\":\"x\",\"model\":\"y\""),
            valid.replace("\"model\":\"x\"", "\"model\":null"),
            valid.replace(
                "\"path\":\"a.obj\"",
                "\"path\":\"a.obj\",\"media_type\":\"model/obj\"",
            ),
            valid.replace("\"parameters\":{}", "\"parameters\":{\"x\":1,\"x\":2}"),
            valid.replace(
                "\"required_features\":[]",
                "\"required_features\":[\"x\",\"x\"]",
            ),
            valid.replace(
                "\"evaluation_consent\":false",
                "\"evaluation_consent\":null",
            ),
            valid.replace(
                "\"inputs\":{\"mesh\":[{\"path\":\"a.obj\"}]}",
                "\"inputs\":{}",
            ),
            valid.replace(
                "\"model\":\"x\"",
                &format!("\"model\":\"{}\"", "x".repeat(1025)),
            ),
        ] {
            assert!(
                ExecutionRequest::decode(invalid.as_bytes(), &base).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn omission_requires_one_publicly_declared_task_and_inputs_are_not_opened_early() {
        let base = std::env::current_dir().unwrap();
        let (definition, _) = ExecutionRequest::from_args(
            &arguments(&[
                "dissect3d",
                "jobs",
                "submit",
                "--model",
                "x",
                "--input",
                "mesh=absent.obj",
            ]),
            &base,
        )
        .unwrap_or_else(|error| panic!("{}", error.message));
        let task = dissect3d_api::SubmittedTask {
            id: "mesh.copy".into(),
            version: "1.0".into(),
        };
        assert!(definition.select_task(&[]).is_err());
        assert!(
            definition
                .select_task(&[task.clone(), task.clone()])
                .is_err()
        );
        assert_eq!(
            definition.select_task(std::slice::from_ref(&task)).ok(),
            Some(task)
        );
        assert!(definition.open_inputs().is_err());
    }

    #[test]
    fn resolved_task_is_validated_against_wire_budget_before_upload() {
        let base = std::env::current_dir().unwrap();
        let parameters = format!(r#"{{"padding":"{}"}}"#, "a".repeat(65_536 - 270));
        let (definition, _) = ExecutionRequest::from_args(
            &arguments(&[
                "dissect3d",
                "jobs",
                "submit",
                "--model",
                "x",
                "--input",
                "mesh=absent.obj",
                "--parameters-json",
                &parameters,
            ]),
            &base,
        )
        .unwrap_or_else(|error| panic!("{}", error.message));
        let task = SubmittedTask {
            id: "t".repeat(128),
            version: "1.0".into(),
        };
        assert!(definition.validate_selected_task(task).is_err());
    }

    fn sample_1_1(execution: Option<serde_json::Value>) -> Vec<u8> {
        let mut obj = serde_json::json!({
            "cli_request_version": "1.1",
            "model": "test.mesh-copy@fixture-r2",
            "task": {"id": "dissect3d.test.mesh-copy", "version": "1.0"},
            "runtime": "test.cpu@fixture-r2",
            "variant": "fixture",
            "inputs": {"mesh": [{"path": "tetra.obj"}]},
            "parameters": {},
            "required_features": ["job_execution.we-0.1"],
            "evaluation_consent": false,
        });
        if let Some(exec) = execution {
            obj["execution"] = exec;
        }
        serde_json::to_vec(&obj).expect("encode sample")
    }

    fn base_dir() -> PathBuf {
        std::env::temp_dir()
    }

    #[test]
    fn decodes_1_1_request_and_rejects_null_execution() {
        let decoded = ExecutionRequest::decode(
            &sample_1_1(Some(serde_json::json!({"timeout_ms": 5000}))),
            &base_dir(),
        )
        .ok()
        .expect("valid 1.1 request");
        assert_eq!(decoded.cli_request_version, "1.1");
        assert_eq!(
            decoded.execution,
            Some(ExecutionPolicy {
                timeout_ms: Some(5000)
            })
        );

        let err = ExecutionRequest::decode(&sample_1_1(Some(serde_json::Value::Null)), &base_dir())
            .err()
            .expect("null execution must be rejected");
        assert_eq!(err.exit_code, 2);
        assert_eq!(err.category, "usage_error");

        let dup_features = serde_json::to_vec(&serde_json::json!({
            "cli_request_version": "1.0",
            "model": "test.mesh-copy@fixture-r1",
            "inputs": {"mesh": [{"path": "tetra.obj"}]},
            "parameters": {},
            "required_features": ["dup", "dup"],
            "evaluation_consent": false,
        }))
        .expect("encode dup");
        let dup_err = ExecutionRequest::decode(&dup_features, &base_dir())
            .err()
            .expect("duplicate required_features must fail locally");
        assert_eq!(dup_err.exit_code, 2);
        assert_eq!(dup_err.category, "usage_error");
    }

    #[test]
    fn merge_timeout_rejects_conflict_and_out_of_range() {
        let conflict = merge_timeout(
            Some(ExecutionPolicy {
                timeout_ms: Some(5000),
            }),
            Some(10000),
        )
        .expect_err("conflict must fail");
        assert_eq!(conflict.exit_code, 2);
        assert_eq!(conflict.category, "usage_error");

        let empty_conflict = merge_timeout(Some(ExecutionPolicy::default()), Some(10000))
            .expect_err("empty execution object still conflicts with CLI flag");
        assert_eq!(empty_conflict.exit_code, 2);

        for bad in [0, 86_400_001] {
            let err = merge_timeout(None, Some(bad)).expect_err("out-of-range timeout must fail");
            assert_eq!(err.exit_code, 2);
        }
        assert_eq!(
            merge_timeout(None, Some(1)).ok(),
            Some(ExecutionPolicy {
                timeout_ms: Some(1)
            })
        );
        assert_eq!(
            merge_timeout(None, Some(86_400_000)).ok(),
            Some(ExecutionPolicy {
                timeout_ms: Some(86_400_000)
            })
        );
    }

    #[test]
    fn revision_2_body_normalizes_absent_and_empty_execution_identically() {
        let absent = ExecutionRequest::decode(&sample_1_1(None), &base_dir())
            .ok()
            .expect("absent");
        let empty = ExecutionRequest::decode(&sample_1_1(Some(serde_json::json!({}))), &base_dir())
            .ok()
            .expect("empty");
        let task = SubmittedTask {
            id: "dissect3d.test.mesh-copy".into(),
            version: "1.0".into(),
        };
        let input_id = InputId::parse("inp_0123456789abcdef0123456789abcdef").expect("input id");
        let mut inputs = BTreeMap::new();
        inputs.insert("mesh".to_owned(), vec![InputRef { input_id }]);

        let p1 = merge_timeout(absent.execution.clone(), None)
            .ok()
            .expect("p1");
        let p2 = merge_timeout(empty.execution.clone(), None)
            .ok()
            .expect("p2");
        let b1 = absent
            .to_execution_body(task.clone(), inputs.clone(), p1)
            .ok()
            .expect("b1");
        let b2 = empty.to_execution_body(task, inputs, p2).ok().expect("b2");
        assert_eq!(b1.as_bytes(), b2.as_bytes());
    }
}
