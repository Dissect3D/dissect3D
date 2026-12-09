//! One human or structured response renderer for CLI outcomes.
//!
//! Command handlers return data and safe error categories; this module owns
//! the single formatting boundary so JSON mode never mixes progress text with
//! its machine-readable response.

use serde::Serialize;

#[cfg(test)]
pub(crate) mod stream_faults;

#[derive(Debug, Serialize)]
pub(crate) struct CommandOutcome {
    cli_output_version: &'static str,
    command: String,
    ok: bool,
    accepted: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_id: Option<String>,
    data: Option<OutputData>,
    warnings: Vec<String>,
    error: Option<ErrorInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observation: Option<ObservationMetadata>,
    #[serde(skip)]
    human_summary: Option<String>,
}

/// How observation snapshots reached the CLI (`CT-CLI-SURFACE §3`, `CR-CS-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ObservationTransport {
    Polling,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Reserved for FEAT-06b SSE transport per CT-CLI-SURFACE CR-CS-05"
        )
    )]
    Sse,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Reserved for FEAT-06b SSE fallback per CT-CLI-SURFACE CR-CS-05"
        )
    )]
    SseFallbackPolling,
}

/// Why an observation session ended (closed `CR-CS-05` set).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ObservationEndReason {
    Terminal,
    EscDetached,
    CancelWaitDetached,
    ObservationTimeout,
    Interrupted,
    ReconnectExhausted,
    Unauthorized,
    Incompatible,
    NotFound,
    ObservationFailed,
}

/// Additive envelope metadata present once observation has begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ObservationMetadata {
    pub(crate) transport: ObservationTransport,
    pub(crate) stale: bool,
    pub(crate) end_reason: ObservationEndReason,
    pub(crate) reconnect_attempts: u32,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum OutputData {
    Value(serde_json::Value),
    Raw(Box<serde_json::value::RawValue>),
}

#[derive(Debug, Serialize)]
pub(crate) struct ErrorInfo {
    pub(crate) category: &'static str,
    message: String,
}

impl ErrorInfo {
    pub(crate) fn new(category: &'static str, message: impl Into<String>) -> Self {
        Self {
            category,
            message: message.into(),
        }
    }
}

impl CommandOutcome {
    pub(crate) fn success(command: &str, data: serde_json::Value) -> Self {
        Self::success_with_warnings(command, data, Vec::new())
    }

    pub(crate) fn success_raw(command: &str, data: Box<serde_json::value::RawValue>) -> Self {
        #[derive(serde::Deserialize, Default)]
        struct Metadata {
            accepted: Option<bool>,
            operation_id: Option<String>,
            job_id: Option<String>,
        }
        let metadata: Metadata = serde_json::from_str(data.get()).unwrap_or_default();
        Self {
            cli_output_version: "1.0",
            command: command.into(),
            ok: true,
            accepted: metadata.accepted.map(serde_json::Value::Bool),
            operation_id: metadata.operation_id,
            job_id: metadata.job_id,
            data: Some(OutputData::Raw(data)),
            warnings: Vec::new(),
            error: None,
            observation: None,
            human_summary: None,
        }
    }

    pub(crate) fn success_with_warnings(
        command: &str,
        data: serde_json::Value,
        warnings: Vec<String>,
    ) -> Self {
        let accepted = data
            .get("accepted")
            .filter(|value| !value.is_null())
            .cloned();
        let operation_id = data
            .get("operation_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let job_id = data
            .get("job_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        Self {
            cli_output_version: "1.0",
            command: command.to_owned(),
            ok: true,
            accepted,
            operation_id,
            job_id,
            data: Some(OutputData::Value(data)),
            warnings,
            error: None,
            observation: None,
            human_summary: None,
        }
    }

    /// Replaces `data` with lossless raw JSON, lifting its top-level `job_id`
    /// into the envelope when no `job_id` was set explicitly.
    pub(crate) fn with_raw_data(mut self, data: Option<Box<serde_json::value::RawValue>>) -> Self {
        if let Some(data) = data {
            if self.job_id.is_none() {
                #[derive(serde::Deserialize)]
                struct JobIdField {
                    job_id: Option<String>,
                }
                self.job_id = serde_json::from_str::<JobIdField>(data.get())
                    .ok()
                    .and_then(|field| field.job_id);
            }
            self.data = Some(OutputData::Raw(data));
        }
        self
    }

    pub(crate) fn with_observation(mut self, observation: ObservationMetadata) -> Self {
        self.observation = Some(observation);
        self
    }

    pub(crate) fn with_operation_id(mut self, operation_id: impl Into<String>) -> Self {
        self.operation_id = Some(operation_id.into());
        self
    }

    pub(crate) fn with_job_id(mut self, job_id: impl Into<String>) -> Self {
        self.job_id = Some(job_id.into());
        self
    }

    pub(crate) fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }

    pub(crate) fn with_human_summary(mut self, summary: Option<String>) -> Self {
        self.human_summary = summary;
        self
    }

    pub(crate) fn with_accepted(mut self, accepted: serde_json::Value) -> Self {
        self.accepted = Some(accepted);
        self
    }

    pub(crate) fn failure(command: &str, error: ErrorInfo) -> Self {
        Self {
            cli_output_version: "1.0",
            command: command.to_owned(),
            ok: false,
            accepted: None,
            operation_id: None,
            job_id: None,
            data: None,
            warnings: Vec::new(),
            error: Some(error),
            observation: None,
            human_summary: None,
        }
    }

    pub(crate) fn failure_with_context(
        command: &str,
        error: ErrorInfo,
        accepted: Option<serde_json::Value>,
        operation_id: Option<String>,
        data: Option<serde_json::Value>,
    ) -> Self {
        let job_id = data
            .as_ref()
            .and_then(|value| value.get("job_id"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        Self {
            cli_output_version: "1.0",
            command: command.to_owned(),
            ok: false,
            accepted,
            operation_id,
            job_id,
            data: data.map(OutputData::Value),
            warnings: Vec::new(),
            error: Some(error),
            observation: None,
            human_summary: None,
        }
    }
}

pub(crate) fn render(outcome: &CommandOutcome, json: bool) {
    let _ = render_checked(outcome, json);
}

#[derive(Clone, Copy)]
enum StreamKind {
    Stdout,
    Stderr,
}

/// The locked process stream; under `cfg(test)` the fault seam may redirect it.
fn stream(kind: StreamKind) -> Box<dyn std::io::Write> {
    #[cfg(test)]
    if let Some(redirected) = stream_faults::redirect(kind) {
        return redirected;
    }
    match kind {
        StreamKind::Stdout => Box::new(std::io::stdout().lock()),
        StreamKind::Stderr => Box::new(std::io::stderr().lock()),
    }
}

pub(crate) fn write_stderr_line(line: &str) {
    use std::io::Write;
    let _ = writeln!(
        stream(StreamKind::Stderr),
        "{}",
        escape_terminal_field(line)
    );
}

pub(crate) fn render_checked(outcome: &CommandOutcome, json: bool) -> std::io::Result<()> {
    use std::io::Write;
    if json {
        let encoded = serde_json::to_string(outcome).map_err(std::io::Error::other)?;
        writeln!(stream(StreamKind::Stdout), "{encoded}")
    } else if outcome.ok {
        writeln!(
            stream(StreamKind::Stdout),
            "{}",
            safe_terminal_text(&human_success(outcome))
        )
    } else if outcome.error.is_some() {
        writeln!(
            stream(StreamKind::Stderr),
            "{}",
            safe_terminal_text(&human_failure(outcome))
        )
    } else {
        Ok(())
    }
}

fn human_failure(outcome: &CommandOutcome) -> String {
    let mut lines = Vec::new();
    if let Some(error) = &outcome.error {
        lines.push(format!(
            "{}: {}",
            escape_terminal_field(error.category),
            escape_terminal_field(&error.message)
        ));
    }
    if let Some(accepted) = &outcome.accepted {
        lines.push(format!("accepted: {accepted}"));
    }
    if let Some(operation_id) = &outcome.operation_id {
        lines.push(format!(
            "operation_id: {}",
            escape_terminal_field(operation_id)
        ));
    }
    if let Some(data) = &outcome.data {
        lines.push(human_data(data));
    }
    lines.extend(
        outcome
            .warnings
            .iter()
            .map(|warning| format!("warning: {}", escape_terminal_field(warning))),
    );
    lines.join("\n")
}

fn human_success(outcome: &CommandOutcome) -> String {
    let mut lines = Vec::new();
    if let Some(summary) = &outcome.human_summary {
        lines.push(summary.clone());
    } else if let Some(data) = &outcome.data {
        if let Some(summary) = discovery_task_shapes(&outcome.command, data) {
            lines.push(summary);
        }
        lines.push(human_data(data));
        let navigation = match data {
            OutputData::Value(value) => value.clone(),
            OutputData::Raw(raw) => {
                #[derive(serde::Deserialize)]
                struct Navigation {
                    #[serde(default)]
                    truncated: bool,
                    #[serde(default)]
                    next_cursor: Option<String>,
                }
                serde_json::from_str::<Navigation>(raw.get()).ok().map(|nav|serde_json::json!({"truncated":nav.truncated,"next_cursor":nav.next_cursor})).unwrap_or(serde_json::Value::Null)
            }
        };
        if navigation
            .get("truncated")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
            && let Some(cursor) = navigation
                .get("next_cursor")
                .and_then(serde_json::Value::as_str)
        {
            let cursor = escape_terminal_field(cursor);
            lines.push(format!("Next page cursor: {cursor}\nRepeat this command with the same filters and limit, then pass --cursor {cursor}."));
        }
    }
    lines.extend(
        outcome
            .warnings
            .iter()
            .map(|warning| format!("warning: {}", escape_terminal_field(warning))),
    );
    lines.join("\n")
}

pub(crate) fn engine_summary(data: &serde_json::Value) -> Option<String> {
    use std::fmt::Write;

    let field = |key| data[key].as_str().map(escape_terminal_field);
    let instance = field("instance_id")?;
    let installation = field("installation_id")?;
    if let Some(ready) = data["ready"].as_bool() {
        let state = if ready { "ready" } else { "not ready" };
        return Some(format!(
            "Dissect3D engine status\n  State:        {state}\n  Instance:     {instance}\n  Installation: {installation}"
        ));
    }

    let phase = field("phase")?;
    let engine_version = field("engine_version")?;
    let api_version = field("api_version")?;
    let os = escape_terminal_field(data["platform"]["os"].as_str()?);
    let architecture = escape_terminal_field(data["platform"]["architecture"].as_str()?);
    let mut summary = format!(
        "Dissect3D engine info\n  State:           {phase}\n  Engine version:  {engine_version}\n  API version:     {api_version}\n  Platform:        {os} / {architecture}"
    );
    if let Some(enabled) = data["job_execution"]["dispatch_enabled"]
        .as_bool()
        .or_else(|| data["submission"]["dispatch_enabled"].as_bool())
    {
        let dispatch = if enabled { "enabled" } else { "disabled" };
        let _ = write!(summary, "\n  Worker dispatch: {dispatch}");
    }
    append_gpu_summary(&mut summary, &data["resources"]);
    let _ = write!(
        summary,
        "\n  Instance:        {instance}\n  Installation:    {installation}"
    );
    append_engine_capabilities(&mut summary, data);
    Some(summary)
}

fn append_engine_capabilities(summary: &mut String, data: &serde_json::Value) {
    use std::fmt::Write;

    summary.push_str("\n\nCapabilities (contract versions)");
    for (label, member, version) in [
        ("Catalog discovery", "discovery", "version"),
        ("Queued submissions", "submission", "version"),
        ("Job execution", "job_execution", "contract_version"),
        (
            "Result and storage access",
            "result_publication",
            "contract_version",
        ),
        (
            "Resource management",
            "resource_management",
            "contract_version",
        ),
    ] {
        let advertised = data[member][version]
            .as_str()
            .map(escape_terminal_field)
            .unwrap_or_else(|| "not advertised".to_owned());
        let _ = write!(summary, "\n  {label}: {advertised}");
    }

    let limits = &data["submission"]["limits"];
    if let Some(bytes) = limits["input_bytes_max"].as_u64() {
        let mib = bytes as f64 / 1_048_576.0;
        let _ = write!(summary, "\n  Max input file: {mib:.2} MiB");
    }
    if let Some(count) = limits["queued_jobs_max"].as_u64() {
        let _ = write!(summary, "\n  Max queued jobs: {count}");
    }

    for (heading, field) in [
        ("Engine operations", "supported_operations"),
        ("Operations granted to this profile", "granted_operations"),
    ] {
        let Some(operations) = data[field].as_array() else {
            continue;
        };
        let operations: Vec<_> = operations
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(escape_terminal_field)
            .collect();
        let _ = write!(summary, "\n\n{heading}");
        if operations.is_empty() {
            summary.push_str("\n  None");
        }
        for row in operations.chunks(3) {
            let _ = write!(summary, "\n  {}", row.join(", "));
        }
    }
}

fn append_gpu_summary(summary: &mut String, resources: &serde_json::Value) {
    use std::fmt::Write;

    let status = match resources["probe_status"].as_str() {
        Some("ok") => "ok",
        Some("no_supported_accelerator") => "no supported accelerator detected",
        Some("probe_failed") => "failed",
        _ => "unavailable",
    };
    let _ = write!(summary, "\n  GPU probe:       {status}");
    if let Some(code) = resources["probe_error_code"].as_str() {
        let _ = write!(summary, " ({})", escape_terminal_field(code));
    }
    if resources["provenance"].as_str() == Some("test_support_fixture") {
        summary.push_str(" [test fixture]");
    }
    let Some(devices) = resources["devices"].as_array() else {
        return;
    };
    for device in devices {
        let (Some(name), Some(id)) = (device["name"].as_str(), device["device_id"].as_str()) else {
            continue;
        };
        let name = escape_terminal_field(name);
        let id = escape_terminal_field(id);
        let _ = write!(summary, "\n  GPU {id}: {name}");
        if let Some(version) = device["driver_or_os_version"].as_str() {
            let version = escape_terminal_field(version);
            let _ = write!(summary, "\n    Driver / OS: {version}");
        }
        if let Some(health) = device["health"].as_str() {
            let health = escape_terminal_field(health);
            let _ = write!(summary, "\n    Health: {health}");
        }
        let memory = &device["memory"];
        for (field, label) in [
            ("total_bytes", "VRAM total"),
            ("driver_free_bytes", "VRAM free (driver)"),
            ("total_unified_bytes", "Unified memory total"),
        ] {
            if let Some(bytes) = memory[field].as_u64() {
                let gib = bytes as f64 / 1_073_741_824.0;
                let _ = write!(summary, "\n    {label}: {gib:.2} GiB");
            }
        }
    }
}

pub(crate) fn result_show(
    result: crate::commands::results::ShowResult,
    json: bool,
) -> CommandOutcome {
    let mut outcome = CommandOutcome::success_raw("results show", result.raw);
    if !json {
        outcome.human_summary = result.part_set.as_deref().map(part_set_summary);
    }
    outcome
}

fn part_set_summary(manifest: &dissect3d_api::PartSetManifest) -> String {
    use std::collections::BTreeMap;
    use std::fmt::Write;
    let esc = escape_terminal_field;
    let mut summary = format!(
        "Result {}\nJob {}\n",
        esc(&manifest.result_id),
        manifest.job_id.as_str(),
    );
    let mut artifact_names = BTreeMap::new();
    for file in &manifest.files {
        artifact_names.insert(file.artifact_id.as_str(), esc(&file.filename));
        let _ = writeln!(
            summary,
            "Artifact {} (format={}, role={}, availability={})",
            esc(&file.filename),
            esc(&file.format),
            esc(&file.role),
            esc(&file.availability),
        );
    }
    let filenames_for = |ids: &[String]| {
        ids.iter()
            .filter_map(|id| artifact_names.get(id.as_str()).map(String::as_str))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let coordinates = &manifest.coordinates;
    let _ = writeln!(
        summary,
        "Coordinates: axes={}, handedness={}, units={}, scale={}",
        esc(&coordinates.axes),
        esc(&coordinates.handedness),
        esc(&coordinates.units),
        esc(&coordinates.scale_assumption),
    );
    if let Some(space) = &coordinates.space {
        let _ = writeln!(summary, "Coordinate space: {}", esc(space));
    }
    let assembly = &manifest.assembly;
    let _ = writeln!(
        summary,
        "Assembly convention: {}, {} vectors, {}",
        esc(&assembly.matrix_storage),
        esc(&assembly.vectors),
        esc(&assembly.composition),
    );
    for (label, transform) in [
        ("Normalization transform", &assembly.normalization_transform),
        (
            "Inverse normalization transform",
            &assembly.inverse_normalization_transform,
        ),
    ] {
        if let Some(transform) = transform
            && let Ok(value) = serde_json::to_string(transform)
        {
            let _ = writeln!(summary, "{label}: {value}");
        }
    }
    for part in &manifest.components {
        let _ = write!(
            summary,
            "Part {} {} ({})",
            part.part_index,
            esc(&part.component_id),
            esc(&part.status),
        );
        if let Some(parent) = &part.parent_id {
            let _ = write!(summary, " parent={}", esc(parent));
        }
        if let Some(reason) = &part.failure_reason {
            let _ = write!(summary, " reason={}", esc(reason));
        }
        if !part.artifact_ids.is_empty() {
            let _ = write!(summary, " artifacts={}", filenames_for(&part.artifact_ids));
        }
        if let Ok(transform) = serde_json::to_string(&part.local_transform) {
            let _ = write!(summary, " local_transform={transform}");
        }
        summary.push('\n');
    }
    if let Some(segmentation) = &manifest.segmentation {
        let _ = writeln!(
            summary,
            "Segmentation: {}/{} faces assigned, {} unassigned (input role {})",
            segmentation.assigned_face_count,
            segmentation.input_face_count,
            segmentation.unassigned_input_faces.len(),
            esc(&segmentation.input_role),
        );
        if let Some(Some(artifact)) = &segmentation.target_artifact_id {
            let _ = writeln!(summary, "Segmentation target: {}", esc(artifact));
        }
    }
    let materials = &manifest.materials;
    let _ = writeln!(summary, "Materials: {}", esc(&materials.status));
    if !materials.artifact_ids.is_empty() {
        let _ = writeln!(
            summary,
            "Material artifacts: {}",
            filenames_for(&materials.artifact_ids),
        );
    }
    for slot in materials.slots.iter().flatten() {
        let name = slot
            .artifact_id
            .as_deref()
            .and_then(|id| artifact_names.get(id))
            .map_or("unassigned", String::as_str);
        let _ = writeln!(summary, "Material slot {}: {name}", esc(&slot.slot));
    }
    let provenance = &manifest.provenance;
    let selection = &provenance.resolved.selection;
    let _ = writeln!(
        summary,
        "Provenance: task {}@{}, support {}, runtime {}, {} inputs",
        esc(&selection.task.id),
        esc(&selection.task.version),
        esc(&selection.support_ref),
        esc(&selection.runtime_ref),
        provenance.input_identities.len(),
    );
    if let Some(path) = &provenance.preprocessing_path {
        let _ = writeln!(summary, "Preprocessing: {}", esc(path));
    }
    if let Some(stages) = &provenance.pipeline_stages {
        let _ = writeln!(
            summary,
            "Pipeline stages: {}",
            stages
                .iter()
                .map(|stage| esc(stage))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    for limitation in &provenance.reproducibility_limits {
        let _ = writeln!(summary, "Reproducibility limit: {}", esc(limitation));
    }
    let validation = &manifest.validation;
    let _ = write!(
        summary,
        "Reported validation: {}@{}, geometry_valid={}, part_count_valid={}, partial={}",
        esc(&validation.validator_id),
        esc(&validation.validator_revision),
        validation.geometry_valid,
        validation.part_count_valid,
        validation.partial,
    );
    if let Some(valid) = validation.segmentation_valid {
        let _ = write!(summary, ", segmentation_valid={valid}");
    }
    for component in &validation.missing_components {
        let _ = write!(summary, "\nMissing component: {}", esc(component));
    }
    for finding in &validation.findings {
        let _ = write!(
            summary,
            "\n{}: {}",
            esc(&finding.severity),
            esc(&finding.code)
        );
        if let Some(component) = &finding.component_id {
            let _ = write!(summary, " component={}", esc(component));
        }
        if let Some(index) = finding.part_index {
            let _ = write!(summary, " part_index={index}");
        }
    }
    summary
}

fn discovery_task_shapes(command: &str, data: &OutputData) -> Option<String> {
    let OutputData::Raw(raw) = data else {
        return None;
    };
    if !matches!(command, "models show" | "tasks show") {
        return None;
    }
    let value: dissect3d_api::DeclarationValue = serde_json::from_str(raw.get()).ok()?;
    let item = &value["item"];
    let bindings = if command == "models show" {
        item["declaration"]["tasks"].as_array()?
    } else {
        item["bindings"].as_array()?
    };
    let mut lines = Vec::new();
    for entry in bindings {
        let binding = if command == "models show" {
            entry
        } else {
            &entry["binding"]
        };
        if let Some(shape) = binding["task_shape"].as_str() {
            let id = binding["task"]["id"].as_str()?;
            let version = binding["task"]["version"].as_str()?;
            lines.push(format!(
                "{}@{}  task_shape: {}",
                escape_terminal_field(id),
                escape_terminal_field(version),
                escape_terminal_field(shape),
            ));
        }
    }
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// Escapes all C0/C1 controls (including `\n` -> `\u000A`, `\r` -> `\u000D`),
/// DEL, ESC, and Unicode bidi controls (`U+202A..=U+202E`, `U+2066..=U+2069`)
/// as `\uXXXX` so untrusted fields can never forge additional lines or
/// terminal escapes.
pub(crate) fn escape_terminal_field(value: &str) -> String {
    use std::fmt::Write;
    let mut safe = String::with_capacity(value.len());
    for character in value.chars() {
        let code = character as u32;
        let bidi = matches!(code, 0x202A..=0x202E | 0x2066..=0x2069);
        if character.is_control() || bidi {
            let _ = write!(safe, "\\u{code:04X}");
        } else {
            safe.push(character);
        }
    }
    safe
}

/// Like [`escape_terminal_field`] but keeps structural newlines between
/// already-escaped fields and in pretty-printed JSON.
fn safe_terminal_text(value: &str) -> String {
    use std::fmt::Write;
    let mut safe = String::with_capacity(value.len());
    for character in value.chars() {
        let code = character as u32;
        let bidi = matches!(code, 0x202A..=0x202E | 0x2066..=0x2069);
        if (character.is_control() && character != '\n') || bidi {
            let _ = write!(safe, "\\u{code:04X}");
        } else {
            safe.push(character);
        }
    }
    safe
}

fn human_data(data: &OutputData) -> String {
    match data {
        OutputData::Value(value) => human_value(value),
        OutputData::Raw(raw) => raw.get().to_owned(),
    }
}

fn human_value(data: &serde_json::Value) -> String {
    if let Some(effective) = data.get("effective").and_then(serde_json::Value::as_object) {
        let mut lines = Vec::new();
        for (key, entry) in effective {
            let value = entry.get("value").unwrap_or(&serde_json::Value::Null);
            let value = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            let source = entry
                .get("source")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            lines.push(format!(
                "{}={} source={}",
                escape_terminal_field(key),
                escape_terminal_field(&value),
                escape_terminal_field(source)
            ));
        }
        if let Some(connection) = data
            .get("connection")
            .and_then(serde_json::Value::as_object)
        {
            for (key, value) in connection {
                lines.push(format!(
                    "connection.{}={} source=configuration",
                    escape_terminal_field(key),
                    escape_terminal_field(&value.to_string())
                ));
            }
        }
        return lines.join("\n");
    }
    serde_json::to_string_pretty(data).unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
