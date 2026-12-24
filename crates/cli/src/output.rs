//! One human or structured response renderer for CLI outcomes.
//!
//! Command handlers return data and safe error categories; this module owns
//! the single formatting boundary so JSON mode never mixes progress text with
//! its machine-readable response.

use serde::Serialize;

mod results;
#[cfg(test)]
pub(crate) mod stream_faults;

pub(crate) use results::result_show;

/// Format version reported by every JSON response, including `--json --version`.
pub(crate) const CLI_OUTPUT_VERSION: &str = "1.0";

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

/// How observation snapshots reached the CLI, as reported in JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ObservationTransport {
    Polling,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "The output envelope reserves this value for server-sent events"
        )
    )]
    Sse,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "The output envelope can identify polling after a server-sent events fallback"
        )
    )]
    SseFallbackPolling,
}

/// The supported reasons that can end an observation session in the output envelope.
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
            cli_output_version: CLI_OUTPUT_VERSION,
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
            cli_output_version: CLI_OUTPUT_VERSION,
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
            cli_output_version: CLI_OUTPUT_VERSION,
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
            cli_output_version: CLI_OUTPUT_VERSION,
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

/// Write one JSON envelope to stdout, or send human success to stdout and
/// human failure to stderr. Return encoding and stream write failures so
/// callers can report command-specific recovery information.
pub(crate) fn render_checked(outcome: &CommandOutcome, json: bool) -> std::io::Result<()> {
    use crate::commands::version_warning::{CLI_ENGINE_VERSION_MISMATCH, merge_warning};
    use std::io::Write;
    let effective_warnings = merge_warning(&outcome.warnings);
    let has_version_mismatch = effective_warnings
        .iter()
        .any(|warning| warning == CLI_ENGINE_VERSION_MISMATCH);
    if json {
        let encoded = encode_json(outcome, &effective_warnings)?;
        writeln!(stream(StreamKind::Stdout), "{encoded}")
    } else if outcome.ok {
        writeln!(
            stream(StreamKind::Stdout),
            "{}",
            safe_terminal_text(&human_success(outcome))
        )?;
        if has_version_mismatch {
            write_stderr_line(&format!("warning: {CLI_ENGINE_VERSION_MISMATCH}"));
        }
        Ok(())
    } else if outcome.error.is_some() {
        writeln!(
            stream(StreamKind::Stderr),
            "{}",
            safe_terminal_text(&human_failure_with_warnings(outcome, &effective_warnings))
        )
    } else {
        Ok(())
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn human_failure(outcome: &CommandOutcome) -> String {
    human_failure_with_warnings(outcome, &outcome.warnings)
}

fn human_failure_with_warnings(outcome: &CommandOutcome, warnings: &[String]) -> String {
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
        warnings
            .iter()
            .map(|warning| format!("warning: {}", escape_terminal_field(warning))),
    );
    lines.join("\n")
}

fn human_success(outcome: &CommandOutcome) -> String {
    use crate::commands::version_warning::CLI_ENGINE_VERSION_MISMATCH;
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
            .filter(|warning| warning.as_str() != CLI_ENGINE_VERSION_MISMATCH)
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
    if data["resource_probe_status"] == "pending" {
        summary.push_str("\n  GPU probe:       pending");
    } else {
        append_gpu_summary(&mut summary, &data["resources"]);
    }
    let _ = write!(
        summary,
        "\n  Instance:        {instance}\n  Installation:    {installation}"
    );
    append_engine_capabilities(&mut summary, data);
    Some(summary)
}

pub(crate) fn attempt_observation_summary(
    raw: &serde_json::value::RawValue,
    id: &str,
) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(raw.get()).ok()?;
    let id = escape_terminal_field(id);
    if !value["available"].as_bool()? {
        let reason = escape_terminal_field(value["unavailable_reason"].as_str()?);
        return Some(format!(
            "Job {id}\n  Launch observation unavailable ({reason})"
        ));
    }
    let observation = &value["observation"];
    let field = |key| observation[key].as_str().map(escape_terminal_field);
    let attempt = field("attempt_id")?;
    let launch = field("launch_id")?;
    let installation = field("installation_id")?;
    let instance = field("instance_id")?;
    let native = escape_terminal_field(observation["native_cleanup"]["evidence_kind"].as_str()?);
    let confirmed = observation["native_cleanup"]["confirmed"].as_bool()?;
    let ack = observation["cancel_acknowledged"].as_bool()?;
    let complete = observation["complete"].as_bool()?;
    let guard = observation["offline_guard"]["intercepted_python_connections"]
        .as_u64()
        .map_or_else(
            || "unavailable".into(),
            |count| format!("{count} intercepted Python connections"),
        );
    Some(format!(
        "Job {id}\n  Attempt: {attempt}\n  Launch: {launch}\n  Installation: {installation}\n  Instance: {instance}\n  Offline guard: {guard}\n  Cancellation acknowledged: {ack}\n  Native cleanup: {native} (confirmed: {confirmed})\n  Complete: {complete}"
    ))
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

#[cfg(test)]
#[path = "resource_probe_output_regressions.rs"]
mod resource_probe_output_regressions;

fn encode_json(outcome: &CommandOutcome, effective_warnings: &[String]) -> std::io::Result<String> {
    let encoded = if effective_warnings.len() == outcome.warnings.len() {
        serde_json::to_string(outcome).map_err(std::io::Error::other)?
    } else {
        #[derive(Serialize)]
        struct RenderedOutcome<'a> {
            cli_output_version: &'static str,
            command: &'a str,
            ok: bool,
            accepted: &'a Option<serde_json::Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            operation_id: &'a Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            job_id: &'a Option<String>,
            data: &'a Option<OutputData>,
            warnings: &'a [String],
            error: &'a Option<ErrorInfo>,
            #[serde(skip_serializing_if = "Option::is_none")]
            observation: &'a Option<ObservationMetadata>,
        }
        let rendered = RenderedOutcome {
            cli_output_version: outcome.cli_output_version,
            command: &outcome.command,
            ok: outcome.ok,
            accepted: &outcome.accepted,
            operation_id: &outcome.operation_id,
            job_id: &outcome.job_id,
            data: &outcome.data,
            warnings: effective_warnings,
            error: &outcome.error,
            observation: &outcome.observation,
        };
        serde_json::to_string(&rendered).map_err(std::io::Error::other)?
    };
    Ok(escape_json_controls(encoded))
}

// RawValue bypasses serde's string formatter. Process the complete encoded envelope
// so raw snapshots and ordinary fields follow the same wire rule. Consume escape
// pairs together to distinguish a newline from a literal backslash followed by n.
fn escape_json_controls(encoded: String) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    let mut start = 0;
    let mut chars = encoded.char_indices();
    while let Some((offset, ch)) = chars.next() {
        let (code, end) = match ch {
            '\\' => {
                let code = match chars.next() {
                    Some((_, 'b')) => 8,
                    Some((_, 'f')) => 12,
                    Some((_, 'n')) => 10,
                    Some((_, 'r')) => 13,
                    Some((_, 't')) => 9,
                    _ => continue,
                };
                (code, offset + 2)
            }
            '\u{7f}'..='\u{9f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                (ch as u32, offset + ch.len_utf8())
            }
            _ => continue,
        };
        result.push_str(&encoded[start..offset]);
        let _ = write!(result, "\\u{code:04X}");
        start = end;
    }
    if start == 0 {
        return encoded;
    }
    result.push_str(&encoded[start..]);
    result
}

#[cfg(test)]
#[path = "output_json_regressions.rs"]
mod output_json_regressions;
