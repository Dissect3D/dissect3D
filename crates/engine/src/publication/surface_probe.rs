//! Test-only single-artifact schema. Never describe arbitrary bytes as an OBJ.
use super::{
    part_set::PartSetValidationError,
    validator::{CapturedCandidate, OutputValidator, ValidationContext},
    *,
};
use crate::{
    domain::publication_policy::PublicationLimitsMode,
    support::task_registry::{self, TaskBinding},
};

use serde_json::Value;
use std::sync::{OnceLock, atomic::AtomicUsize};

pub(crate) const TASK: &str = "fixture.surface@1";
const SCHEMA: &str = "surface-1.0";
static PROBE: OnceLock<Probe> = OnceLock::new();
struct Probe {
    visible_results: OnceLock<Box<dyn Fn() -> Option<usize> + Send + Sync>>,
    fault: String,
    payload: String,
    calls: AtomicUsize,
    visible: AtomicUsize,
}
pub(crate) fn install(request: &Value) -> Result<(), &'static str> {
    let task = request["task"].as_str().ok_or("task")?;
    let mut registry = task_registry::fixture_registry();
    let mut register = |schema| registry.register_fixture(task, schema, &SurfaceValidator);
    let accepted = match request["registration"].as_str() {
        Some("single") => register(SCHEMA).is_ok(),
        Some("absent") => true,
        Some("incompatible") => register("surface-2.0").is_ok(),
        Some("duplicate") => register(SCHEMA).and_then(|()| register(SCHEMA)).is_ok(),
        _ => return Err("unknown registration"),
    };
    if accepted {
        task_registry::activate(registry).map_err(|_| "registry already active")?;
    }
    PROBE
        .set(Probe {
            visible_results: OnceLock::new(),
            fault: request["fault"].as_str().ok_or("fault")?.into(),
            payload: request["payload"].as_str().ok_or("payload")?.into(),
            calls: AtomicUsize::new(0),
            visible: AtomicUsize::new(0),
        })
        .map_err(|_| "duplicate probe")
}

pub(crate) fn observe_visibility(
    reader: impl Fn() -> Option<usize> + Send + Sync + 'static,
) -> Result<(), &'static str> {
    PROBE
        .get()
        .ok_or("missing observer")?
        .visible_results
        .set(Box::new(reader))
        .map_err(|_| "duplicate reader")
}

pub(crate) fn selection() -> Option<&'static TaskBinding> {
    task_registry::builtin(TASK)
}
pub(crate) fn worker_input() -> Option<(&'static str, &'static str)> {
    PROBE.get().map(|p| (p.payload.as_str(), p.fault.as_str()))
}
pub(crate) fn observations() -> Option<(usize, usize)> {
    PROBE.get().map(|p| {
        (
            p.calls.load(Ordering::Acquire),
            p.visible.load(Ordering::Acquire),
        )
    })
}

struct SurfaceValidator;
impl OutputValidator for SurfaceValidator {
    fn buffered_format(&self) -> Option<&'static str> {
        Some("bin")
    }
    fn identity(&self) -> (&'static str, &'static str) {
        ("fixture.surface.validator", "1")
    }
    fn accepts(&self, task: &str, schema: &str, policy: PublicationLimitsMode) -> bool {
        task == TASK && schema == SCHEMA && policy == PublicationLimitsMode::Rp01
    }
    fn validate(
        &self,
        candidate: CapturedCandidate,
        context: &ValidationContext<'_>,
    ) -> Result<ValidatedPublication, PartSetValidationError> {
        let probe = PROBE.get().ok_or(PublicationError::Storage)?;
        let job: ResolvedJob = decode_submission_json(
            context.dispatch.resolved_json.as_bytes(),
            MANIFEST_BYTES_MAX,
        )
        .map_err(|_| PublicationError::InvalidCandidate)?;
        if job.selection.task.id != "fixture.surface"
            || !job
                .validation
                .iter()
                .any(|v| (v.validator_id.as_str(), v.revision.as_str()) == self.identity())
        {
            return Err(PublicationError::InvalidCandidate.into());
        }
        probe.calls.fetch_add(1, Ordering::Release);
        let count = probe
            .visible_results
            .get()
            .and_then(|read| read())
            .ok_or(PublicationError::Storage)?;
        probe.visible.store(count, Ordering::Release);
        let CapturedCandidate::Buffered(closed, _) = candidate else {
            return Err(PublicationError::InvalidCandidate.into());
        };
        let [file] = closed.files.as_slice() else {
            return Err(PublicationError::InvalidCandidate.into());
        };
        if probe.fault == "domain" || file.bytes.as_ref() != probe.payload.as_bytes() {
            return Err(PublicationError::InvalidCandidate.into());
        }
        Ok(ValidatedPublication::Buffered(Box::new(Surface {
            job: context.dispatch.job_id.clone(),
            attempt: context.dispatch.attempt_id.clone(),
            bytes: file.bytes.clone(),
        })))
    }
}
struct Surface {
    job: JobId,
    attempt: String,
    bytes: Arc<[u8]>,
}
impl BufferedOutput for Surface {
    fn schema(&self) -> &'static str {
        SCHEMA
    }
    fn artifact(&self) -> (&JobId, &str, &str, &Arc<[u8]>) {
        (&self.job, &self.attempt, "surface.bin", &self.bytes)
    }
    fn build(
        &self,
        result: &str,
        publication: &str,
        artifact: &str,
        timestamp: u64,
    ) -> Result<ManifestBytes, PublicationError> {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "manifest_version":MANIFEST_VERSION, "required_features":[TASK],"schema":SCHEMA,
            "job_id":self.job,"attempt_id":self.attempt,"result_id":result,"publication_id":publication,
            "published_at_ms":timestamp,"artifact_id":artifact,"sha256":hex(Sha256::digest(&self.bytes).into())
        })).map_err(|_|PublicationError::InvalidManifest)?;
        Ok(ManifestBytes {
            version: MANIFEST_VERSION,
            sha256: Sha256::digest(&bytes).into(),
            bytes,
        })
    }
}
