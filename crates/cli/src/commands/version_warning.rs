//! Record version mismatches from validated engine responses for the current command.
//! Repeated observations produce a single warning, even if the command later fails.

use dissect3d_api::EngineInfo;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const CLI_ENGINE_VERSION_MISMATCH: &str = "cli_engine_version_mismatch";

static MISMATCH_OBSERVED: AtomicBool = AtomicBool::new(false);

pub(crate) fn reset() {
    MISMATCH_OBSERVED.store(false, Ordering::SeqCst);
}

pub(crate) fn observe_engine_info(info: &EngineInfo) {
    if info.engine_version != crate::CLI_VERSION {
        MISMATCH_OBSERVED.store(true, Ordering::SeqCst);
    }
    crate::commands::updates::observe_engine_update(info);
}

pub(crate) fn observed() -> bool {
    MISMATCH_OBSERVED.load(Ordering::SeqCst)
}

pub(crate) fn merge_warning(warnings: &[String]) -> Vec<String> {
    let mut merged = warnings.to_vec();
    if observed()
        && !merged
            .iter()
            .any(|item| item == CLI_ENGINE_VERSION_MISMATCH)
    {
        merged.push(CLI_ENGINE_VERSION_MISMATCH.to_owned());
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_info(engine_version: &str) -> EngineInfo {
        serde_json::from_value(serde_json::json!({
            "api_version": "1.0",
            "engine_version": engine_version,
            "installation_id": "ins_0123456789abcdef0123456789abcdef",
            "instance_id": "eng_0123456789abcdef0123456789abcdef",
            "phase": "ready",
            "supported_operations": ["engine.info"],
            "granted_operations": ["engine.info"],
            "limits": {
                "max_json_request_bytes": 65536,
                "max_json_response_bytes": 262144,
                "max_concurrent_connections": 32,
                "request_deadline_ms": 5000
            },
            "platform": {
                "os": "linux",
                "architecture": "x86_64"
            },
            "required_features": []
        }))
        .expect("decode sample EngineInfo")
    }

    #[test]
    fn mismatch_is_recorded_once_and_deduplicated() {
        reset();
        assert!(!observed());
        observe_engine_info(&sample_info(crate::CLI_VERSION));
        assert!(!observed());
        assert!(merge_warning(&[]).is_empty());

        observe_engine_info(&sample_info("9.9.9"));
        observe_engine_info(&sample_info("9.9.8"));
        assert!(observed());
        assert_eq!(merge_warning(&[]), vec![CLI_ENGINE_VERSION_MISMATCH]);
        assert_eq!(
            merge_warning(&[CLI_ENGINE_VERSION_MISMATCH.to_owned()]),
            vec![CLI_ENGINE_VERSION_MISMATCH]
        );
        reset();
    }
}
