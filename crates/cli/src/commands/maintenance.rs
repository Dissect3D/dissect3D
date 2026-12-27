//! Local owner maintenance uses the same binary and root selection as startup.
use super::{
    CommandError, CommandErrorContext, ConfigFile, ConnectionError, data_root, engine_binary,
    read_unconfigured,
};
use serde_json::Value;
use std::path::Path;

pub(crate) fn run(
    config: &ConfigFile,
    settings: &Path,
    kind: &str,
    id: &str,
    apply: bool,
) -> Result<Value, CommandError> {
    let root = data_root(config, settings).ok_or_else(read_unconfigured("unavailable"))?;
    let unavailable = || CommandError::connection(ConnectionError::Unavailable);
    let binary = engine_binary(config).ok_or_else(unavailable)?;
    let output = dissect3d_platform::run_engine_maintenance(&binary, &root, kind, id, apply)
        .map_err(|_| unavailable())?;
    let data: Value = serde_json::from_slice(&output.stdout).map_err(|_| unavailable())?;
    if !output.status.success() {
        return Err(CommandError {
            category: "operation_unavailable",
            message: "Local maintenance failed. Stop the engine and check blockers before retrying.",
            exit_code: 5,
            context: Some(Box::new(CommandErrorContext {
                data: Some(data),
                ..Default::default()
            })),
        });
    }
    Ok(data)
}
