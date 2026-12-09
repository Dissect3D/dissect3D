//! Reclaim private preparation staging after Store start interrupted old rows.

use crate::CoreError;
use dissect3d_platform::OwnedRoot;
use dissect3d_platform::preparation_files::{StagingSweep, sweep_staging_dir_bounded};
use std::sync::Arc;

pub(crate) async fn sweep_before_readiness(root: Arc<OwnedRoot>) -> Result<(), CoreError> {
    let mut sweep = StagingSweep::default();
    loop {
        let root = root.clone();
        let (next, turn) = tokio::task::spawn_blocking(move || {
            let turn = sweep_staging_dir_bounded(&root, &mut sweep)?;
            Ok::<_, dissect3d_platform::PlatformError>((sweep, turn))
        })
        .await
        .map_err(|_| CoreError::StoreUnavailable)?
        .map_err(CoreError::Platform)?;
        if turn.exhausted {
            return Ok(());
        }
        sweep = next;
        tokio::task::yield_now().await;
    }
}
