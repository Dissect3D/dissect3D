//! Read and decode unreleased entries from the allocation ledger.

use super::{AllocationId, AllocationRecovery, decode_nonce, stored_grant};
use crate::store::{CoreError, launch_identity, sql};
use dissect3d_api::MemoryModel;
use rusqlite::Connection;

pub(super) fn recovery_page(
    db: &mut Connection,
    after: Option<&AllocationId>,
    limit: usize,
    exact: Option<&AllocationId>,
) -> Result<Vec<AllocationRecovery>, CoreError> {
    type Raw = (
        (String, String, Option<String>, String, String, String),
        (Option<String>, Option<String>, Option<i64>, Option<i64>),
        (
            String,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<String>,
        ),
    );
    let raw: Vec<Raw> = {
        let mut statement = sql(db.prepare(
            "SELECT allocation_id,origin,attempt_id,device_id,memory_model,state,launch_nonce,
                    launch_identity_json,occupied_free_bytes,device_key,baseline_total_bytes,
                    baseline_free_bytes,tracked_bytes,reason,profile_ref,occupied_total_bytes
             FROM accelerator_allocations
             WHERE state<>'released' AND allocation_id>?1 AND (?3 IS NULL OR allocation_id=?3)
             ORDER BY allocation_id LIMIT ?2",
        ))?;
        let rows = sql(statement.query_map(
            rusqlite::params![
                after.map_or("", AllocationId::as_str),
                i64::try_from(limit).map_err(|_| CoreError::Conflict)?,
                exact.map(AllocationId::as_str)
            ],
            |r| {
                Ok((
                    (
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ),
                    (r.get(6)?, r.get(7)?, r.get(8)?, r.get(15)?),
                    (
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                        r.get(14)?,
                    ),
                ))
            },
        ))?;
        sql(rows.collect::<rusqlite::Result<_>>())?
    };
    raw.into_iter()
        .map(
            |(
                (id, origin, attempt, device, model, state),
                (nonce, launch, occupied, occupied_total),
                (key, total, free, tracked, reason, profile_ref),
            )| {
                let allocation_id = AllocationId::parse(&id).ok_or(CoreError::InvalidStore)?;
                let grant =
                    stored_grant(&id, device.clone(), &key, &model, (total, free), tracked)?;
                match (occupied_total, occupied) {
                    (None, None) => (),
                    (Some(t), Some(f)) if Some(t) == total && (0..=t).contains(&f) => (),
                    _ => return Err(CoreError::InvalidStore),
                }
                let occupied_free = occupied
                    .map(|v| u64::try_from(v).map_err(|_| CoreError::InvalidStore))
                    .transpose()?;
                let launch_identity = match launch {
                    Some(json) => {
                        Some(launch_identity::decode(&json).ok_or(CoreError::InvalidStore)?)
                    }
                    None => None,
                };
                let launch_nonce = match nonce {
                    Some(hex) => Some(decode_nonce(&hex).ok_or(CoreError::InvalidStore)?),
                    None => None,
                };
                Ok(AllocationRecovery {
                    locator: allocation_id.locator()?,
                    allocation_id,
                    origin: match origin.as_str() {
                        "job" => "job",
                        "standalone" => "standalone",
                        _ => return Err(CoreError::InvalidStore),
                    },
                    attempt_id: attempt,
                    device_id: device,
                    memory_model: match model.as_str() {
                        "discrete_vram" => MemoryModel::DiscreteVram,
                        "unified_memory" => MemoryModel::UnifiedMemory,
                        _ => return Err(CoreError::InvalidStore),
                    },
                    state: match state.as_str() {
                        "held" => "held",
                        "fault" => "fault",
                        _ => return Err(CoreError::InvalidStore),
                    },
                    launch_nonce,
                    launch_identity,
                    anchored: occupied_free.is_some(),
                    grant,
                    occupied_free,
                    reason,
                    profile_ref,
                })
            },
        )
        .collect()
}
