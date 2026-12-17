//! Instance-local qualification evidence, published only by Store settlement.

use super::cleanup::{AttemptRef, conformance_launch_id, read_attempt};
use super::execution::{ExecutionCommand, LiveAttempts};
use super::launch_identity::{LaunchRecord, encode};
use super::*;
use crate::domain::qualification_observation::{CollectedObservation, LaunchObservation};
use dissect3d_api::{ContentDigest, JobId};
use std::collections::{HashMap, VecDeque};

use dissect3d_api::{
    ATTEMPT_OBSERVATION_MAX_BYTES as OBSERVATION_BYTES_MAX,
    ATTEMPT_OBSERVATION_RETENTION as RETENTION_LIMIT,
};

#[derive(Default)]
pub(super) struct QualificationObservations {
    pending: HashMap<String, Pending>,
    retained: VecDeque<(String, Vec<u8>)>,
    never_launched: VecDeque<String>,
}

struct Pending {
    bytes: Vec<u8>,
    reclamation_window: Duration,
    expires: Option<Instant>,
}

impl Store {
    pub(crate) fn qualification_observation(
        &self,
        auth: AuthContext,
        job: JobId,
    ) -> Result<Vec<u8>, CoreError> {
        self.request(|reply| {
            Command::Execution(ExecutionCommand::ReadQualification(auth, job, reply))
        })
    }

    pub(crate) fn stage_qualification_observation(
        &self,
        launch: LaunchRecord,
        observation: CollectedObservation,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.request_before(deadline, |reply| {
            Command::Execution(ExecutionCommand::StageQualification(
                launch,
                Box::new(observation),
                reply,
            ))
        })
    }
}

pub(super) fn stage(
    db: &Connection,
    live: &mut LiveAttempts,
    launch: LaunchRecord,
    collected: CollectedObservation,
    deadline: Option<&WriteDeadline>,
) -> Result<(), CoreError> {
    let attempt = &launch.attempt;
    if !live.contains(&attempt.attempt_id) {
        return Err(CoreError::Conflict);
    }
    let tx = sql(db.unchecked_transaction())?;
    let facts = read_attempt(&tx, attempt)?;
    if !matches!(facts.state.as_str(), "running" | "cancel_requested") || facts.cleanup != "pending"
    {
        return Err(CoreError::Conflict);
    }
    let recorded: Option<String> = sql(tx.query_row(
        "SELECT native_identity_json FROM job_attempts WHERE attempt_id=?1",
        [&attempt.attempt_id],
        |row| row.get(0),
    ))?;
    if recorded.is_none() || recorded != encode(&launch.identity) {
        return Err(CoreError::Conflict);
    }
    let identity = schema::read_identity(&tx)?;
    let observation = LaunchObservation {
        installation_id: identity.installation_id,
        instance_id: identity.instance_id,
        job_id: attempt.job_id.clone(),
        attempt_id: attempt.attempt_id.clone(),
        launch_id: ContentDigest::parse(
            conformance_launch_id(&launch.identity)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
        .map_err(|_| CoreError::Conflict)?,
        candidate_identity: collected.target.candidate,
        host_scope: collected.target.host_scope,
        offline_guard: collected.offline_guard,
        cancel_acknowledged: collected.cancel_acknowledged,
        native_cleanup: collected.native_cleanup,
        complete: collected.complete,
    };
    let bytes = serde_json::to_vec(&serde_json::json!({
        "observation_version": "1.0", "available": true,
        "unavailable_reason": null, "observation": observation,
    }))
    .map_err(|_| CoreError::Conflict)?;
    sql(tx.commit())?;
    if bytes.len() > OBSERVATION_BYTES_MAX {
        return Ok(());
    }
    control_commit(deadline)?;
    let pending = &mut live.qualification.pending;
    let now = Instant::now();
    pending.retain(|_, record| record.expires.is_none_or(|at| at > now));
    if pending.len() >= RETENTION_LIMIT || pending.contains_key(&attempt.attempt_id) {
        return Err(CoreError::Busy);
    }
    pending.insert(
        attempt.attempt_id.clone(),
        Pending {
            bytes,
            reclamation_window: collected.reclamation_window,
            expires: None,
        },
    );
    Ok(())
}

impl QualificationObservations {
    pub(super) fn read(&self, state: &str, attempt_id: Option<&str>) -> Vec<u8> {
        let reason = match (state, attempt_id) {
            ("queued", _) | ("canceled", None) => "not_launched",
            ("running" | "cancel_requested", _) => "in_progress",
            (_, Some(id)) => {
                if let Some((_, bytes)) = self.retained.iter().find(|(attempt, _)| attempt == id) {
                    return bytes.clone();
                }
                if self.never_launched.iter().any(|attempt| attempt == id) {
                    "not_launched"
                } else {
                    "not_retained"
                }
            }
            _ => "not_retained",
        };
        format!("{{\"observation_version\":\"1.0\",\"available\":false,\"unavailable_reason\":\"{reason}\",\"observation\":null}}").into_bytes()
    }

    pub(super) fn awaiting_reclamation(&mut self, attempt: &AttemptRef) {
        if let Some(record) = self.pending.get_mut(&attempt.attempt_id) {
            record
                .expires
                .get_or_insert_with(|| Instant::now() + record.reclamation_window);
        }
    }

    pub(super) fn discard(&mut self, attempt: &AttemptRef) {
        self.pending.remove(&attempt.attempt_id);
    }

    pub(super) fn finalize(&mut self, attempt: &AttemptRef, never_launched: bool) {
        let staged = self.pending.remove(&attempt.attempt_id);
        if never_launched {
            if self.never_launched.len() == RETENTION_LIMIT {
                self.never_launched.pop_front();
            }
            self.never_launched.push_back(attempt.attempt_id.clone());
        } else if let Some(staged) =
            staged.filter(|record| record.expires.is_none_or(|at| at > Instant::now()))
        {
            if self.retained.len() == RETENTION_LIMIT {
                self.retained.pop_front();
            }
            self.retained
                .push_back((attempt.attempt_id.clone(), staged.bytes));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualification_observation_fifo_and_tombstones_are_independently_bounded() {
        let mut cache = QualificationObservations::default();
        let mut attempt = AttemptRef {
            job_id: JobId::parse(format!("job_{}", "1".repeat(32))).unwrap(),
            attempt_id: String::new(),
            session_id: String::new(),
            grant_id: String::new(),
        };
        for index in 0..=RETENTION_LIMIT {
            attempt.attempt_id = format!("att_{index:032x}");
            cache.pending.insert(
                attempt.attempt_id.clone(),
                Pending {
                    bytes: vec![b'x'],
                    reclamation_window: Duration::ZERO,
                    expires: None,
                },
            );
            cache.finalize(&attempt, false);
        }
        let id = attempt.attempt_id.clone();
        for index in 0..=RETENTION_LIMIT {
            attempt.attempt_id = format!("att_{:032x}", 2 * RETENTION_LIMIT + index);
            cache.finalize(&attempt, true);
        }
        assert_eq!(cache.never_launched.len(), RETENTION_LIMIT);
        assert_eq!(cache.retained.len(), RETENTION_LIMIT);
        assert_eq!(cache.read("failed", Some(&id)), b"x");
        let evicted = cache.read("failed", Some("att_00000000000000000000000000000000"));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&evicted).unwrap()["unavailable_reason"],
            "not_retained"
        );
    }
}
