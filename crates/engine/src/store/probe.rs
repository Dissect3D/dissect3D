//! Test-support observations. Only fixed commands on disposable roots.

use super::*;
use crate::domain::resources::{DeviceSample, SampledMemory};
use crate::policy::AllocationPolicy;
use allocations::{AllocationId, NewIdleAllocation};
use dissect3d_api::EnrollmentId;
use dissect3d_platform::RootPurpose;
use serde_json::{Value, json};

mod challenge;

const CLIENT: &str = "cli_55555555555555555555555555555555";

type Observation = Result<Value, CoreError>;

pub(super) enum Probe {
    SeedAttempt(String),
    Claim {
        slot: usize,
        attempt: String,
        existing: bool,
        id: Option<AllocationId>,
    },
    ClaimFourthSlot(AllocationId),
    InterruptedMemberCount,
    Challenge(String),
    ReadEffects,
}

/// Run a fixed Store scenario. Only recovery may reopen a previously seeded root.
pub async fn observe_store(
    verb: &str,
    path: &Path,
    case: Option<&str>,
) -> Result<Value, Box<dyn std::error::Error>> {
    if !path.is_absolute() {
        return Err("absolute fixture root required".into());
    }

    let marker = path.join("seed.fixture");
    if verb == "recover-authority" && case.is_none() && std::fs::read(&marker)? == b"disposable-v5"
    {
        return match open(path, &CorePolicy::default()) {
            Err(CoreError::StoreIncompatible) => {
                Ok(json!({"outcome":"refused","grants":[],"dispatches":0}))
            }
            _ => Err("expected pre-session refusal".into()),
        };
    }

    if path.try_exists()? {
        return Err("fresh root required".into());
    }

    match (verb, case) {
        ("seed-v5", None) => {
            let value = crate::execution::boundary_probe::seed_store(path).await?;
            std::io::Write::write_all(&mut std::fs::File::create_new(marker)?, b"disposable-v5")?;
            Ok(value)
        }
        ("exercise-invariant", Some(case)) => {
            exercise(path, case).map_err(|e| format!("{case}: {e:?}").into())
        }
        _ => Err("unsupported witness".into()),
    }
}

fn open(path: &Path, policy: &CorePolicy) -> Result<Store, CoreError> {
    let root = OwnedRoot::open(path, RootPurpose::EngineData).map_err(CoreError::Platform)?;
    let lease = AuthorityLease::acquire(&root).map_err(CoreError::Platform)?;
    Store::open(root, lease, policy)
}

fn exercise(path: &Path, case: &str) -> Observation {
    let policy = CorePolicy {
        allocations: AllocationPolicy::from_capacity(
            std::num::NonZeroUsize::new(3).ok_or(CoreError::Conflict)?,
        ),
        ..Default::default()
    };
    OwnedRoot::create_private(path, RootPurpose::EngineData).map_err(CoreError::Platform)?;
    let store = open(path, &policy)?;
    let result = match case {
        "three-standalone-and-unload" => capacity(&store)?,
        "held-device" | "job-attempt" | "resource-reservation" => race(&store, case)?,
        other => {
            let accepted = ask(&store, Probe::Challenge(other.into()))?;
            drop(store);
            let mut observed = ask(&open(path, &policy)?, Probe::ReadEffects)?;
            observed["accepted"] = accepted;
            return Ok(observed);
        }
    };
    drop(store);
    let reopened = open(path, &policy)?;
    if case == "three-standalone-and-unload" && ask(&reopened, Probe::InterruptedMemberCount)? != 3
    {
        return Err(CoreError::InvalidStore);
    }
    Ok(result)
}

fn ask(store: &Store, probe: Probe) -> Observation {
    store.request(|reply| Command::StoreProbe(probe, reply))
}

fn sample(slot: usize) -> DeviceSample {
    let now = Instant::now();
    DeviceSample {
        device_id: format!("mps:{slot}"),
        memory: SampledMemory::Unified,
        started: now,
        observed: now,
    }
}

fn allocation() -> Result<AllocationId, CoreError> {
    AllocationId::parse(&random_id("alc_")?).ok_or(CoreError::Conflict)
}

fn enroll(store: &Store) -> Result<(ClientId, TokenDigest), CoreError> {
    let identity = store.identity()?;
    let client = ClientId::parse(CLIENT).map_err(|_| CoreError::Conflict)?;
    let digest = TokenDigest::new([5; 32]);
    store.enroll(VerifiedEnrollment::new_submission_access(
        current_owner_identity().map_err(CoreError::Platform)?,
        identity.installation_id,
        identity.instance_id,
        EnrollmentId::parse(random_id("enr_")?).map_err(|_| CoreError::Conflict)?,
        client.clone(),
        digest.clone(),
    ))?;
    Ok((client, digest))
}

fn capacity(store: &Store) -> Observation {
    use unload_release::{UnloadAcceptance, UnloadMatch};
    let (client, digest) = enroll(store)?;
    let id = store.identity()?;
    store.authorize_resource_management(reauthorization::VerifiedAuthorization {
        owner: current_owner_identity().map_err(CoreError::Platform)?,
        installation_id: id.installation_id,
        instance_id: id.instance_id,
        client_id: client.clone(),
        token_digest: digest.clone(),
        authorization_id: random_id("aut_")?,
    })?;
    let auth = store.authenticate(client, digest)?;
    for slot in 0..3 {
        store.prepare_idle_allocation(idle(slot))?;
    }
    let rejected = allocation()?;
    if !matches!(
        ask(store, Probe::ClaimFourthSlot(rejected.clone())),
        Err(CoreError::LimitReached)
    ) {
        return Err(CoreError::Conflict);
    }

    let UnloadAcceptance::Created {
        record, started, ..
    } = store.accept_unload_operation(
        &auth,
        IdempotencyKey::parse("all").map_err(|_| CoreError::Conflict)?,
        crate::domain::operations::UnloadTargetRecord::AllLoaded,
        UnloadMatch::default(),
    )?
    else {
        return Err(CoreError::Conflict);
    };

    Ok(json!({
        "committed": started.iter().map(AllocationId::as_str).collect::<Vec<_>>(),
        "rejected": rejected.as_str(),
        "unload_operation": record.operation_id.as_str(),
    }))
}

fn idle(slot: usize) -> NewIdleAllocation {
    NewIdleAllocation {
        model_id: "fixture".into(),
        profile_ref: "profile".into(),
        tracked_bytes: None,
        sample: sample(slot),
    }
}

fn race(store: &Store, case: &str) -> Observation {
    enroll(store)?;
    let shared_attempt = case == "job-attempt";
    let attempt = random_id("att_")?;
    if shared_attempt {
        ask(store, Probe::SeedAttempt(attempt.clone()))?;
    }

    // Both clients reach the gate before either can submit its claim.
    let gate = std::sync::Barrier::new(2);
    let contender = |slot| -> Result<_, CoreError> {
        let attempt = if shared_attempt {
            attempt.clone()
        } else {
            random_id("att_")?
        };
        let id = (case != "resource-reservation")
            .then(allocation)
            .transpose()?;
        let key = id
            .as_ref()
            .map_or(attempt.clone(), |i| i.as_str().to_owned());
        Ok((
            key,
            Probe::Claim {
                slot,
                attempt,
                existing: shared_attempt,
                id,
            },
        ))
    };
    let inputs = [contender(0)?, contender(1)?];

    thread::scope(|scope| {
        let handles = inputs.map(|(key, command)| {
            scope.spawn(|| {
                gate.wait();
                (key, ask(store, command))
            })
        });

        let mut committed = None;
        let mut rejected = None;
        for handle in handles {
            let (key, result) = handle.join().map_err(|_| CoreError::Conflict)?;
            match result {
                Ok(_) => committed = Some(key),
                Err(CoreError::Busy) => rejected = Some(key),
                Err(e) => return Err(e),
            }
        }

        Ok(json!({
            "committed": committed.ok_or(CoreError::Conflict)?,
            "rejected": rejected.ok_or(CoreError::Conflict)?,
        }))
    })
}

impl Probe {
    pub(super) fn run(self, db: &mut Connection, policy: AllocationPolicy) -> Observation {
        match self {
            Self::ClaimFourthSlot(id) => {
                allocations::prepare_idle(db, &idle(3), policy, id).map(|_| Value::Null)
            }
            Self::InterruptedMemberCount => {
                let query = "SELECT count(*)
                     FROM unload_operation_allocations
                     JOIN core_operations USING(operation_id)
                     WHERE state='interrupted'";
                sql(db.query_row(query, [], |r| r.get::<_, i64>(0))).map(Value::from)
            }
            Self::Challenge(case) => challenge::exercise(db, &case),
            Self::ReadEffects => challenge::observe(db),
            command => {
                let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
                match command {
                    Self::SeedAttempt(attempt) => seed_attempt(&tx, &attempt, 1)?,
                    Self::Claim {
                        slot,
                        attempt,
                        existing,
                        id,
                    } => {
                        if !existing {
                            seed_attempt(&tx, &attempt, slot + 1)?;
                        }
                        if let Some(id) = id {
                            allocations::claim_for_probe(
                                &tx,
                                id,
                                &attempt,
                                &sample(if existing { slot } else { 0 }),
                            )?;
                        } else {
                            execution::reserve_key(&tx, &attempt, "cpu:0")?;
                        }
                    }
                    _ => return Err(CoreError::Conflict),
                }
                sql(tx.commit())?;
                Ok(Value::Null)
            }
        }
    }
}

fn seed_attempt(tx: &Transaction<'_>, attempt: &str, seq: usize) -> Result<(), CoreError> {
    let job = random_id("job_")?;
    sql(tx.execute(
        "INSERT INTO jobs VALUES(?1,?2,?3,1,'{}','verified')",
        rusqlite::params![
            job,
            CLIENT,
            i64::try_from(seq).map_err(|_| CoreError::Conflict)?
        ],
    ))?;
    sql(tx.execute(
        "INSERT INTO job_execution(job_id, snapshot_revision, state, phase, cleanup_status,
             updated_at_ms)
         VALUES(?1, 1, 'running', 'launching', 'pending', 1)",
        [&job],
    ))?;
    sql(tx.execute(
        "INSERT INTO job_attempts(attempt_id, job_id, instance_id, session_id, grant_id,
             dispatched_at_ms, cleanup_status)
         SELECT ?1, ?2, instance_id, ?3, ?4, 1, 'pending'
         FROM service_sessions
         WHERE termination='active'",
        [attempt, &job, &random_id("ses_")?, &random_id("grt_")?],
    ))?;
    Ok(())
}
