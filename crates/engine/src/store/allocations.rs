//! Durable accelerator allocations and unload membership.
//!
//! Job-bound allocations share the attempt's launch identity. Standalone idle
//! grants carry their own. Discrete grants use a private physical key and
//! unified grants use the existing slot.
use super::cleanup::{AttemptRef, CleanupEvidence};
use super::launch_identity::{CleanupBasis, encode};
use super::*;
use crate::domain::resources::{
    DeviceSample, PhysicalDeviceId, SampledMemory, effective_free_bytes, memory_has_reclaimed,
    vram_is_insufficient,
};
use dissect3d_api::MemoryModel;

mod recovery;
use recovery::recovery_page;

use crate::policy::AllocationPolicy;
/// Most rows one recovery read returns.
pub(crate) const RECOVERY_PAGE: usize = 32;

/// Create the allocation and unload-membership tables during Store initialization.
pub(super) fn add_allocation_tables(tx: &Transaction<'_>) -> Result<(), CoreError> {
    sql(tx.execute_batch(
        "CREATE TABLE accelerator_allocations (
            allocation_id TEXT PRIMARY KEY
                CHECK(length(allocation_id)=36 AND substr(allocation_id,1,4)='alc_'),
            origin TEXT NOT NULL CHECK(origin IN ('job','standalone')),
            attempt_id TEXT REFERENCES job_attempts(attempt_id),
            model_id TEXT NOT NULL CHECK(length(model_id) BETWEEN 1 AND 128),
            profile_ref TEXT CHECK(profile_ref IS NULL OR length(profile_ref) BETWEEN 1 AND 512),
            device_id TEXT NOT NULL CHECK(length(device_id)>0),
            device_key TEXT NOT NULL CHECK(length(device_key) BETWEEN 1 AND 64),
            memory_model TEXT NOT NULL,
            baseline_total_bytes INTEGER CHECK(baseline_total_bytes IS NULL
                OR (typeof(baseline_total_bytes)='integer' AND baseline_total_bytes>0)),
            baseline_free_bytes INTEGER CHECK(baseline_free_bytes IS NULL
                OR (typeof(baseline_free_bytes)='integer' AND baseline_free_bytes>=0)),
            tracked_bytes INTEGER CHECK(tracked_bytes IS NULL
                OR (typeof(tracked_bytes)='integer' AND tracked_bytes>=0)),
            launch_nonce TEXT CHECK(launch_nonce IS NULL OR length(launch_nonce)=32),
            launch_identity_json TEXT
                CHECK(launch_identity_json IS NULL OR length(launch_identity_json)<=1024),
            occupied_total_bytes INTEGER CHECK(occupied_total_bytes IS NULL
                OR (typeof(occupied_total_bytes)='integer' AND occupied_total_bytes>0)),
            occupied_free_bytes INTEGER CHECK(occupied_free_bytes IS NULL
                OR (typeof(occupied_free_bytes)='integer' AND occupied_free_bytes>=0)),
            reclaimed_free_bytes INTEGER CHECK(reclaimed_free_bytes IS NULL
                OR (typeof(reclaimed_free_bytes)='integer' AND reclaimed_free_bytes>=0)),
            state TEXT NOT NULL CHECK(state IN ('held','fault','released')),
            reason TEXT CHECK(reason IS NULL OR length(reason) BETWEEN 1 AND 128),
            disposition TEXT CHECK(disposition IS NULL
                OR disposition IN ('reclaimed','never_launched','native_confirmed')),
            created_at_ms INTEGER NOT NULL,
            CHECK((origin='standalone')=(attempt_id IS NULL)),
            CHECK((origin='standalone')=(launch_nonce IS NOT NULL)),
            CHECK(origin='standalone' OR launch_identity_json IS NULL),
            CHECK((origin='standalone')=(profile_ref IS NOT NULL)),
            CHECK((state='released')=(disposition IS NOT NULL)),
            CHECK(state<>'fault' OR reason IS NOT NULL)
         );
         CREATE INDEX accelerator_allocations_held
            ON accelerator_allocations(device_key) WHERE state<>'released';
         CREATE INDEX accelerator_allocations_job
            ON accelerator_allocations(attempt_id) WHERE origin='job';
         CREATE INDEX accelerator_allocations_attempt ON accelerator_allocations(attempt_id);
         CREATE TABLE unload_operation_allocations (
            operation_id TEXT NOT NULL REFERENCES core_operations(operation_id),
            allocation_id TEXT NOT NULL REFERENCES accelerator_allocations(allocation_id),
            PRIMARY KEY(operation_id,allocation_id)
         );
         CREATE INDEX unload_operation_allocations_member
            ON unload_operation_allocations(allocation_id);",
    ))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Typed records.

/// A Store-assigned, never reused allocation identity (`alc_` + 32 hex).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct AllocationId(String);
impl AllocationId {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let hex = value.strip_prefix("alc_")?;
        (hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(value.to_owned()))
    }
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
    /// The owned per-allocation directory, under the engine root, that a
    /// standalone macOS guardian verdict lives in.
    pub(crate) fn locator(&self) -> Result<RelativePath, CoreError> {
        RelativePath::parse(format!("allocations/{}", self.0)).map_err(CoreError::Platform)
    }
}

/// Fresh evidence for one device of a job dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DispatchEvidence {
    /// The canonical model the job loads.
    pub(crate) model_id: String,
    /// A sample taken by this dispatch, for one of its requested devices.
    pub(crate) sample: DeviceSample,
    pub(crate) deadline: Instant,
    pub(crate) required_bytes: Option<u64>,
    pub(crate) tracked_on_device: u64,
}

/// What a dispatch or idle preparation granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AllocationGrant {
    pub(crate) allocation_id: AllocationId,
    pub(crate) device_id: String,
    pub(crate) memory_model: MemoryModel,
    /// `(total, free)` bytes for a discrete grant.
    pub(crate) baseline: Option<(u64, u64)>,
    pub(crate) physical_id: Option<PhysicalDeviceId>,
    pub(crate) tracked_bytes: Option<u64>,
}

/// A standalone idle grant to prepare.
#[derive(Clone, Debug)]
pub(crate) struct NewIdleAllocation {
    pub(crate) model_id: String,
    /// The exact profile, so discovery can rebuild its loaded status.
    pub(crate) profile_ref: String,
    pub(crate) sample: DeviceSample,
    /// Known reserved bytes for the controlled device, if supplied.
    pub(crate) tracked_bytes: Option<u64>,
}

/// A prepared standalone grant and the nonce its launch must carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdleGrant {
    pub(crate) grant: AllocationGrant,
    pub(crate) launch_nonce: [u8; 16],
}

/// How a standalone idle grant ends.
#[derive(Debug)]
pub(crate) enum IdleRelease {
    /// Native whole-tree evidence for the recorded launch identity.
    Confirmed(CleanupEvidence),
    /// No process was created: no launch identity may be recorded.
    NeverLaunched,
    /// Termination or reclamation uncertain: the hold stays (safe code).
    Fault(String),
}

/// One unresolved allocation, as restart reconciliation reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AllocationRecovery {
    pub(crate) allocation_id: AllocationId,
    pub(crate) origin: &'static str,
    pub(crate) attempt_id: Option<String>,
    pub(crate) device_id: String,
    pub(crate) memory_model: MemoryModel,
    pub(crate) state: &'static str,
    pub(crate) launch_nonce: Option<[u8; 16]>,
    pub(crate) launch_identity: Option<dissect3d_platform::WorkerIdentity>,
    /// A sealed occupied anchor exists for restart recovery.
    pub(crate) anchored: bool,
    pub(crate) locator: RelativePath,
    /// The original grant and evidence used for recovery.
    pub(crate) grant: AllocationGrant,
    /// Free bytes of the sealed occupied anchor.
    pub(crate) occupied_free: Option<u64>,
    /// The recorded fault reason, if any.
    pub(crate) reason: Option<String>,
    pub(crate) profile_ref: Option<String>,
}

/// Rebuild a stored grant; a malformed row is a corrupt store.
fn stored_grant(
    id: &str,
    device_id: String,
    key: &str,
    model: &str,
    baseline: (Option<i64>, Option<i64>),
    tracked: Option<i64>,
) -> Result<AllocationGrant, CoreError> {
    let unsigned = |value: Option<i64>| -> Result<Option<u64>, CoreError> {
        value
            .map(|v| u64::try_from(v).map_err(|_| CoreError::InvalidStore))
            .transpose()
    };
    let (memory_model, physical_id, baseline) = match model {
        "discrete_vram" if has_device_ordinal(&device_id, "cuda:") => {
            let physical = key
                .strip_prefix("physical:")
                .and_then(PhysicalDeviceId::parse)
                .ok_or(CoreError::InvalidStore)?;
            let baseline = unsigned(baseline.0)?
                .zip(unsigned(baseline.1)?)
                .ok_or(CoreError::InvalidStore)?;
            if baseline.0 == 0 || baseline.1 > baseline.0 {
                return Err(CoreError::InvalidStore);
            }
            (MemoryModel::DiscreteVram, Some(physical), Some(baseline))
        }
        "unified_memory"
            if has_device_ordinal(&device_id, "mps:")
                && key == device_id
                && baseline == (None, None) =>
        {
            (MemoryModel::UnifiedMemory, None, None)
        }
        _ => return Err(CoreError::InvalidStore),
    };
    Ok(AllocationGrant {
        allocation_id: AllocationId::parse(id).ok_or(CoreError::InvalidStore)?,
        device_id,
        memory_model,
        baseline,
        physical_id,
        tracked_bytes: unsigned(tracked)?,
    })
}

fn model_text(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && value.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn physical_reservation_key(physical_id: &PhysicalDeviceId) -> String {
    format!("physical:{}", physical_id.as_str())
}

/// The device's private key and validated memory values.
struct Keyed {
    physical_id: Option<PhysicalDeviceId>,
    tracked_bytes: Option<u64>,
    device_id: String,
    key: String,
    memory_model: MemoryModel,
    baseline: Option<(u64, u64)>,
}

fn has_device_ordinal(device: &str, kind: &str) -> bool {
    device
        .strip_prefix(kind)
        .is_some_and(|i| !i.is_empty() && i.len() <= 3 && i.bytes().all(|b| b.is_ascii_digit()))
}

fn keyed(sample: &DeviceSample) -> Result<Keyed, CoreError> {
    match &sample.memory {
        SampledMemory::Discrete {
            physical_id,
            total_bytes,
            free_bytes,
        } if has_device_ordinal(&sample.device_id, "cuda:")
            && *total_bytes > 0
            && free_bytes <= total_bytes =>
        {
            i64::try_from(*total_bytes).map_err(|_| CoreError::Conflict)?;
            Ok(Keyed {
                physical_id: Some(physical_id.clone()),
                tracked_bytes: None,
                device_id: sample.device_id.clone(),
                key: physical_reservation_key(physical_id),
                memory_model: sample.memory.memory_model(),
                baseline: Some((*total_bytes, *free_bytes)),
            })
        }
        SampledMemory::Unified if has_device_ordinal(&sample.device_id, "mps:") => Ok(Keyed {
            physical_id: None,
            tracked_bytes: None,
            device_id: sample.device_id.clone(),
            key: sample.device_id.clone(),
            memory_model: sample.memory.memory_model(),
            baseline: None,
        }),
        _ => Err(CoreError::Conflict),
    }
}
fn model_name(model: MemoryModel) -> &'static str {
    match model {
        MemoryModel::DiscreteVram => "discrete_vram",
        MemoryModel::UnifiedMemory => "unified_memory",
    }
}

/// Check durable holds even if the device has disappeared from live inventory.
fn check_free(tx: &Transaction<'_>, key: &str, discrete: bool) -> Result<(), CoreError> {
    // An unbound CUDA ordinal could refer to any physical GPU.
    let held: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM accelerator_allocations WHERE device_key=?1 AND state<>'released')
         OR EXISTS(SELECT 1 FROM resource_reservations WHERE released=0
                   AND (resource_id=?1 OR (?2 AND resource_id LIKE 'cuda:%')))",
        rusqlite::params![key, discrete],
        |row| row.get(0),
    ))?;
    if held {
        return Err(CoreError::Busy);
    }
    Ok(())
}

fn insert_allocation(
    tx: &Transaction<'_>,
    id: AllocationId,
    attempt: Option<&str>,
    model_id: &str,
    profile_ref: Option<&str>,
    nonce: Option<&str>,
    keyed: &Keyed,
) -> Result<AllocationGrant, CoreError> {
    check_free(
        tx,
        &keyed.key,
        keyed.memory_model == MemoryModel::DiscreteVram,
    )?;
    if let Some(attempt) = attempt {
        // Releasing a device does not let a retained attempt claim a second grant.
        let used: bool = sql(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM accelerator_allocations
                           WHERE origin='job' AND attempt_id=?1)",
            [attempt],
            |row| row.get(0),
        ))?;
        if used {
            return Err(CoreError::Busy);
        }
    }
    let origin = if attempt.is_some() {
        "job"
    } else {
        "standalone"
    };
    let (total, free) = keyed
        .baseline
        .map(|(t, f)| (Some(t as i64), Some(f as i64)))
        .unwrap_or((None, None));
    sql(tx.execute(
        "INSERT INTO accelerator_allocations(allocation_id,origin,attempt_id,model_id,profile_ref,
            device_id,device_key,memory_model,baseline_total_bytes,baseline_free_bytes,launch_nonce,
            state,created_at_ms,tracked_bytes)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'held',?12,?13)",
        rusqlite::params![
            id.as_str(),
            origin,
            attempt,
            model_id,
            profile_ref,
            keyed.device_id,
            keyed.key,
            model_name(keyed.memory_model),
            total,
            free,
            nonce,
            now_ms()?,
            keyed
                .tracked_bytes
                .map(i64::try_from)
                .transpose()
                .map_err(|_| CoreError::Conflict)?
        ],
    ))?;
    Ok(AllocationGrant {
        allocation_id: id,
        device_id: keyed.device_id.clone(),
        memory_model: keyed.memory_model,
        baseline: keyed.baseline,
        physical_id: keyed.physical_id.clone(),
        tracked_bytes: keyed.tracked_bytes,
    })
}

/// Exercise the same insertion guard with preassigned contender identities.
#[cfg(feature = "test-support")]
pub(super) fn claim_for_probe(
    tx: &Transaction<'_>,
    id: AllocationId,
    attempt: &str,
    sample: &DeviceSample,
) -> Result<(), CoreError> {
    let device = keyed(sample)?;
    insert_allocation(tx, id, Some(attempt), "fixture", None, None, &device)?;
    super::execution::reserve_key(tx, attempt, &device.key)
}

/// The reservation key and allocation of a job dispatch, inside its
/// transaction. Without evidence the existing ordinal reservations are kept
/// (accounting-only), but never beside a held evidence-backed grant.
pub(super) struct DispatchGrant {
    /// `(public resource id, reservation key)` in request order.
    pub(super) keys: Vec<(String, String)>,
    pub(super) grant: Option<AllocationGrant>,
}
pub(super) fn grant_job(
    tx: &Transaction<'_>,
    attempt: &str,
    resources: &[String],
    evidence: Option<&DispatchEvidence>,
    headroom: u64,
) -> Result<DispatchGrant, CoreError> {
    let Some(evidence) = evidence else {
        // Dispatch checks each mapped key at reservation time, including
        // accounting-only ordinals that could alias a held physical device.
        return Ok(DispatchGrant {
            keys: resources.iter().map(|r| (r.clone(), r.clone())).collect(),
            grant: None,
        });
    };
    let mut keyed = keyed(&evidence.sample)?;
    keyed.tracked_bytes = evidence.required_bytes;
    if let Some((total, free)) = keyed.baseline
        && vram_is_insufficient(
            evidence.required_bytes,
            effective_free_bytes(Some(total), Some(free), evidence.tracked_on_device),
            headroom,
        )
    {
        return Err(CoreError::Conflict);
    }
    // One evidenced accelerator per attempt in this slice.
    let accelerators = resources
        .iter()
        .filter(|r| r.starts_with("cuda:") || r.starts_with("mps:"))
        .collect::<Vec<_>>();
    if !model_text(&evidence.model_id, 128) || accelerators != [&keyed.device_id] {
        return Err(CoreError::Conflict);
    }
    let grant = insert_allocation(
        tx,
        AllocationId(random_id("alc_")?),
        Some(attempt),
        &evidence.model_id,
        None,
        None,
        &keyed,
    )?;
    let keys = resources
        .iter()
        .map(|r| {
            let key = if *r == keyed.device_id {
                keyed.key.clone()
            } else {
                r.clone()
            };
            (r.clone(), key)
        })
        .collect();
    Ok(DispatchGrant {
        keys,
        grant: Some(grant),
    })
}

// ---------------------------------------------------------------------------
// Cleanup integration (the single writer stays `cleanup::write_cleanup_facts`).

/// Allocation facts for one attempt's cleanup write, before its reservations
/// change. Confirmation requires a qualifying sample for the same allocation
/// after termination and otherwise rejects before any write.
pub(super) fn settle_for_cleanup(
    tx: &Transaction<'_>,
    attempt: &AttemptRef,
    basis: CleanupBasis<'_>,
) -> Result<(), CoreError> {
    let mut statement = sql(tx.prepare(
        "SELECT allocation_id FROM accelerator_allocations WHERE attempt_id=?1 AND state<>'released' LIMIT 2",
    ))?;
    let mut rows = sql(statement.query([attempt.attempt_id.as_str()]))?;
    if let Some(record) = sql(rows.next())? {
        let id: String = sql(record.get(0))?;
        if sql(rows.next())?.is_some() {
            return Err(CoreError::InvalidStore);
        }
        drop(rows);
        let row = read_row(
            tx,
            &AllocationId::parse(&id).ok_or(CoreError::InvalidStore)?,
        )?;
        let Row {
            origin,
            device_key: key,
            memory_model: model,
            baseline_total: total,
            baseline_free: free,
            tracked,
            ..
        } = row;
        let occupied = row.occupied.map(|(_, free)| free);
        let (disposition, reclaimed) = match (basis, origin.as_str(), model.as_str()) {
            (CleanupBasis::Fault(reason), _, _) => {
                sql(tx.execute(
                    "UPDATE accelerator_allocations SET state='fault',reason=?2 WHERE allocation_id=?1",
                    rusqlite::params![id, reason],
                ))?;
                return Ok(());
            }
            (CleanupBasis::NeverLaunched, _, _) => ("never_launched", None),
            (CleanupBasis::Confirmed(evidence), _, "discrete_vram") => {
                let occupied = occupied.zip(tracked).and_then(|(free, tracked)| {
                    Some((u64::try_from(free).ok()?, u64::try_from(tracked).ok()?))
                });
                let reclaimed = reclaimed_free(&key, total, free, occupied, evidence.reclamation())
                    .ok_or(CoreError::Conflict)?;
                ("reclaimed", Some(reclaimed))
            }
            (CleanupBasis::Confirmed(evidence), _, "unified_memory")
                if unified_observed(evidence, &key) =>
            {
                ("native_confirmed", None)
            }
            (CleanupBasis::Confirmed(_), _, _) => return Err(CoreError::Conflict),
        };
        sql(tx.execute(
            "UPDATE accelerator_allocations SET state='released',disposition=?2,
                    reclaimed_free_bytes=?3
             WHERE allocation_id=?1",
            rusqlite::params![id, disposition, reclaimed],
        ))?;
    }
    Ok(())
}

fn unified_observed(evidence: &CleanupEvidence, slot: &str) -> bool {
    evidence.reclamation().is_some_and(|sample| {
        sample.device_id == slot && matches!(sample.memory, SampledMemory::Unified)
    })
}

/// The reclaimed free bytes, if `sample` is a qualifying reading of the
/// grant's own GPU: same physical key and total, and free within
/// `min(64 MiB, total / 20)` of the baseline.
fn reclaimed_free(
    key: &str,
    baseline_total: Option<i64>,
    baseline_free: Option<i64>,
    occupied: Option<(u64, u64)>,
    sample: Option<&DeviceSample>,
) -> Option<i64> {
    let SampledMemory::Discrete {
        physical_id,
        total_bytes,
        free_bytes,
    } = &sample?.memory
    else {
        return None;
    };
    let (total, free) = (
        i64::try_from(*total_bytes).ok()?,
        i64::try_from(*free_bytes).ok()?,
    );
    if key != format!("physical:{}", physical_id.as_str())
        || Some(total) != baseline_total
        || free > total
    {
        return None;
    }
    memory_has_reclaimed(
        *total_bytes,
        u64::try_from(baseline_free?).ok()?,
        *free_bytes,
        occupied,
    )
    .then_some(free)
}

// ---------------------------------------------------------------------------
// Store entry points.

#[derive(Debug)]
pub(super) enum AllocationCommand {
    PrepareIdle(NewIdleAllocation, SyncSender<Result<IdleGrant, CoreError>>),
    IdleLaunch(
        AllocationId,
        dissect3d_platform::WorkerIdentity,
        SyncSender<Result<(), CoreError>>,
    ),
    Anchor(
        AllocationId,
        DeviceSample,
        SyncSender<Result<(), CoreError>>,
    ),
    ReleaseIdle(AllocationId, IdleRelease, SyncSender<Result<(), CoreError>>),
    ReleaseRecoveredIdle(AllocationId, IdleRelease, SyncSender<Result<(), CoreError>>),
    Recovery(
        Option<AllocationId>,
        usize,
        SyncSender<Result<Vec<AllocationRecovery>, CoreError>>,
    ),
    Read(
        AllocationId,
        SyncSender<Result<Option<AllocationRecovery>, CoreError>>,
    ),
}

impl Store {
    /// Grant a standalone idle allocation from a fresh sample within the host policy.
    pub(crate) fn prepare_idle_allocation(
        &self,
        request: NewIdleAllocation,
    ) -> Result<IdleGrant, CoreError> {
        self.allocation(|reply| AllocationCommand::PrepareIdle(request, reply))
    }
    /// Bind a standalone grant to its native launch, once, before the worker
    /// may proceed. The identity must carry the grant's nonce.
    pub(crate) fn record_idle_launch(
        &self,
        allocation: AllocationId,
        identity: dissect3d_platform::WorkerIdentity,
    ) -> Result<(), CoreError> {
        self.allocation(|reply| AllocationCommand::IdleLaunch(allocation, identity, reply))
    }
    /// Seal the occupied observation of a held discrete grant, once.
    pub(crate) fn record_occupied_anchor(
        &self,
        allocation: AllocationId,
        sample: DeviceSample,
    ) -> Result<(), CoreError> {
        self.allocation_before(Instant::now() + CONTROL_WRITE_WINDOW, |reply| {
            AllocationCommand::Anchor(allocation, sample, reply)
        })
    }
    /// End a standalone grant. Discrete confirmation needs a qualifying
    /// reclamation sample attached to the evidence after termination.
    pub(crate) fn release_idle_allocation(
        &self,
        allocation: AllocationId,
        release: IdleRelease,
    ) -> Result<(), CoreError> {
        self.release_idle_allocation_before(
            allocation,
            release,
            Instant::now() + CONTROL_WRITE_WINDOW,
        )
    }
    pub(crate) fn release_idle_allocation_before(
        &self,
        allocation: AllocationId,
        release: IdleRelease,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.allocation_before(deadline, |reply| {
            AllocationCommand::ReleaseIdle(allocation, release, reply)
        })
    }
    pub(crate) fn release_recovered_idle_allocation(
        &self,
        allocation: AllocationId,
        release: IdleRelease,
        deadline: Instant,
    ) -> Result<(), CoreError> {
        self.allocation_before(deadline, |reply| {
            AllocationCommand::ReleaseRecoveredIdle(allocation, release, reply)
        })
    }
    /// Unresolved allocations after `after`, by allocation ID.
    pub(crate) fn allocation_recovery_page(
        &self,
        after: Option<AllocationId>,
        limit: usize,
    ) -> Result<Vec<AllocationRecovery>, CoreError> {
        if limit == 0 || limit > RECOVERY_PAGE {
            return Err(CoreError::Conflict);
        }
        self.allocation(|reply| AllocationCommand::Recovery(after, limit, reply))
    }
    /// Read one unreleased allocation before reconciling cleanup.
    pub(crate) fn unreleased_allocation(
        &self,
        allocation: AllocationId,
    ) -> Result<Option<AllocationRecovery>, CoreError> {
        self.unreleased_allocation_before(allocation, Instant::now() + CONTROL_WRITE_WINDOW)
    }
    pub(crate) fn unreleased_allocation_before(
        &self,
        allocation: AllocationId,
        deadline: Instant,
    ) -> Result<Option<AllocationRecovery>, CoreError> {
        self.allocation_before(deadline, |reply| AllocationCommand::Read(allocation, reply))
    }
    fn allocation_before<T>(
        &self,
        deadline: Instant,
        command: impl FnOnce(SyncSender<Result<T, CoreError>>) -> AllocationCommand,
    ) -> Result<T, CoreError> {
        self.request_before(deadline, |reply| Command::Allocation(command(reply)))
    }
    fn allocation<T>(
        &self,
        command: impl FnOnce(SyncSender<Result<T, CoreError>>) -> AllocationCommand,
    ) -> Result<T, CoreError> {
        self.request(|reply| Command::Allocation(command(reply)))
    }
}

/// Allocation commands write no job revision, so they run while stopping:
/// shutdown and recovery must be able to record launches and releases.
pub(super) fn handle(
    db: &mut Connection,
    command: AllocationCommand,
    policy: crate::policy::AllocationPolicy,
    stopping: bool,
    deadline: Option<&WriteDeadline>,
) {
    match command {
        AllocationCommand::PrepareIdle(request, reply) => {
            let result = if stopping {
                Err(CoreError::Busy)
            } else {
                random_id("alc_")
                    .and_then(|id| prepare_idle(db, &request, policy, AllocationId(id)))
            };
            let _ = reply.send(result);
        }
        AllocationCommand::IdleLaunch(id, identity, reply) => {
            let _ = reply.send(idle_launch(db, &id, &identity));
        }
        AllocationCommand::Anchor(id, sample, reply) => {
            let _ = reply.send(anchor(db, &id, &sample, deadline));
        }
        AllocationCommand::ReleaseRecoveredIdle(_, _, reply) if stopping => {
            let _ = reply.send(Err(CoreError::Busy));
        }
        AllocationCommand::ReleaseIdle(id, release, reply)
        | AllocationCommand::ReleaseRecoveredIdle(id, release, reply) => {
            let _ = reply.send(release_idle(db, &id, &release, deadline));
        }
        AllocationCommand::Recovery(after, limit, reply) => {
            let _ = reply.send(recovery_page(db, after.as_ref(), limit, None));
        }
        AllocationCommand::Read(id, reply) => {
            let _ = reply.send(recovery_page(db, None, 1, Some(&id)).map(|mut rows| rows.pop()));
        }
    }
}

fn check_capacity(tx: &Transaction<'_>, policy: AllocationPolicy) -> Result<(), CoreError> {
    let standalone: i64 = sql(tx.query_row(
        "SELECT count(*) FROM accelerator_allocations WHERE origin='standalone' AND state<>'released'",
        [],
        |r| r.get(0),
    ))?;
    if usize::try_from(standalone).map_err(|_| CoreError::InvalidStore)? >= policy.standalone.get()
    {
        return Err(CoreError::LimitReached);
    }
    Ok(())
}

pub(super) fn prepare_idle(
    db: &mut Connection,
    request: &NewIdleAllocation,
    policy: AllocationPolicy,
    id: AllocationId,
) -> Result<IdleGrant, CoreError> {
    let mut keyed = keyed(&request.sample)?;
    if request.tracked_bytes.is_some_and(|required| {
        keyed
            .baseline
            .is_none_or(|(_, free)| required == 0 || required > free)
    }) {
        return Err(CoreError::Conflict);
    }
    keyed.tracked_bytes = request.tracked_bytes;
    if !model_text(&request.model_id, 128) || !model_text(&request.profile_ref, 512) {
        return Err(CoreError::Conflict);
    }
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    check_capacity(&tx, policy)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| CoreError::StoreUnavailable)?;
    let hex = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let grant = insert_allocation(
        &tx,
        id,
        None,
        &request.model_id,
        Some(&request.profile_ref),
        Some(&hex),
        &keyed,
    )?;
    sql(tx.commit())?;
    Ok(IdleGrant {
        grant,
        launch_nonce: nonce,
    })
}

struct Row {
    origin: String,
    device_id: String,
    device_key: String,
    memory_model: String,
    baseline_total: Option<i64>,
    baseline_free: Option<i64>,
    nonce: Option<String>,
    launch: Option<String>,
    occupied: Option<(i64, i64)>,
    tracked: Option<i64>,
    state: String,
}
fn read_row(tx: &Connection, id: &AllocationId) -> Result<Row, CoreError> {
    let row = sql(tx
        .query_row(
            "SELECT origin,device_key,memory_model,baseline_total_bytes,baseline_free_bytes,
                    launch_nonce,launch_identity_json,occupied_total_bytes,occupied_free_bytes,
                    state,tracked_bytes,device_id
             FROM accelerator_allocations WHERE allocation_id=?1",
            [id.as_str()],
            |r| {
                let occupied: (Option<i64>, Option<i64>) = (r.get(7)?, r.get(8)?);
                Ok(Row {
                    origin: r.get(0)?,
                    device_key: r.get(1)?,
                    memory_model: r.get(2)?,
                    baseline_total: r.get(3)?,
                    baseline_free: r.get(4)?,
                    nonce: r.get(5)?,
                    launch: r.get(6)?,
                    occupied: match occupied {
                        (None, None) => None,
                        (Some(total), Some(free))
                            if total > 0
                                && (0..=total).contains(&free)
                                && Some(total) == r.get::<_, Option<i64>>(3)? =>
                        {
                            Some((total, free))
                        }
                        _ => return Err(rusqlite::Error::InvalidQuery),
                    },
                    state: r.get(9)?,
                    tracked: r.get(10)?,
                    device_id: r.get(11)?,
                })
            },
        )
        .optional())?
    .ok_or(CoreError::NotFound)?;
    stored_grant(
        id.as_str(),
        row.device_id.clone(),
        &row.device_key,
        &row.memory_model,
        (row.baseline_total, row.baseline_free),
        row.tracked,
    )?;
    Ok(row)
}

/// Recovery must decode every grant before any hold can be released.
pub(super) fn validate_ledger(db: &Connection) -> Result<(), CoreError> {
    let mut statement = sql(db.prepare("SELECT allocation_id FROM accelerator_allocations"))?;
    let ids = sql(statement.query_map([], |r| r.get::<_, String>(0)))?;
    for id in ids {
        read_row(
            db,
            &AllocationId::parse(&sql(id)?).ok_or(CoreError::InvalidStore)?,
        )?;
    }
    Ok(())
}

fn decode_nonce(hex: &str) -> Option<[u8; 16]> {
    let mut nonce = [0_u8; 16];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(nonce)
}

fn idle_launch(
    db: &mut Connection,
    id: &AllocationId,
    identity: &dissect3d_platform::WorkerIdentity,
) -> Result<(), CoreError> {
    let encoded = encode(identity).ok_or(CoreError::Conflict)?;
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let row = read_row(&tx, id)?;
    let nonce = row.nonce.as_deref().and_then(decode_nonce);
    if row.origin != "standalone" || row.state != "held" || nonce != Some(identity.session_nonce) {
        return Err(CoreError::Conflict);
    }
    match row.launch {
        Some(recorded) if recorded == encoded => Ok(()),
        Some(_) => Err(CoreError::Conflict),
        None => {
            sql(tx.execute(
                "UPDATE accelerator_allocations SET launch_identity_json=?2 WHERE allocation_id=?1",
                rusqlite::params![id.as_str(), encoded],
            ))?;
            sql(tx.commit())
        }
    }
}

/// The sample's discrete counters, if they come from the grant's own GPU
/// with the baseline's total.
fn same_device(row: &Row, sample: &DeviceSample) -> Result<(i64, i64), CoreError> {
    match &sample.memory {
        SampledMemory::Discrete {
            physical_id,
            total_bytes,
            free_bytes,
        } if row.memory_model == "discrete_vram"
            && row.device_key == format!("physical:{}", physical_id.as_str())
            && row.baseline_total == i64::try_from(*total_bytes).ok()
            && free_bytes <= total_bytes =>
        {
            Ok((*total_bytes as i64, *free_bytes as i64))
        }
        _ => Err(CoreError::Conflict),
    }
}

fn anchor(
    db: &mut Connection,
    id: &AllocationId,
    sample: &DeviceSample,
    deadline: Option<&WriteDeadline>,
) -> Result<(), CoreError> {
    let tx = control_sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let row = read_row(&tx, id)?;
    if row.state != "held" {
        return Err(CoreError::Conflict);
    }
    let observed = same_device(&row, sample)?;
    match row.occupied {
        Some(sealed) if sealed == observed => Ok(()),
        Some(_) => Err(CoreError::Conflict),
        None => {
            sql(tx.execute(
                "UPDATE accelerator_allocations SET occupied_total_bytes=?2,occupied_free_bytes=?3
                 WHERE allocation_id=?1",
                rusqlite::params![id.as_str(), observed.0, observed.1],
            ))?;
            control_commit(deadline)?;
            control_sql(tx.commit())
        }
    }
}

/// Allocation-only release of a standalone grant. A released grant that no
/// receipt names is deleted in the same transaction; members are retained,
/// and the transaction settles their unfinished receipts.
fn release_idle(
    db: &mut Connection,
    id: &AllocationId,
    release: &IdleRelease,
    deadline: Option<&WriteDeadline>,
) -> Result<(), CoreError> {
    let tx = control_sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    let row = read_row(&tx, id)?;
    if row.origin != "standalone" {
        return Err(CoreError::Conflict);
    }
    let (disposition, reclaimed) = match release {
        IdleRelease::Fault(reason) => {
            if !super::execution::is_safe_code(reason) {
                return Err(CoreError::Conflict);
            }
            return match row.state.as_str() {
                "released" => Err(CoreError::Conflict),
                _ => {
                    sql(tx.execute(
                        "UPDATE accelerator_allocations SET state='fault',reason=?2 WHERE allocation_id=?1",
                        rusqlite::params![id.as_str(), reason],
                    ))?;
                    // Affected unfinished receipts fail with this release.
                    super::unload_release::settle_operations(&tx, id)?;
                    control_commit(deadline)?;
                    control_sql(tx.commit())
                }
            };
        }
        IdleRelease::NeverLaunched if row.launch.is_none() => ("never_launched", None),
        IdleRelease::Confirmed(evidence)
            if row.launch.is_some() && encode(evidence.identity()) == row.launch =>
        {
            match row.memory_model.as_str() {
                "discrete_vram" => (
                    "reclaimed",
                    Some(
                        reclaimed_free(
                            &row.device_key,
                            row.baseline_total,
                            row.baseline_free,
                            row.occupied
                                .zip(row.tracked)
                                .and_then(|((_, free), tracked)| {
                                    Some((u64::try_from(free).ok()?, u64::try_from(tracked).ok()?))
                                }),
                            evidence.reclamation(),
                        )
                        .ok_or(CoreError::Conflict)?,
                    ),
                ),
                "unified_memory" if unified_observed(evidence, &row.device_id) => {
                    ("native_confirmed", None)
                }
                _ => return Err(CoreError::Conflict),
            }
        }
        _ => return Err(CoreError::Conflict),
    };
    if row.state == "released" {
        return Err(CoreError::Conflict);
    }
    let members: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM unload_operation_allocations WHERE allocation_id=?1)",
        [id.as_str()],
        |r| r.get(0),
    ))?;
    if members {
        sql(tx.execute(
            "UPDATE accelerator_allocations SET state='released',disposition=?2,
                    reclaimed_free_bytes=?3
             WHERE allocation_id=?1",
            rusqlite::params![id.as_str(), disposition, reclaimed],
        ))?;
        super::unload_release::settle_operations(&tx, id)?;
    } else {
        sql(tx.execute(
            "DELETE FROM accelerator_allocations WHERE allocation_id=?1",
            [id.as_str()],
        ))?;
    }
    control_commit(deadline)?;
    let committed = control_sql(tx.commit());
    if committed == Err(CoreError::StoreUnavailable) && db.is_autocommit() {
        // Resolve an uncertain COMMIT on the owning connection. A release
        // named by a receipt remains in the ledger; an unnamed one is removed.
        let state: Option<String> = control_sql(
            db.query_row(
                "SELECT state FROM accelerator_allocations WHERE allocation_id=?1",
                [id.as_str()],
                |row| row.get(0),
            )
            .optional(),
        )?;
        if (members && state.as_deref() == Some("released")) || (!members && state.is_none()) {
            return Ok(());
        }
    }
    committed
}

/// The unreleased evidence-backed grant of one job attempt, as restart
/// recovery needs it.
pub(super) fn held_job_grant(
    db: &Connection,
    attempt_id: &str,
) -> Result<Option<super::recovery::HeldGrant>, CoreError> {
    let raw: Option<(String, Option<String>, String)> = sql(db
        .query_row(
            "SELECT l.allocation_id,l.reason,j.resolved_json
         FROM accelerator_allocations l
         JOIN job_attempts a ON a.attempt_id=l.attempt_id
         JOIN jobs j ON j.job_id=a.job_id
         WHERE l.attempt_id=?1 AND l.origin='job' AND l.state<>'released'",
            [attempt_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional())?;
    let Some((id, reason, resolved)) = raw else {
        return Ok(None);
    };
    let row = read_row(
        db,
        &AllocationId::parse(&id).ok_or(CoreError::InvalidStore)?,
    )?;
    Ok(Some(super::recovery::HeldGrant {
        grant: stored_grant(
            &id,
            row.device_id,
            &row.device_key,
            &row.memory_model,
            (row.baseline_total, row.baseline_free),
            row.tracked,
        )?,
        occupied_free: row
            .occupied
            .map(|(_, v)| u64::try_from(v).map_err(|_| CoreError::InvalidStore))
            .transpose()?,
        reason,
        resolved_json: resolved,
    }))
}

/// Bind an unload receipt's immutable original membership, in the caller's
/// receipt transaction. Members are held standalone
/// grants; they are retained with the receipt.
pub(super) fn bind_unload_members(
    tx: &Transaction<'_>,
    operation_id: &str,
    members: &[AllocationId],
) -> Result<(), CoreError> {
    if members
        .iter()
        .map(AllocationId::as_str)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != members.len()
    {
        return Err(CoreError::Conflict);
    }
    let unload: bool = sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM core_operations WHERE operation_id=?1 AND kind='models.unload')",
        [operation_id],
        |r| r.get(0),
    ))?;
    if !unload {
        return Err(CoreError::Conflict);
    }
    for member in members {
        let eligible: bool = sql(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM accelerator_allocations
               WHERE allocation_id=?1 AND origin='standalone' AND state<>'released')",
            [member.as_str()],
            |r| r.get(0),
        ))?;
        if !eligible {
            return Err(CoreError::Conflict);
        }
        sql(tx.execute(
            "INSERT INTO unload_operation_allocations(operation_id,allocation_id) VALUES(?1,?2)",
            rusqlite::params![operation_id, member.as_str()],
        ))?;
    }
    Ok(())
}

/// For `--fixture-hold-idle-loaded`, retain the released grant of an
/// attempt with confirmed cleanup as a standalone row in the unload
/// acceptance transaction so the receipt can name it. The row binds the
/// recorded launch identity of the exited worker (its nonce included) and is labelled
/// `accounting:` in `profile_ref`; no live tree or new identity is minted.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn seed_accounting(
    tx: &Transaction<'_>,
    attempt_id: &str,
    policy: AllocationPolicy,
) -> Result<Option<AllocationId>, CoreError> {
    let source: Option<(String, String, String)> = sql(tx
        .query_row(
            "SELECT al.allocation_id,al.model_id,a.native_identity_json
         FROM accelerator_allocations al JOIN job_attempts a ON a.attempt_id=al.attempt_id
         WHERE al.attempt_id=?1 AND al.origin='job' AND al.state='released'
           AND a.cleanup_status='confirmed' AND a.native_identity_json IS NOT NULL",
            [attempt_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional())?;
    let Some((source, model, identity)) = source else {
        return Ok(None);
    };
    check_capacity(tx, policy)?;
    let row = read_row(
        tx,
        &AllocationId::parse(&source).ok_or(CoreError::InvalidStore)?,
    )?;
    check_free(tx, &row.device_key, row.memory_model == "discrete_vram")?;
    let decoded = super::launch_identity::decode(&identity).ok_or(CoreError::InvalidStore)?;
    let nonce = decoded
        .session_nonce
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let id = AllocationId(random_id("alc_")?);
    sql(tx.execute(
        "INSERT INTO accelerator_allocations(allocation_id,origin,model_id,profile_ref,device_id,
            device_key,memory_model,baseline_total_bytes,baseline_free_bytes,tracked_bytes,
            launch_nonce,launch_identity_json,state,created_at_ms)
         VALUES(?1,'standalone',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'held',?12)",
        rusqlite::params![
            id.as_str(),
            model,
            format!("accounting:{attempt_id}"),
            row.device_id,
            row.device_key,
            row.memory_model,
            row.baseline_total,
            row.baseline_free,
            row.tracked,
            nonce,
            identity,
            now_ms()?,
        ],
    ))?;
    Ok(Some(id))
}

/// Whether an attempt ended with natively confirmed cleanup (an accounting
/// hold without a retained grant may then be released from the projection).
#[cfg(any(test, feature = "test-support"))]
pub(super) fn attempt_cleanup_confirmed(
    tx: &Transaction<'_>,
    attempt_id: &str,
) -> Result<bool, CoreError> {
    sql(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM job_attempts WHERE attempt_id=?1 AND cleanup_status='confirmed')",
        [attempt_id],
        |r| r.get(0),
    ))
}
