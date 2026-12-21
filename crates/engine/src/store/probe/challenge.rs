//! Negative transactions use the production recovery decoder before commit.
//! A mistakenly accepted row is committed and visible to the reopen check.

use super::*;

pub(super) fn exercise(db: &mut Connection, case: &str) -> Observation {
    let tx = sql(db.transaction_with_behavior(TransactionBehavior::Immediate))?;
    sql(tx.execute(
        "INSERT INTO credentials
         VALUES(?1, 'fixture', zeroblob(32), 'cli', 'core-v1', 1, NULL)",
        [CLIENT],
    ))?;

    match case {
        "client-grant" => {
            sql(tx.execute("UPDATE credentials SET grant_policy='execution-v1'", []))?;
        }
        "shutdown-target" | "unknown-operation" | "unknown-target" => {
            let (kind, target) = match case {
                "shutdown-target" => ("engine.shutdown", Some("{}")),
                "unknown-operation" => ("future", None),
                _ => ("models.unload", Some(r#"{"kind":"future"}"#)),
            };
            sql(tx.execute(
                "INSERT INTO core_operations(operation_id, client_id, idempotency_key,
                     kind, instance_id, fingerprint, state, phase, created_at_ms,
                     updated_at_ms, target_json)
                 SELECT 'op', ?1, 'key', ?2, instance_id, zeroblob(32), 'queued', 'queued',
                     1, 1, ?3
                 FROM service_sessions
                 WHERE termination='active'",
                rusqlite::params![CLIENT, kind, target],
            ))?;
        }
        "unsupported-canonicalization" => {
            seed_attempt(&tx, &random_id("att_")?, 1)?;
            sql(tx.execute(
                "INSERT INTO submission_bindings
                 SELECT client_id, 'jobs.submit', 'key', job_id, 3, zeroblob(32), '[]'
                 FROM jobs",
                [],
            ))?;
        }
        "memory-evidence" => {
            sql(tx.execute(
                "INSERT INTO accelerator_allocations(allocation_id, origin, model_id,
                     profile_ref, device_id, device_key, memory_model,
                     baseline_total_bytes, launch_nonce, state, created_at_ms)
                 VALUES(?1, 'standalone', 'fixture', 'profile', 'mps:0', 'mps:0',
                     'unified_memory', 1, ?2, 'held', 1)",
                [random_id("alc_")?, random_id("")?],
            ))?;
        }
        "artifact-over-cap" | "reservation-over-cap" => {
            seed_attempt(&tx, &random_id("att_")?, 1)?;
            let artifact = case == "artifact-over-cap";
            let bytes = if artifact {
                268_435_457_i64
            } else {
                17_180_131_329
            };
            sql(tx.execute(
                "INSERT INTO publication_allocations
                 SELECT ?1, ?2, job_id, attempt_id, instance_id, ?3, ?4, 1, 1
                 FROM job_attempts",
                rusqlite::params![
                    random_id("res_")?,
                    random_id("pub_")?,
                    if artifact { "preparing" } else { "reclaiming" },
                    bytes,
                ],
            ))?;
            if artifact {
                sql(tx.execute(
                    "INSERT INTO result_files
                     SELECT ?1, result_id, 'artifact', 'mesh', 'model/stl', reserved_bytes,
                         zeroblob(32)
                     FROM publication_allocations",
                    [random_id("art_")?],
                ))?;
            }
        }
        "deleted-input" => {
            let id = InputId::parse(random_id("inp_")?).map_err(|_| CoreError::Conflict)?;
            sql(tx.execute(
                "INSERT INTO captured_inputs(input_id, client_id, media_type, byte_length,
                     sha256, completed_at_ms, expires_at_ms, cleanup_state, deleted_at_ms)
                 VALUES(?1, ?2, 'mesh', 1, zeroblob(32), 1, 10, 'deleted', 2)",
                [id.as_str(), CLIENT],
            ))?;
            let auth = AuthContext {
                installation_id: read_identity(&tx)?.installation_id,
                client_id: ClientId::parse(CLIENT).map_err(|_| CoreError::Conflict)?,
                granted_operations: vec![],
            };
            match admission::input_identity(&tx, &auth, &id, 3) {
                Err(e) if e.code == dissect3d_api::ErrorCode::DataDeleted => {
                    return Ok(json!(false));
                }
                Err(_) => return Err(CoreError::Conflict),
                Ok(_) => {}
            }
        }
        _ => return Err(CoreError::Conflict),
    }

    match stored_policy::validate(&tx) {
        Err(CoreError::InvalidStore) => Ok(json!(false)),
        Err(e) => Err(e),
        Ok(()) => {
            sql(tx.commit())?;
            Ok(json!(true))
        }
    }
}

pub(super) fn observe(db: &Connection) -> Observation {
    let mut effects = Vec::new();
    for table in [
        "credentials",
        "core_operations",
        "jobs",
        "job_attempts",
        "submission_bindings",
        "accelerator_allocations",
        "publication_allocations",
        "result_files",
        "captured_inputs",
        "resource_reservations",
    ] {
        if sql(
            db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {table})"), [], |r| {
                r.get::<_, bool>(0)
            }),
        )? {
            effects.push(table)
        }
    }
    let mut stmt = sql(db.prepare(
        "SELECT operation
         FROM credential_grants UNION ALL
         SELECT grant_policy
         FROM client_authorizations",
    ))?;
    let grants =
        sql(sql(stmt.query_map([], |r| r.get::<_, String>(0)))?
            .collect::<rusqlite::Result<Vec<_>>>())?;
    Ok(json!({"effects_after_reopen":effects,"active_grants_after_reopen":grants}))
}
