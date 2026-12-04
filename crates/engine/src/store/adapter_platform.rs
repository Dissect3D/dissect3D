//! FEAT-15 v10 DDL (`CR-SM-02`), run both as the `9 -> 10` upgrade step and at
//! the end of fresh initialization, so every store reaches one definition.
//!
//! Widens `result_files.byte_length` to the 256 MiB part-set artifact bound and
//! `publication_allocations.reserved_bytes` to one maximal part-set allocation,
//! and adds nullable `validation_findings_json` to `job_execution` and
//! `job_attempts`. SQLite cannot alter a `CHECK`, so the three result tables are
//! rebuilt inside the caller's transaction with `foreign_keys=ON` (it cannot be
//! switched off inside a transaction):
//!
//! 1. Rename the old tables aside. Renaming the parent rewrites the old
//!    children's references to the renamed parent, so no row is orphaned.
//! 2. Create the v10 tables under their final names, referencing the new parent.
//! 3. Copy parent rows first, then children, so every insert satisfies its key.
//! 4. Drop the old children first, then the old parent, which no row
//!    references any more; then recreate the explicit indexes.
use super::*;

pub(super) fn migrate_v9_to_v10(tx: &Transaction<'_>) -> Result<(), CoreError> {
    tx.execute_batch(
        "ALTER TABLE publication_allocations RENAME TO publication_allocations_v9;
         ALTER TABLE result_files RENAME TO result_files_v9;
         ALTER TABLE results RENAME TO results_v9;
         CREATE TABLE publication_allocations (
            result_id TEXT PRIMARY KEY
                CHECK(length(result_id)=36 AND substr(result_id,1,4)='res_'),
            publication_id TEXT NOT NULL UNIQUE
                CHECK(length(publication_id)=36 AND substr(publication_id,1,4)='pub_'),
            job_id TEXT NOT NULL REFERENCES job_execution(job_id),
            attempt_id TEXT NOT NULL UNIQUE REFERENCES job_attempts(attempt_id),
            instance_id TEXT NOT NULL REFERENCES service_sessions(instance_id),
            state TEXT NOT NULL
                CHECK(state IN ('preparing','prepared','failed','published','reclaiming')),
            reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes BETWEEN 1 AND 17180131328),
            created_at_ms INTEGER NOT NULL CHECK(created_at_ms>=0),
            updated_at_ms INTEGER NOT NULL CHECK(updated_at_ms>=created_at_ms),
            UNIQUE(result_id,job_id,attempt_id)
         );
         CREATE TABLE result_files (
            object_name TEXT PRIMARY KEY
                CHECK(length(object_name)=36 AND substr(object_name,1,4) IN ('art_','pub_')),
            result_id TEXT NOT NULL REFERENCES publication_allocations(result_id),
            role TEXT NOT NULL CHECK(role IN ('manifest','artifact')),
            filename TEXT NOT NULL CHECK(length(filename) BETWEEN 1 AND 255),
            media_type TEXT NOT NULL CHECK(length(media_type) BETWEEN 1 AND 128),
            byte_length INTEGER NOT NULL CHECK(byte_length BETWEEN 1 AND 268435456),
            sha256 BLOB NOT NULL CHECK(length(sha256)=32),
            UNIQUE(result_id,filename COLLATE NOCASE)
         );
         CREATE TABLE results (
            result_id TEXT PRIMARY KEY REFERENCES publication_allocations(result_id),
            job_id TEXT NOT NULL UNIQUE REFERENCES jobs(job_id),
            attempt_id TEXT NOT NULL UNIQUE REFERENCES job_attempts(attempt_id),
            publication_sequence INTEGER NOT NULL UNIQUE CHECK(publication_sequence>=1),
            manifest_version TEXT NOT NULL CHECK(length(manifest_version) BETWEEN 1 AND 16),
            published_at_ms INTEGER NOT NULL CHECK(published_at_ms>=0),
            FOREIGN KEY(result_id,job_id,attempt_id)
                REFERENCES publication_allocations(result_id,job_id,attempt_id)
         );
         INSERT INTO publication_allocations(result_id,publication_id,job_id,attempt_id,
            instance_id,state,reserved_bytes,created_at_ms,updated_at_ms)
            SELECT result_id,publication_id,job_id,attempt_id,instance_id,state,reserved_bytes,
                   created_at_ms,updated_at_ms FROM publication_allocations_v9;
         INSERT INTO result_files(object_name,result_id,role,filename,media_type,byte_length,
            sha256)
            SELECT object_name,result_id,role,filename,media_type,byte_length,sha256
            FROM result_files_v9;
         INSERT INTO results(result_id,job_id,attempt_id,publication_sequence,manifest_version,
            published_at_ms)
            SELECT result_id,job_id,attempt_id,publication_sequence,manifest_version,
                   published_at_ms FROM results_v9;
         DROP TABLE results_v9;
         DROP TABLE result_files_v9;
         DROP TABLE publication_allocations_v9;
         CREATE INDEX publication_allocations_by_state
            ON publication_allocations(state,created_at_ms);
         CREATE UNIQUE INDEX result_files_one_manifest
            ON result_files(result_id) WHERE role='manifest';
         ALTER TABLE job_execution ADD COLUMN validation_findings_json TEXT
            CHECK(validation_findings_json IS NULL OR length(validation_findings_json)<=32768);
         ALTER TABLE job_attempts ADD COLUMN validation_findings_json TEXT
            CHECK(validation_findings_json IS NULL OR length(validation_findings_json)<=32768);",
    )
    .map_err(|_| CoreError::StoreUnavailable)
}

/// Removes the v10 columns from a fresh store, for tests that seed older versions.
#[cfg(test)]
pub(super) const DROP_V10_COLUMNS: &str = "ALTER TABLE job_execution DROP COLUMN validation_findings_json; \
     ALTER TABLE job_attempts DROP COLUMN validation_findings_json;";

#[cfg(test)]
#[path = "adapter_platform_tests.rs"]
mod tests;
