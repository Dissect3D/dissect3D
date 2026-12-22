//! Compare the complete schema and ordered history against reviewed Store DDL.

use super::*;

pub(super) struct SchemaDescriptor {
    pub(super) application: i64,
    pub(super) version: i64,
    pub(super) history: &'static [(i64, &'static str)],
    pub(super) layout: fn(&Transaction<'_>) -> Result<(), CoreError>,
}

pub(super) const BASELINE: SchemaDescriptor = SchemaDescriptor {
    application: APPLICATION_ID,
    version: SCHEMA_VERSION,
    history: &[(SCHEMA_VERSION, BASELINE_STEP)],
    layout: create_layout,
};

/// Validate a private snapshot or a transaction before Store recovery writes a session.
/// A malformed image must fail closed even when SQLite can open it.
pub(super) fn validate_image(
    db: &Connection,
    expected: &SchemaDescriptor,
) -> Result<(), CoreError> {
    let objects = expected_schema_objects(expected)?;
    match matches_image(db, expected, &objects) {
        Ok(true) => read_installation_id(db)
            .map(|_| ())
            .map_err(|_| CoreError::StoreIncompatible),
        _ => Err(CoreError::StoreIncompatible),
    }
}

fn matches_image(
    db: &Connection,
    expected: &SchemaDescriptor,
    objects: &[SchemaObject],
) -> rusqlite::Result<bool> {
    let number = |query: &str| db.query_row(query, [], |r| r.get::<_, i64>(0));
    if number("PRAGMA application_id")? != expected.application
        || number("PRAGMA user_version")? != expected.version
    {
        return Ok(false);
    }

    if !schema_matches(db, objects)? || !history_matches(db, expected.history)? {
        return Ok(false);
    }

    integrity_checks_pass(db)
}

const SCHEMA_OBJECTS: &str =
    "SELECT type, name, tbl_name, sql FROM main.sqlite_schema ORDER BY type, name";

#[derive(PartialEq)]
struct SchemaObject {
    kind: String,
    name: String,
    table: String,
    sql: Option<String>,
}

fn read_schema_object(row: &rusqlite::Row<'_>) -> rusqlite::Result<SchemaObject> {
    Ok(SchemaObject {
        kind: row.get(0)?,
        name: row.get(1)?,
        table: row.get(2)?,
        sql: row.get(3)?,
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "Store-only in-memory descriptor, never opens a filesystem path"
)]
fn expected_schema_objects(expected: &SchemaDescriptor) -> Result<Vec<SchemaObject>, CoreError> {
    // Derive the expected image from the same reviewed layout used for initialization.
    let mut db = sql(Connection::open_in_memory())?;
    let tx = sql(db.transaction())?;
    (expected.layout)(&tx)?;
    let mut stmt = sql(tx.prepare(SCHEMA_OBJECTS))?;
    let rows = sql(stmt.query_map([], read_schema_object))?;
    sql(rows.collect())
}

// Compare the ordered rows through the end of both sequences. A matching
// prefix would admit an unexpected index, trigger, or migration.
fn schema_matches(db: &Connection, objects: &[SchemaObject]) -> rusqlite::Result<bool> {
    let mut stmt = db.prepare(SCHEMA_OBJECTS)?;
    let mut rows = stmt.query_map([], read_schema_object)?;
    for expected in objects {
        if rows.next().transpose()?.as_ref() != Some(expected) {
            return Ok(false);
        }
    }
    Ok(rows.next().is_none())
}

fn history_matches(db: &Connection, history: &[(i64, &str)]) -> rusqlite::Result<bool> {
    let mut stmt =
        db.prepare("SELECT version, step_id FROM main.schema_migrations ORDER BY version")?;
    let mut rows = stmt.query([])?;
    for &(version, step) in history {
        let Some(row) = rows.next()? else {
            return Ok(false);
        };
        if row.get::<_, i64>(0)? != version || row.get::<_, String>(1)? != step {
            return Ok(false);
        }
    }
    Ok(rows.next()?.is_none())
}

// SQLite reports a single "ok" row for integrity and no rows for foreign keys.
fn integrity_checks_pass(db: &Connection) -> rusqlite::Result<bool> {
    let mut check = db.prepare("PRAGMA integrity_check")?;
    let mut rows = check.query([])?;
    if rows
        .next()?
        .map(|r| r.get::<_, String>(0))
        .transpose()?
        .as_deref()
        != Some("ok")
        || rows.next()?.is_some()
    {
        return Ok(false);
    }

    Ok(db
        .prepare("PRAGMA foreign_key_check")?
        .query([])?
        .next()?
        .is_none())
}
