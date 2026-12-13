//! Day-one schema stamps for the broker's own SQLite stores.
//!
//! The audit ledger and the manifest-history ledger are hash-chained and
//! currently have exactly one shape, so the first step of the skip-version
//! upgrade contract only records what exists: refuse a newer-than-self stamp,
//! refuse a legacy file whose columns do not match, and stamp the current
//! version over an accepted unstamped file. When a real schema change
//! arrives, it gets an append-only hop in the store's own opener, like the
//! history schema inside `secretspec`.

use rusqlite::Connection;

/// Refuses a newer-than-self store and a legacy store whose columns do not
/// match, then stamps `current` over an accepted unstamped or older file.
///
/// Called after the store's `CREATE TABLE IF NOT EXISTS`, so a fresh database
/// already has the required columns and a same-shape legacy file keeps its
/// rows: stamping records the layout rather than changing it. A file missing
/// a column predates this contract and is never stamped — it is refused with
/// the same export-and-reimport guidance as the provider's history schema.
pub(crate) fn stamp_schema_version(
    conn: &Connection,
    store: &'static str,
    current: i64,
    required: &[(&'static str, &[&'static str])],
) -> Result<(), String> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| format!("{store}: cannot read schema version: {e}"))?;
    if version > current {
        return Err(format!(
            "{store} was written by a newer version (schema {version}, \
             this build understands {current})"
        ));
    }
    if version >= current {
        return Ok(());
    }
    for (table, columns) in required {
        let names = columns_of(conn, store, table)?;
        for column in *columns {
            if !names.iter().any(|name| name == column) {
                return Err(format!(
                    "{store} predates the current schema ({table}.{column} missing) and \
                     cannot be upgraded in place. Export its contents with a build that \
                     matches it and re-import them into a new store."
                ));
            }
        }
    }
    conn.execute_batch(&format!("PRAGMA user_version = {current};"))
        .map_err(|e| format!("{store}: cannot stamp schema version: {e}"))?;
    Ok(())
}

fn columns_of(
    conn: &Connection,
    store: &'static str,
    table: &'static str,
) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))
        .map_err(|e| format!("{store}: cannot inspect {table}: {e}"))?;
    stmt.query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| format!("{store}: cannot inspect {table}: {e}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| format!("{store}: cannot inspect {table}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: &[(&str, &[&str])] = &[("events", &["sequence", "entry_hash"])];

    #[test]
    fn a_fresh_or_matching_shape_is_stamped_and_a_newer_one_refused() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE events (sequence INTEGER, entry_hash TEXT NOT NULL) STRICT;",
        )
        .unwrap();
        stamp_schema_version(&conn, "test", 1, REQUIRED).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 1);

        // A same-shape unstamped file stays stamped (idempotent).
        stamp_schema_version(&conn, "test", 1, REQUIRED).unwrap();

        // Newer than self is refused without a stamp.
        conn.execute_batch("PRAGMA user_version = 2;").unwrap();
        let error = stamp_schema_version(&conn, "test", 1, REQUIRED).unwrap_err();
        assert!(error.contains("newer version"), "{error}");
    }

    #[test]
    fn a_missing_column_predates_the_contract_and_is_never_stamped() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE events (sequence INTEGER) STRICT;")
            .unwrap();
        let error = stamp_schema_version(&conn, "test", 1, REQUIRED).unwrap_err();
        assert!(error.contains("predates the current schema"), "{error}");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 0, "a refused store must not be stamped");
    }
}
