//! Durable uncertainty for one exact Secret Service root replacement.
use super::{
    Connection, ErrorKind, ErrorStage, LinuxStorageError, TransactionBehavior, error,
    map_sql_staging_error, params,
};

#[path = "external_write_witness.rs"]
pub(super) mod witness;

// Policy identity of the reviewed backend bundle. Matching this digest is not
// runtime admission or evidence that any writer has terminated.
const REVIEWED_BACKEND: [u8; 32] = [
    191, 255, 160, 135, 89, 148, 122, 143, 13, 120, 39, 224, 106, 2, 53, 241, 31, 197, 147, 21,
    189, 6, 67, 133, 125, 161, 228, 141, 28, 1, 53, 130,
];

pub(super) struct WitnessContext {
    key: zeroize::Zeroizing<[u8; 32]>,
    repository: [u8; 32],
}
impl WitnessContext {
    pub(super) fn new(
        anchor_key: &[u8; 32],
        repository: [u8; 32],
        profile: super::RepositoryProfile,
    ) -> Result<Self, LinuxStorageError> {
        use hmac::Mac;
        if anchor_key == &[0; 32] || repository == [0; 32] {
            return Err(corrupt());
        }
        let mut mac = super::HmacSha256::new_from_slice(anchor_key).map_err(|_| corrupt())?;
        mac.update(b"wobbegong/linux-store-writer-witness-key/v1\0");
        mac.update(&repository);
        mac.update(&profile.schema_version().to_be_bytes());
        mac.update(&profile.wire_profile().to_be_bytes());
        Ok(Self {
            key: zeroize::Zeroizing::new(mac.finalize().into_bytes().into()),
            repository,
        })
    }
}

#[cfg(test)]
#[path = "external_write_tests.rs"]
mod tests;

pub(super) const LEGACY_TABLE_SQL: &str = "CREATE TABLE external_write (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    expected_root BLOB NOT NULL CHECK (length(expected_root) = 32),
    next_root BLOB NOT NULL CHECK (length(next_root) = 32)
) STRICT;";

pub(super) const TABLE_SQL: &str = "CREATE TABLE external_write (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    expected_root BLOB NOT NULL CHECK (length(expected_root) = 32),
    next_root BLOB NOT NULL CHECK (length(next_root) = 32),
    attempt BLOB CHECK (attempt IS NULL OR length(attempt) = 16),
    witness BLOB CHECK (witness IS NULL OR length(witness) BETWEEN 245 AND 309),
    CHECK ((attempt IS NULL) = (witness IS NULL))
) STRICT;";

#[derive(Eq, PartialEq)]
struct Record {
    expected: [u8; 32],
    next: [u8; 32],
    attempt: Option<[u8; 16]>,
    witness: Option<Vec<u8>>,
}

// Not an authorization token or callback API. The original native owner supplies
// exact authenticated roots and retains its guards around all driven work.
pub(super) struct Write<'a> {
    connection: &'a Connection,
    record: Record,
}

pub(super) fn validate_table(connection: &Connection) -> Result<(), LinuxStorageError> {
    let exact: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table'
             AND name = 'external_write' AND sql = ?1)",
            [TABLE_SQL.trim_end_matches(';')],
            |row| row.get(0),
        )
        .map_err(|_| corrupt())?;
    if !exact {
        return Err(corrupt());
    }
    let _ = load(connection)?;
    Ok(())
}

fn load(connection: &Connection) -> Result<Option<Record>, LinuxStorageError> {
    let mut query = connection
        .prepare("SELECT singleton, expected_root, next_root, typeof(attempt), length(attempt), typeof(witness), length(witness), substr(attempt,1,17), substr(witness,1,310) FROM external_write")
        .map_err(|_| corrupt())?;
    let mut rows = query.query([]).map_err(|_| corrupt())?;
    let Some(row) = rows.next().map_err(|_| corrupt())? else {
        return Ok(None);
    };
    let singleton: i64 = row.get(0).map_err(|_| corrupt())?;
    let mut record = Record {
        expected: row.get::<_, [u8; 32]>(1).map_err(|_| corrupt())?,
        next: row.get::<_, [u8; 32]>(2).map_err(|_| corrupt())?,
        attempt: None,
        witness: None,
    };
    let attempt_type: String = row.get(3).map_err(|_| corrupt())?;
    let attempt_len: Option<i64> = row.get(4).map_err(|_| corrupt())?;
    let witness_type: String = row.get(5).map_err(|_| corrupt())?;
    let witness_len: Option<i64> = row.get(6).map_err(|_| corrupt())?;
    let legacy = attempt_type == "null" && witness_type == "null";
    let bounded_witness = attempt_type == "blob"
        && attempt_len == Some(16)
        && witness_type == "blob"
        && witness_len.is_some_and(|n| (245..=309).contains(&n));
    if !legacy && !bounded_witness {
        return Err(corrupt());
    }
    if !legacy {
        record.attempt = Some(row.get::<_, [u8; 16]>(7).map_err(|_| corrupt())?);
        record.witness = Some(row.get::<_, Vec<u8>>(8).map_err(|_| corrupt())?);
    }
    if singleton != 1
        || record.expected == [0; 32]
        || record.next == [0; 32]
        || record.expected == record.next
        || rows.next().map_err(|_| corrupt())?.is_some()
    {
        return Err(corrupt());
    }
    Ok(Some(record))
}

pub(super) fn begin(
    connection: &Connection,
    expected: [u8; 32],
    next: [u8; 32],
) -> Result<Write<'_>, LinuxStorageError> {
    begin_record(
        connection,
        Record {
            expected,
            next,
            attempt: None,
            witness: None,
        },
    )
}

pub(super) fn begin_qualified<'a>(
    connection: &'a Connection,
    expected: [u8; 32],
    next: [u8; 32],
    context: &WitnessContext,
    qualified: &super::owner_service::QualifiedWriter,
) -> Result<Write<'a>, LinuxStorageError> {
    if qualified.backend() != REVIEWED_BACKEND {
        return Err(corrupt());
    }
    let attempt = super::random_nonzero(ErrorStage::AnchorReconcile)?;
    let bytes = witness::Record {
        binding: witness::Binding {
            attempt,
            expected,
            next,
            repository: context.repository,
            backend: qualified.backend(),
        },
        writer: qualified.writer().clone(),
    }
    .seal(&context.key)
    .map_err(|_| corrupt())?;
    begin_record(
        connection,
        Record {
            expected,
            next,
            attempt: Some(attempt),
            witness: Some(bytes),
        },
    )
}

fn begin_record(connection: &Connection, record: Record) -> Result<Write<'_>, LinuxStorageError> {
    if record.expected == [0; 32] || record.next == [0; 32] || record.expected == record.next {
        return Err(corrupt());
    }
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
            .map_err(map_sql_staging_error)?;
    if load(&transaction)?.is_some() {
        return Err(unresolved());
    }
    let changed = transaction
        .execute(
            "INSERT INTO external_write(singleton, expected_root, next_root, attempt, witness) VALUES (1, ?1, ?2, ?3, ?4)",
            params![record.expected.as_slice(), record.next.as_slice(), record.attempt.as_ref().map(<[u8;16]>::as_slice), record.witness.as_deref()],
        )
        .map_err(map_sql_staging_error)?;
    if changed != 1 {
        return Err(corrupt());
    }
    transaction.commit().map_err(map_sql_staging_error)?;
    Ok(Write { connection, record })
}

impl Write<'_> {
    // Only a confirmed exact result or locally proven absence of dispatch
    // permits cleanup. Dropping a future or receiving an error proves neither.
    pub(super) fn complete(self) -> Result<(), LinuxStorageError> {
        let transaction =
            rusqlite::Transaction::new_unchecked(self.connection, TransactionBehavior::Immediate)
                .map_err(|_| unresolved())?;
        complete_in(&transaction, &self.record)?;
        transaction.commit().map_err(|_| unresolved())
    }
}

fn complete_in(
    transaction: &rusqlite::Transaction<'_>,
    record: &Record,
) -> Result<(), LinuxStorageError> {
    if load(transaction)?.as_ref() != Some(record) {
        return Err(corrupt());
    }
    let changed = transaction
            .execute(
                "DELETE FROM external_write WHERE singleton = 1 AND expected_root = ?1 AND next_root = ?2 AND attempt IS ?3 AND witness IS ?4",
                params![record.expected.as_slice(), record.next.as_slice(), record.attempt.as_ref().map(<[u8; 16]>::as_slice), record.witness.as_deref()],
            )
            .map_err(|_| unresolved())?;
    if changed != 1 {
        return Err(corrupt());
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn reconcile(
    connection: &Connection,
    observed_root: [u8; 32],
) -> Result<(), LinuxStorageError> {
    let Some(record) = load(connection)? else {
        return Ok(());
    };
    authenticate(&record, None)?;
    if observed_root == record.expected {
        // Absence of the effect is not evidence that an accepted write cannot
        // arrive later. Leave the exact pending candidate and record untouched.
        return Err(unresolved());
    }
    if observed_root != record.next {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    Write { connection, record }.complete()
}

// The caller commits pending-record resolution with repository reconciliation.
// Old-root observation still never establishes cancellation of an accepted write.
#[cfg(test)]
pub(super) fn reconcile_in(
    transaction: &rusqlite::Transaction<'_>,
    observed_root: [u8; 32],
    context: Option<&WitnessContext>,
) -> Result<(), LinuxStorageError> {
    reconcile_with_resolution_in(transaction, observed_root, context, None)
}

pub(super) fn reconcile_with_resolution_in(
    transaction: &rusqlite::Transaction<'_>,
    observed_root: [u8; 32],
    context: Option<&WitnessContext>,
    resolution: Option<&TerminalResolution>,
) -> Result<(), LinuxStorageError> {
    let Some(record) = load(transaction)? else {
        if resolution.is_some() {
            return Err(corrupt());
        }
        return Ok(());
    };
    authenticate(&record, context)?;
    if let Some(resolution) = resolution {
        if record.attempt.is_none() || record.witness.is_none() {
            return Err(corrupt());
        }
        if resolution.record != record || resolution.observed_root != observed_root {
            return Err(corrupt());
        }
    }
    if observed_root == record.expected && resolution.is_none() {
        // Absence of the effect is not evidence that an accepted write cannot
        // arrive later. Leave the exact pending candidate and record untouched.
        return Err(unresolved());
    }
    if observed_root != record.next && observed_root != record.expected {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    complete_in(transaction, &record)
}

const fn corrupt() -> LinuxStorageError {
    error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile)
}
const fn unresolved() -> LinuxStorageError {
    error(ErrorKind::AmbiguousCommit, ErrorStage::AnchorReconcile)
}

// Preserve every legacy pending row without fabricating an incarnation witness.
// Schema replacement and user_version advance commit together or not at all.
pub(super) fn migrate_v4(connection: &Connection) -> Result<(), LinuxStorageError> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
            .map_err(|_| corrupt())?;
    let sql: String = transaction
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='external_write'",
            [],
            |row| row.get(0),
        )
        .map_err(|_| corrupt())?;
    let attached: i64 = transaction
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE tbl_name='external_write' AND type!='table'",
            [],
            |row| row.get(0),
        )
        .map_err(|_| corrupt())?;
    if sql != LEGACY_TABLE_SQL.trim_end_matches(';') || attached != 0 {
        return Err(corrupt());
    }
    // The exact legacy CHECK constraints do not prove existing row validity:
    // SQLite permits applications to disable CHECK constraints explicitly.
    let invalid: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM external_write WHERE singleton != 1 OR typeof(expected_root) != 'blob' OR length(expected_root) != 32 OR expected_root = zeroblob(32) OR typeof(next_root) != 'blob' OR length(next_root) != 32 OR next_root = zeroblob(32) OR expected_root = next_root)", [], |row| row.get(0)).map_err(|_| corrupt())?;
    if invalid {
        return Err(corrupt());
    }
    transaction
        .execute_batch("ALTER TABLE external_write RENAME TO external_write_legacy;")
        .map_err(|_| corrupt())?;
    transaction
        .execute_batch(TABLE_SQL)
        .map_err(|_| corrupt())?;
    transaction.execute_batch("INSERT INTO external_write(singleton,expected_root,next_root) SELECT singleton,expected_root,next_root FROM external_write_legacy; DROP TABLE external_write_legacy;").map_err(|_| corrupt())?;
    transaction
        .pragma_update(None, "user_version", super::DATABASE_SCHEMA_VERSION)
        .map_err(|_| corrupt())?;
    transaction.commit().map_err(|_| corrupt())
}

fn authenticate(
    record: &Record,
    context: Option<&WitnessContext>,
) -> Result<(), LinuxStorageError> {
    let (Some(attempt), Some(bytes)) = (&record.attempt, &record.witness) else {
        return Ok(());
    };
    let context = context.ok_or_else(unresolved)?;
    let binding = witness::Binding {
        attempt: *attempt,
        expected: record.expected,
        next: record.next,
        repository: context.repository,
        backend: REVIEWED_BACKEND,
    };
    let _authenticated =
        witness::Record::open(bytes, &context.key, &binding).map_err(|_| corrupt())?;
    Ok(())
}

#[cfg(test)]
#[path = "external_write_live_tests.rs"]
mod live_tests;

// Only prepare_recovery constructs this token in production. It binds the full
// authenticated pending row to a root read after the original writer terminated.
pub(super) struct TerminalResolution {
    record: Record,
    observed_root: [u8; 32],
}
pub(super) struct Recovery {
    pub(super) root: super::RootRecord,
    pub(super) resolution: TerminalResolution,
    pub(super) session: super::owner_service::Session,
    pub(super) qualified: super::owner_service::QualifiedWriter,
}

pub(super) async fn prepare_recovery(
    connection: &Connection,
    observed_root: [u8; 32],
    context: &WitnessContext,
    handle: super::SecretStoreHandle,
) -> Result<Option<Recovery>, LinuxStorageError> {
    let Some(record) = load(connection)? else {
        return Ok(None);
    };
    authenticate(&record, Some(context))?;
    if observed_root != record.expected {
        return Ok(None);
    }
    let (Some(attempt), Some(bytes)) = (&record.attempt, &record.witness) else {
        return Ok(None);
    };
    let binding = witness::Binding {
        attempt: *attempt,
        expected: record.expected,
        next: record.next,
        repository: context.repository,
        backend: REVIEWED_BACKEND,
    };
    let authenticated =
        witness::Record::open(bytes, &context.key, &binding).map_err(|_| corrupt())?;
    match witness::process::observe(bytes, &context.key, &binding).map_err(|_| unresolved())? {
        witness::process::Observation::Live => return Err(unresolved()),
        witness::process::Observation::Terminal
        | witness::process::Observation::Absent
        | witness::process::Observation::DifferentIncarnation => {}
    }
    // No rollback based on an earlier read: qualify a fresh encrypted session
    // after terminal observation and require the reviewed same-bus replacement.
    let (collection, session) =
        super::encrypted_collection_with_owner(ErrorStage::SecretServiceRead).await?;
    let qualified = session.qualify().await?.ok_or_else(unresolved)?;
    if qualified.backend() != REVIEWED_BACKEND
        || qualified.writer().bus_epoch != authenticated.writer.bus_epoch
        || qualified.writer().unique_owner == authenticated.writer.unique_owner
    {
        return Err(unresolved());
    }
    let root = super::read_root_from_collection(handle, &collection).await?;
    session.validate_qualified(Some(&qualified)).await?;
    let observed_root = root.fingerprint()?;
    if observed_root != record.expected && observed_root != record.next {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(Some(Recovery {
        root,
        resolution: TerminalResolution {
            record,
            observed_root,
        },
        session,
        qualified,
    }))
}

#[cfg(test)]
#[path = "external_write_terminal_live_tests.rs"]
pub(super) mod terminal_live_tests;
