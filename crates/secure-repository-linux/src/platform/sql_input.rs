//! Bound SQL values before owned Rust copies; this is not a global heap budget.
use super::{
    Connection, ErrorKind, ErrorStage, LinuxStorageError, MAX_ENCODED_SNAPSHOT_BYTES,
    OptionalExtension, SealedState, StoreGeneration, error, to_sql_generation,
};
use rusqlite::limits::Limit;
use wobbegong_secure_repository::{MAX_SEALED_STATE_BYTES, RepositoryError};

// Largest valid row: snapshot (64 MiB), MAC (32), generation (<=8) and record
// header (<=16). Reserve 1 KiB for framing; payload limits remain exact below.
pub(super) const MAX_SQL_VALUE_BYTES: i32 = 64 * 1024 * 1024 + 1024;
const _: () = assert!(MAX_SQL_VALUE_BYTES as usize > MAX_ENCODED_SNAPSHOT_BYTES + 56);

pub(super) fn configure(connection: &Connection) -> Result<(), LinuxStorageError> {
    let failure = |_| error(ErrorKind::SqlCipherUnavailable, ErrorStage::DatabaseOpen);
    let prior = connection
        .limit(Limit::SQLITE_LIMIT_LENGTH)
        .map_err(failure)?;
    connection
        .set_limit(Limit::SQLITE_LIMIT_LENGTH, prior.min(MAX_SQL_VALUE_BYTES))
        .map_err(failure)?;
    if connection
        .limit(Limit::SQLITE_LIMIT_LENGTH)
        .map_err(failure)?
        > MAX_SQL_VALUE_BYTES
    {
        return Err(error(
            ErrorKind::SqlCipherUnavailable,
            ErrorStage::DatabaseOpen,
        ));
    }
    Ok(())
}

pub(super) fn blob<'a>(
    row: &'a rusqlite::Row<'_>,
    index: usize,
    maximum: usize,
    stage: ErrorStage,
) -> Result<&'a [u8], LinuxStorageError> {
    let value = row
        .get_ref(index)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, stage))?
        .as_blob()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, stage))?;
    if value.is_empty() || value.len() > maximum {
        return Err(error(ErrorKind::DatabaseCorrupt, stage));
    }
    Ok(value)
}

// Preserve bounded diagnostics and distinguish admission from malformed input.
// Neither kind is a retry permit; callers retain all custody/commit fences.
pub(super) fn repository_error(value: RepositoryError, stage: ErrorStage) -> LinuxStorageError {
    let kind = if value == RepositoryError::CapacityExceeded {
        ErrorKind::StorageCapacityExceeded
    } else if stage == ErrorStage::Commit {
        ErrorKind::InvalidStructuredTransaction
    } else {
        ErrorKind::DatabaseCorrupt
    };
    error(kind, stage)
}

pub(super) fn read_sealed(
    connection: &Connection,
    generation: StoreGeneration,
) -> Result<Option<SealedState>, LinuxStorageError> {
    connection
        .query_row(
            "SELECT sealed_state FROM sealed_commits WHERE generation = ?1",
            [to_sql_generation(generation)?],
            |row| {
                Ok(
                    blob(row, 0, MAX_SEALED_STATE_BYTES, ErrorStage::Read).and_then(|value| {
                        SealedState::from_sealed_bytes(value)
                            .map_err(|value| repository_error(value, ErrorStage::Read))
                    }),
                )
            },
        )
        .optional()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::Read))?
        .transpose()
}
