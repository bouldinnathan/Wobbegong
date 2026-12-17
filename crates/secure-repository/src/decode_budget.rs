//! Monotonic repository decoder backing charges, shared by nested payloads.
use std::cell::Cell;
use std::mem::size_of;

use super::model_clone_backing::{Bound, add, allocation, multiply};
use super::snapshot_backing::collection;
use super::{
    EncryptedContentRecord, PinnedContactHistoryRecord, RecoveryCatalogRecord, RepositoryError,
    StateAeadNonce, TombstoneRecord,
};

pub(super) struct Budget {
    limit: usize,
    used: Cell<usize>,
    failed: Cell<bool>,
}

impl Budget {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: Cell::new(0),
            failed: Cell::new(false),
        }
    }

    pub(super) fn charge(&self, amount: Bound) -> Result<(), RepositoryError> {
        if !self.failed.get()
            && let Ok(next) = amount.and_then(|value| add(self.used.get(), value))
            && next <= self.limit
        {
            self.used.set(next);
            return Ok(());
        }
        self.failed.set(true);
        Err(RepositoryError::CapacityExceeded)
    }

    // Nested constructors map errors to their existing format errors. Preserve
    // the original admission failure, which can never be cleared by that mapping.
    pub(super) fn finish<T>(
        &self,
        result: Result<T, RepositoryError>,
    ) -> Result<T, RepositoryError> {
        if self.failed.get() {
            Err(RepositoryError::CapacityExceeded)
        } else {
            result
        }
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> usize {
        self.used.get()
    }
}

pub(super) fn vector_backing<T>(count: usize) -> Bound {
    allocation(multiply(count, size_of::<T>())?)
}

pub(super) fn tree_backing<K, V>(count: usize) -> Bound {
    if count == 0 {
        return Ok(0);
    }
    // Retained nodes plus transient insertion/root-split fringe. Payloads in
    // values are charged separately by their own decoder allocation helpers.
    add(
        multiply(2, super::model_clone_backing::tree::<K, V>(count)?)?,
        super::staging_growth::tree_growth::<K, V>(0, count, 1)?,
    )
}

fn work_vectors<T>(count: usize, copies: usize) -> Bound {
    if count == 0 {
        return Ok(0);
    }
    // Old/new geometric collection buffers and stable-sort scratch. The same
    // reviewed std assumptions as snapshot/staging accounting apply here.
    multiply(copies, vector_backing::<T>(multiply(2, count)?.max(64))?)
}

pub(super) fn recovery_scratch(
    live: usize,
    tombstones: usize,
    catalog: usize,
    contacts: usize,
    nonces: usize,
) -> Bound {
    let nested = add(add(nonces, catalog)?, contacts)?;
    [
        // RecoveryImportBatch's five collections and installation's nonce set.
        collection(live)?,
        collection(tombstones)?,
        collection(catalog)?,
        collection(contacts)?,
        collection(nested)?,
        collection(add(3, nested)?)?,
        // Zipped record/nonce collection and sort, then unzipped output records.
        work_vectors::<(EncryptedContentRecord, StateAeadNonce)>(live, 3)?,
        work_vectors::<(TombstoneRecord, StateAeadNonce)>(tombstones, 3)?,
        work_vectors::<EncryptedContentRecord>(live, 3)?,
        work_vectors::<TombstoneRecord>(tombstones, 3)?,
        // Both unzip nonce buffers and their extension's old/new storage.
        work_vectors::<StateAeadNonce>(nonces, 8)?,
        work_vectors::<RecoveryCatalogRecord>(catalog, 1)?,
        work_vectors::<PinnedContactHistoryRecord>(contacts, 1)?,
    ]
    .into_iter()
    .try_fold(0, add)
}
