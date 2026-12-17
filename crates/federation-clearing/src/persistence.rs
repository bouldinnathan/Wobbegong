use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSnapshot {
    pub revision: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    #[error("repository compare-and-swap conflict")]
    Conflict,
    #[error("repository I/O failure: {0}")]
    Io(String),
    #[error("repository commit outcome is ambiguous: {0}")]
    Ambiguous(String),
}

/// Atomic snapshot persistence interface.
///
/// `compare_and_swap` must make the entire byte slice durable atomically before
/// returning success.  It may return [`StoreError::Ambiguous`] after a crash-like
/// transport failure even if the bytes committed; the engine resolves that case
/// by reading and comparing the repository before publishing state.
pub trait StateRepository {
    /// Loads the latest complete durable snapshot, if one exists.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when repository I/O fails or the outcome cannot be
    /// established safely.
    fn load(&mut self) -> Result<Option<StoredSnapshot>, StoreError>;

    /// Replaces the snapshot only when its current revision equals `expected_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Conflict`] when the revision differs, or another
    /// [`StoreError`] when durability fails or the commit outcome is ambiguous.
    fn compare_and_swap(
        &mut self,
        expected_revision: Option<u64>,
        bytes: &[u8],
    ) -> Result<u64, StoreError>;
}

#[derive(Debug, Clone, Default)]
pub struct MemoryStateRepository {
    snapshot: Option<StoredSnapshot>,
}

impl MemoryStateRepository {
    #[must_use]
    pub fn from_snapshot(snapshot: StoredSnapshot) -> Self {
        Self {
            snapshot: Some(snapshot),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<&StoredSnapshot> {
        self.snapshot.as_ref()
    }
}

impl StateRepository for MemoryStateRepository {
    fn load(&mut self) -> Result<Option<StoredSnapshot>, StoreError> {
        Ok(self.snapshot.clone())
    }

    fn compare_and_swap(
        &mut self,
        expected_revision: Option<u64>,
        bytes: &[u8],
    ) -> Result<u64, StoreError> {
        let current = self.snapshot.as_ref().map(|snapshot| snapshot.revision);
        if current != expected_revision {
            return Err(StoreError::Conflict);
        }
        let revision = match current {
            Some(value) => value
                .checked_add(1)
                .ok_or_else(|| StoreError::Io("repository revision overflow".into()))?,
            None => 0,
        };
        self.snapshot = Some(StoredSnapshot {
            revision,
            bytes: bytes.to_vec(),
        });
        Ok(revision)
    }
}
