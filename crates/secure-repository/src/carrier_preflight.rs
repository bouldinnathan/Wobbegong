//! Fixed carrier journal validation without cloning the repository.

use crate::{RepositoryContractModel, RepositoryError, RepositoryMutation, RepositoryTransaction};

impl RepositoryContractModel {
    /// Checks one carrier begin/completion against this model without changing it.
    ///
    /// Uses the same CAS, coupling, generation and journal validation as staging.
    /// Only a singleton carrier mutation is supported, so validation does not copy
    /// stored ciphertext or allocate scratch proportional to repository size.
    /// Success returns no claim, candidate, commit or dispatch authority. Actual
    /// commits must still perform canonical validation, custody/admission and CAS;
    /// this check cannot guarantee that a later commit will succeed.
    ///
    /// # Errors
    ///
    /// Stale writer/generation/tip errors retain staging order. Other transaction
    /// shapes return `InvalidCarrierJournal`. A supported shape retains staging's
    /// coupling, overflow, capacity, receipt, cancellation and exact-claim errors.
    pub fn check_carrier_transaction_v1(
        &self,
        transaction: &RepositoryTransaction,
    ) -> Result<(), RepositoryError> {
        self.check_transaction_anchor(transaction)?;
        match transaction.mutations.as_slice() {
            [RepositoryMutation::BeginCarrierCall(begin)] => {
                let commit = self.checked_transaction_commit(transaction)?;
                self.checked_carrier_begin(*begin, commit).map(|_| ())
            }
            [RepositoryMutation::CompleteCarrierCall(completion)] => {
                let commit = self.checked_transaction_commit(transaction)?;
                self.checked_carrier_completion(*completion, commit)
                    .map(|_| ())
            }
            _ => Err(RepositoryError::InvalidCarrierJournal),
        }
    }
}
