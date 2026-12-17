//! Fixed-supply, uniform-random credit recycling for a small trusted
//! Wobbegong federation.
//!
//! This is deliberately a **pseudonymous, publicly trackable and revocable
//! position** model. It is not an unlinkable bearer-note construction: a
//! coordinator cannot forcibly sample a conventional hidden unspent-note set.
//! A future shielded design needs reviewed fixed-denomination revocable slots,
//! an accumulator/MPC construction, or equivalent cryptography.
//!
//! The state machine performs no cryptography. [`VerificationHooks`] is a
//! fail-closed integration boundary for authenticated contribution receipts,
//! transfer authority, service-obligation locks, releases, and public beacon
//! randomness. [`RecyclingJournal`] supplies a local append-and-sync command log
//! and exact restart rebuild, but callers must still compute and independently
//! anchor each supplied [`StateRoot`] from the complete canonical post-state
//! before exposing a successful transition outside the local fixture.

#![forbid(unsafe_code)]

mod codec;
mod engine;
mod journal;
mod model;

pub use codec::{CommandCodecError, RECYCLING_COMMAND_VERSION, RecyclingCommand, RecyclingReceipt};
pub use engine::{RecyclingLedger, uniform_index};
pub use journal::{HARD_MAX_JOURNAL_BYTES, JournalError, JournalRecovery, RecyclingJournal};
pub use model::*;
