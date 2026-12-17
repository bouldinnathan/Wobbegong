//! Per-staging backing estimate. No allocation or mutation authority is granted.
use std::mem::size_of;

use super::model_clone_backing::{Bound, add, allocation, multiply, tree};
use super::staging_growth::{Growth, possible_rows, tree_growth};
use super::{OpaqueStateHandle, RepositoryContractModel, RepositoryTransaction};

// Current coupling scratch: six claim/count trees, three required-nonce trees,
// five event/consumer trees. Whole-effect validators add at most twelve trees
// (incoming 3, queued ACK 4, received ACK 5). Application adds at most eight
// (batch validation/nonces, pending-offer and recovery-import checks). These
// phases need not coexist, but charge their sum. None stores owned payloads.
const SCRATCH_TREES: usize = 14 + 12 + 8;
type ScratchKey = (OpaqueStateHandle, u64);
type ScratchValue = OpaqueStateHandle;

pub(super) fn scratch_backing(rows: usize) -> Bound {
    // These key/value sizes dominate all current staging validation collections.
    // Double the stable node bound and include a growing right fringe for bulk
    // construction, whose intermediate nodes may not yet have minimum occupancy.
    let nodes = add(
        multiply(2, tree::<ScratchKey, ScratchValue>(rows)?)?,
        tree_growth::<ScratchKey, ScratchValue>(0, rows, 1)?,
    )?;
    // BTree FromIterator first collects a Vec and stable-sorts it. Charge three
    // full buffers: collection/reallocation old+new and sort scratch, each with
    // capacity max(64,2*rows). This also covers the sort's small fixed minimum.
    // Current std Vec grows geometrically; review with std/toolchain changes:
    // https://doc.rust-lang.org/src/alloc/collections/btree/map.rs.html
    // https://doc.rust-lang.org/src/alloc/raw_vec/mod.rs.html
    // https://doc.rust-lang.org/src/core/slice/sort/stable/mod.rs.html
    let capacity = multiply(2, rows)?.max(64);
    let buffer = allocation(multiply(capacity, size_of::<(ScratchKey, ScratchValue)>())?)?;
    let trees = multiply(SCRATCH_TREES, add(nodes, multiply(3, buffer)?)?)?;
    // Three generic coupling lists and the received-ACK list collect references.
    // Include old+new allocations for a growth step; no referenced payload clone.
    let references = multiply(8, allocation(multiply(capacity, size_of::<usize>())?)?)?;
    add(trees, references)
}

impl RepositoryContractModel {
    /// Conservatively accounts for backing retained or allocated while staging.
    ///
    /// Counts the original and its clone, the complete input and one additional
    /// input-sized copy allowance, typed mutation tree growth, new account boxes,
    /// and coupling/application collections (including collection/sort buffers).
    /// Recovery import clones each nested record once; event indexing clones its
    /// operation vector once. Other mutation payloads move into the candidate.
    /// Replacements and deletes never subtract backing before work completes.
    ///
    /// This metadata-only traversal allocates nothing. The estimate depends on
    /// the reviewed standard-library tree/Vec layout and the existing mutation
    /// implementation. It excludes stack frames, allocator/RSS internals, snapshot
    /// validation/encoding, decoding, SQL/custody and other concurrent work. It is
    /// not authentication, canonical validation, persistence or aggregate admission.
    ///
    /// # Errors
    /// Returns `CapacityExceeded` if any component or checked sum overflows.
    pub fn staging_backing_bound_v1(&self, transaction: &RepositoryTransaction) -> Bound {
        let rows = possible_rows(&transaction.mutations)?;
        let growth = Growth::new(self, rows);
        let original_and_clone = multiply(2, self.clone_backing_bound_v1()?)?;
        let input_and_copies = multiply(2, transaction.backing_bound_v1()?)?;
        let bytes = add(original_and_clone, input_and_copies)?;
        let bytes = add(bytes, scratch_backing(rows)?)?;
        transaction
            .mutations
            .iter()
            .try_fold(bytes, |total, mutation| {
                add(total, growth.mutation(mutation)?)
            })
    }
}
