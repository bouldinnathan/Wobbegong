# Federation recycling

`wobbegong-federation-recycling` is the friends-only fixed-supply credit
accounting kernel. Every resource class has an independent cap whose complete
genesis supply begins in its recycling pool. Verified contribution rewards use
that pool first. When it is short, the kernel selects eligible unlocked units
uniformly without replacement from caller-supplied random words only after a
mandatory hook authenticates their binding to an externally operated public
beacon. The crate does not operate or make that beacon unbiased.

The implementation deliberately models pseudonymous, publicly trackable and
revocable variable-value positions. It does not claim Monero/Zcash-style
unlinkability: conventional hidden bearer notes cannot be forcibly sampled by
a coordinator. A shielded successor would need reviewed fixed-denomination
revocable slots, an accumulator/MPC construction, or equivalent cryptography.

Core invariants and policies:

- `pool + positioned units == fixed supply` independently for each class;
- selection is weighted by units, not accounts or position count, with no age
  fields or age weighting;
- ceiling-rounded transfer tax returns to the same class pool, so transaction
  splitting cannot reduce tax, and zero-net transfers are rejected;
- locked units require a one-use authenticated service obligation and bounded
  terminal epoch, and are automatically eligible after authenticated expiry;
- reward sources, compensation sources, randomness IDs, operation IDs, and all
  output position IDs are permanent one-use domains with exact retry support;
- per-reward, per-epoch, input, position, retained-record, and retained-byte
  ceilings fail closed without partial mutation.

`VerificationHooks` is mandatory. An integration must authenticate
contribution/transfer/lock evidence, authenticate the claimed random words and
beacon-epoch binding under a reviewed external policy, and validate the caller-
supplied successor root by reproducing the canonical staged transition. The
hooks cannot by themselves make the external beacon unpredictable or unbiased;
hooks are pure.

`RecyclingJournal` is the local M0 durability boundary. It pins the exact genesis
configuration, stores versioned canonical typed commands in bounded checksummed
frames whose length and complemented length are both validated, stages each
transition on a cloned ledger, syncs the command before
advancing live memory, and reconstructs the complete ledger through the normal
verification and expected-state gates on restart. It rejects unknown versions,
non-canonical commands, complete corruption, gaps, stale roots, and replay-domain
violations. Only a physically incomplete final frame is truncated as a narrowly
recoverable torn write; a corrupted complete length field cannot be disguised
as one. An uncertain append poisons the open handle until it is reopened. An
optional expected tip is checked before any torn-tail repair and lets an
independently authenticated state checkpoint fail closed against rollback or
omission.

This journal is not consensus, a wallet, a network service, a cryptographic
state-root implementation, or external finality. The position-visible ledger
remains a valueless local policy oracle under the crypto-economic moratorium.
Journal growth is capped and there is no online compaction; reaching the cap
requires a future authenticated offline epoch rollover rather than tombstone
eviction.
