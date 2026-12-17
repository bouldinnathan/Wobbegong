# ADR 0001: Rust security core and staged bootstrap

- Status: accepted
- Scope: bootstrap milestone
- Date: 2026-07-27

## Context

The repository contained research and build plans but no executable code. The
master plan requires a memory-safe shared core and explicitly says not to build
every feature in one unreviewable pass. Identity, canonical protocol state,
replay protection, capacity conservation, and carrier boundaries must not be
implemented independently in multiple client languages.

## Decision

Bootstrap a Rust 2024 workspace. Put carrier-facing protocol types and all
security/accounting state machines in small library crates with forbidden
unsafe code, checked arithmetic, deterministic transitions, and adversarial
unit tests. Higher-level clients will call this core rather than reimplementing
protocol rules.

The first vertical slice is the non-cash cooperative resource bank: physical
resource reservations, storage reciprocity, purpose-bound note redemption,
credit conservation, provider bonds, and settlement. It does not include a
home-grown cryptographic primitive, consensus algorithm, arbitrary-code
runner, or a claim of production security. Cryptographic and permissioned-BFT
implementations remain behind reviewed-library interfaces until their Phase 0
spikes and independent review gates pass.

## Consequences

- The workspace is runnable before any UI or network daemon exists.
- Tests can establish state-machine invariants without pretending synthetic
  ciphertext is real E2EE.
- Flutter, Tauri, Kotlin Multiplatform, and native client choices remain open
  until the required platform spike is measured.
- Completing the full product remains a sequence of integrated milestones;
  this decision does not collapse the plan's security gates.
