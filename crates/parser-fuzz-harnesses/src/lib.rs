//! Compile-checked, engine-agnostic entry points for selected public parsers.
//!
//! This crate deliberately contains no fuzz-engine, sanitizer, or external-job
//! integration. Its deterministic tests are a smoke corpus, not evidence that
//! coverage-guided fuzzing has run.

#![forbid(unsafe_code)]

use wobbegong_federation_recycling::RecyclingCommand;
use wobbegong_relay_pool::RelayRecoveryTip;
use wobbegong_resource_ledger::LedgerRecoveryTip;

/// Exercises the public legacy recycling-command parser once.
///
/// Rejected inputs return normally. Accepted inputs must re-encode to the exact
/// input bytes.
///
/// # Panics
///
/// Intentionally panics if an accepted command cannot be re-encoded or if its
/// re-encoding is not byte-identical. Any parser or encoder panic also
/// propagates. A fuzz engine should preserve every such failure as a finding.
pub fn fuzz_one_recycling_command(input: &[u8]) {
    if let Ok(command) = RecyclingCommand::decode_canonical(input) {
        let reencoded = command.encode_canonical();
        assert!(
            matches!(reencoded.as_deref(), Ok(bytes) if bytes == input),
            "accepted recycling command did not re-encode byte-identically"
        );
    }
}

/// Exercises the public relay recovery-tip parser once.
///
/// Rejected inputs return normally. Accepted inputs must re-encode to the exact
/// input bytes.
///
/// # Panics
///
/// Intentionally panics if an accepted tip fails the canonical round-trip
/// invariant. Any parser or encoder panic also propagates. A fuzz engine should
/// preserve every such failure as a finding.
pub fn fuzz_one_relay_recovery_tip(input: &[u8]) {
    if let Ok(tip) = RelayRecoveryTip::from_canonical_bytes(input) {
        assert_eq!(
            tip.canonical_bytes(),
            input,
            "accepted relay recovery tip did not re-encode byte-identically"
        );
    }
}

/// Exercises the public installation-ledger recovery-tip parser once.
///
/// Rejected inputs return normally. Accepted inputs must re-encode to the exact
/// input bytes.
///
/// # Panics
///
/// Intentionally panics if an accepted tip fails the canonical round-trip
/// invariant. Any parser or encoder panic also propagates. A fuzz engine should
/// preserve every such failure as a finding.
pub fn fuzz_one_ledger_recovery_tip(input: &[u8]) {
    if let Ok(tip) = LedgerRecoveryTip::from_canonical_bytes(input) {
        assert_eq!(
            tip.canonical_bytes(),
            input,
            "accepted ledger recovery tip did not re-encode byte-identically"
        );
    }
}
