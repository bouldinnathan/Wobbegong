use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use wobbegong_messaging_core::{
    AdapterId, CarrierAcceptance, CarrierFailure, CarrierMode, CarrierOperation, CarrierPort,
    CarrierProfile, CarrierReceiptId, CarrierSubmission, CarrierSubmitOutcome, CoreError,
    CoreLimits, DeliveryState, Directionality, ENCRYPTED_LOCAL_STATE_AVAILABLE,
    ENDPOINT_ENCRYPTION_AVAILABLE, HARD_MAX_BUFFERED_CIPHERTEXT_BYTES, HARD_MAX_DELIVERIES,
    MessagingCore, PATH_ENCRYPTION_AVAILABLE, PRODUCTION_REMOTE_SEND_ENABLED, RouteCapability,
    RouteHandle,
};
use wobbegong_protocol::{
    CiphertextFrame, HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES, Lane, OpaqueEnvelope, OpaqueId,
    PaddingClass,
};

const SOURCE: &str = include_str!("../src/lib.rs");
const MANIFEST: &str = include_str!("../Cargo.toml");
const README: &str = include_str!("../README.md");

const _: () = {
    assert!(!ENDPOINT_ENCRYPTION_AVAILABLE);
    assert!(!PATH_ENCRYPTION_AVAILABLE);
    assert!(!ENCRYPTED_LOCAL_STATE_AVAILABLE);
    assert!(!PRODUCTION_REMOTE_SEND_ENABLED);
};

fn adapter(byte: u8) -> AdapterId {
    AdapterId::from_local_bytes([byte; 16]).expect("nonzero adapter fixture")
}

fn handle(byte: u8) -> RouteHandle {
    RouteHandle::from_opaque_bytes([byte; 32]).expect("nonzero route fixture")
}

fn route(
    adapter_id: AdapterId,
    lane: Lane,
    expires_at_ms: u64,
    max_ciphertext_bytes: usize,
) -> RouteCapability {
    RouteCapability::new(
        adapter_id,
        handle(0x33),
        lane,
        expires_at_ms,
        max_ciphertext_bytes,
    )
    .expect("valid route fixture")
}

fn carrier_profile(
    lanes: &[Lane],
    operations: &[CarrierOperation],
    directionality: Directionality,
    mode: CarrierMode,
    max_ciphertext_bytes: usize,
    max_in_flight: usize,
) -> Result<CarrierProfile, CoreError> {
    CarrierProfile::new(
        adapter(1),
        lanes.iter().copied().collect(),
        operations.iter().copied().collect(),
        directionality,
        mode,
        max_ciphertext_bytes,
        max_in_flight,
    )
}

fn envelope(sequence: u64, lane: Lane, bytes: usize, expires_at_ms: u64) -> OpaqueEnvelope {
    let fixture_byte = sequence.to_be_bytes()[7].max(1);
    let frame = CiphertextFrame::from_crypto_output(
        OpaqueId::from_random_bytes([fixture_byte; 32]).expect("nonzero frame fixture"),
        "external-contract/v1",
        vec![0xA5; bytes],
    )
    .expect("bounded ciphertext fixture");
    OpaqueEnvelope::new(
        OpaqueId::from_random_bytes([0x55; 32]).expect("nonzero path fixture"),
        1,
        sequence,
        1,
        expires_at_ms,
        lane,
        PaddingClass::Kibi4,
        vec![frame],
    )
    .expect("valid envelope fixture")
}

fn assert_core_error<T>(result: &Result<T, CoreError>, expected: CoreError) {
    if let Err(actual) = result {
        assert_eq!(*actual, expected);
    } else {
        panic!("expected {expected:?}");
    }
}

fn section(source: &'static str, start: &str, end: &str) -> &'static str {
    let (_, remainder) = source.split_once(start).expect("section start must exist");
    let crlf_end = end.replace("\r\n", "\n").replace('\n', "\r\n");
    let end_at = match (remainder.find(end), remainder.find(&crlf_end)) {
        (Some(lf), Some(crlf)) => lf.min(crlf),
        (Some(found), None) | (None, Some(found)) => found,
        (None, None) => panic!("section end must exist"),
    };
    &remainder[..end_at]
}

fn code_without_line_comments(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn source_sections_accept_lf_and_crlf_checkouts() {
    assert_eq!(section("startbody\nend", "start", "\nend"), "body");
    assert_eq!(section("startbody\r\nend", "start", "\nend"), "body");
}

#[test]
fn identifiers_routes_and_process_limits_fail_closed_at_every_edge() {
    assert_eq!(
        AdapterId::from_local_bytes([0; 16]),
        Err(CoreError::InvalidAdapterId)
    );
    assert_eq!(
        RouteHandle::from_opaque_bytes([0; 32]),
        Err(CoreError::InvalidRouteCapability)
    );
    assert_eq!(
        CarrierReceiptId::from_opaque_bytes([0; 32]),
        Err(CoreError::InvalidCarrierReceipt)
    );

    let adapter_id = adapter(0x11);
    assert_eq!(adapter_id.as_bytes(), [0x11; 16]);
    let route_handle = handle(0x22);
    assert_eq!(route_handle.as_bytes(), [0x22; 32]);

    for invalid in [
        RouteCapability::new(adapter_id, route_handle, Lane::Event, 0, 1),
        RouteCapability::new(adapter_id, route_handle, Lane::Event, 1, 0),
        RouteCapability::new(
            adapter_id,
            route_handle,
            Lane::Event,
            1,
            HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES + 1,
        ),
    ] {
        assert_eq!(invalid, Err(CoreError::InvalidRouteCapability));
    }

    let capability = RouteCapability::new(
        adapter_id,
        route_handle,
        Lane::Bulk,
        u64::MAX,
        HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES,
    )
    .expect("hard route bounds are inclusive");
    assert_eq!(capability.adapter_id(), adapter_id);
    assert_eq!(capability.handle(), route_handle);
    assert_eq!(capability.lane(), Lane::Bulk);

    for invalid in [
        CoreLimits::new(0, 1),
        CoreLimits::new(1, 0),
        CoreLimits::new(HARD_MAX_DELIVERIES + 1, 1),
        CoreLimits::new(1, HARD_MAX_BUFFERED_CIPHERTEXT_BYTES + 1),
    ] {
        assert_eq!(invalid, Err(CoreError::InvalidLimits));
    }
    assert!(CoreLimits::new(HARD_MAX_DELIVERIES, HARD_MAX_BUFFERED_CIPHERTEXT_BYTES).is_ok());
}

#[test]
fn opaque_route_and_receipt_debug_output_is_redacted() {
    let route_handle = handle(0xAB);
    assert_eq!(format!("{route_handle:?}"), "RouteHandle([REDACTED])");

    let capability = route(adapter(0x11), Lane::Event, 999, 7);
    let capability_debug = format!("{capability:?}");
    assert!(capability_debug.contains("handle: \"[REDACTED]\""));
    assert!(!capability_debug.contains("171"));

    let receipt_id =
        CarrierReceiptId::from_opaque_bytes([0xCD; 32]).expect("nonzero receipt fixture");
    assert_eq!(format!("{receipt_id:?}"), "CarrierReceiptId([REDACTED])");

    // A public CarrierReceipt cannot be constructed while the production gate
    // keeps every DeliveryId unreachable, so pin its formatter structurally.
    let receipt_debug = section(
        SOURCE,
        "impl Debug for CarrierReceipt {",
        "impl CarrierReceipt {",
    );
    assert!(receipt_debug.contains(".field(\"id\", &\"[REDACTED]\")"));
    assert!(!receipt_debug.contains("&self.id"));
}

#[test]
fn contradictory_carrier_capabilities_are_rejected() {
    let invalid_profiles = [
        carrier_profile(
            &[],
            &[],
            Directionality::HalfDuplex,
            CarrierMode::Online,
            1,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit],
            Directionality::InboundOnly,
            CarrierMode::Online,
            1,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Receive],
            Directionality::OutboundOnly,
            CarrierMode::Online,
            1,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit],
            Directionality::FullDuplex,
            CarrierMode::PhysicalHandoff,
            1,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit, CarrierOperation::Cancel],
            Directionality::OutboundOnly,
            CarrierMode::PhysicalHandoff,
            1,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit, CarrierOperation::RemoteProbe],
            Directionality::OutboundOnly,
            CarrierMode::PhysicalHandoff,
            1,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit, CarrierOperation::LiveHealth],
            Directionality::OutboundOnly,
            CarrierMode::PhysicalHandoff,
            1,
            1,
        ),
    ];
    for profile in invalid_profiles {
        assert_eq!(profile, Err(CoreError::InvalidCarrierProfile));
    }
}

#[test]
fn carrier_bounds_are_nonzero_and_hard_capped() {
    let invalid_profiles = [
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit],
            Directionality::OutboundOnly,
            CarrierMode::Online,
            0,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit],
            Directionality::OutboundOnly,
            CarrierMode::Online,
            HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES + 1,
            1,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit],
            Directionality::OutboundOnly,
            CarrierMode::Online,
            1,
            0,
        ),
        carrier_profile(
            &[Lane::Event],
            &[CarrierOperation::Submit],
            Directionality::OutboundOnly,
            CarrierMode::Online,
            1,
            HARD_MAX_DELIVERIES + 1,
        ),
    ];
    for profile in invalid_profiles {
        assert_eq!(profile, Err(CoreError::InvalidCarrierProfile));
    }
}

#[test]
fn coherent_online_and_physical_profiles_remain_distinct() {
    let online = carrier_profile(
        &[Lane::Event],
        &[
            CarrierOperation::Submit,
            CarrierOperation::Cancel,
            CarrierOperation::Receive,
            CarrierOperation::RemoteProbe,
            CarrierOperation::LiveHealth,
        ],
        Directionality::FullDuplex,
        CarrierMode::Online,
        HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES,
        HARD_MAX_DELIVERIES,
    )
    .expect("coherent online carrier");
    assert_eq!(online.adapter_id(), adapter(1));
    assert_eq!(online.directionality(), Directionality::FullDuplex);
    assert_eq!(online.mode(), CarrierMode::Online);
    for operation in [
        CarrierOperation::Submit,
        CarrierOperation::Cancel,
        CarrierOperation::Receive,
        CarrierOperation::RemoteProbe,
        CarrierOperation::LiveHealth,
    ] {
        assert!(online.supports_operation(operation));
    }

    let physical = carrier_profile(
        &[Lane::Event],
        &[CarrierOperation::Submit],
        Directionality::OutboundOnly,
        CarrierMode::PhysicalHandoff,
        1,
        1,
    )
    .expect("minimal physical handoff profile");
    assert!(physical.supports_operation(CarrierOperation::Submit));
    assert!(!physical.supports_operation(CarrierOperation::Cancel));
}

struct SurfaceProbePort {
    profile: CarrierProfile,
    submissions: usize,
}

impl CarrierPort for SurfaceProbePort {
    fn profile(&self) -> &CarrierProfile {
        &self.profile
    }

    fn submit(
        &mut self,
        submission: CarrierSubmission<'_>,
    ) -> Result<CarrierSubmitOutcome, CarrierFailure> {
        self.submissions += 1;
        let _opaque_only = (
            submission.delivery_id(),
            submission.route_handle(),
            submission.envelope().frames().len(),
        );
        Err(CarrierFailure::FailedClosed)
    }
}

#[test]
fn production_gate_precedes_validation_retention_and_carrier_access() {
    let adapter_id = adapter(1);
    let mut core = MessagingCore::new(CoreLimits::new(1, 1).expect("bounded limits"))
        .expect("production-disabled core");

    let attempts = [
        core.queue_encrypted(
            envelope(1, Lane::Event, 1, 1_000),
            route(adapter_id, Lane::Event, 1_000, 1),
            10,
        ),
        core.queue_encrypted(
            envelope(2, Lane::Event, 2, 1_000),
            route(adapter_id, Lane::Event, 1_000, 1),
            10,
        ),
        core.queue_encrypted(
            envelope(3, Lane::Event, 1, 10),
            route(adapter_id, Lane::Event, 1_000, 1),
            10,
        ),
        core.queue_encrypted(
            envelope(4, Lane::Event, 1, 1_000),
            route(adapter_id, Lane::Control, 1_000, 1),
            10,
        ),
    ];
    for attempt in attempts {
        assert_core_error(&attempt, CoreError::EncryptionUnavailable);
    }
    assert!(core.is_empty());
    assert_eq!(core.len(), 0);
    assert_eq!(core.buffered_ciphertext_bytes(), 0);

    let profile = CarrierProfile::new(
        adapter_id,
        BTreeSet::from([Lane::Event]),
        BTreeSet::from([CarrierOperation::Submit]),
        Directionality::OutboundOnly,
        CarrierMode::Online,
        1,
        1,
    )
    .expect("probe profile");
    let probe = SurfaceProbePort {
        profile,
        submissions: 0,
    };
    assert!(probe.profile().supports_operation(CarrierOperation::Submit));
    assert_eq!(probe.submissions, 0);
}

#[test]
fn delivery_and_acceptance_states_have_no_ambiguous_sent_alias() {
    let states = [
        DeliveryState::Queued,
        DeliveryState::SubmissionAmbiguous,
        DeliveryState::CancellationAmbiguous,
        DeliveryState::CancellationTooLate,
        DeliveryState::CarrierAccepted,
        DeliveryState::CarrierStored,
        DeliveryState::PartiallyDelivered,
        DeliveryState::DeviceAcknowledged,
        DeliveryState::BlockedByPolicy,
        DeliveryState::Unavailable,
        DeliveryState::Expired,
        DeliveryState::Cancelled,
    ];
    for (index, left) in states.iter().enumerate() {
        for right in &states[index + 1..] {
            assert_ne!(left, right);
        }
    }

    let acceptance = [
        CarrierAcceptance::Accepted,
        CarrierAcceptance::Stored,
        CarrierAcceptance::Partial,
    ];
    for (index, left) in acceptance.iter().enumerate() {
        for right in &acceptance[index + 1..] {
            assert_ne!(left, right);
        }
    }

    let state_enum = section(SOURCE, "pub enum DeliveryState", "impl DeliveryState");
    assert!(!state_enum.contains("Sent"));
    let acceptance_mapping = section(
        SOURCE,
        "const fn delivery_state_for_acceptance",
        "#[cfg(test)]\nmod tests",
    );
    assert!(!acceptance_mapping.contains("DeviceAcknowledged"));
}

#[test]
fn errors_are_fixed_bounded_values_without_carrier_controlled_text() {
    fn assert_error_contract<T: Copy + Error + Send + Sync + 'static>() {}
    assert_error_contract::<CoreError>();

    let errors = [
        CoreError::EncryptionUnavailable,
        CoreError::InvalidAdapterId,
        CoreError::InvalidCarrierProfile,
        CoreError::InvalidRouteCapability,
        CoreError::InvalidOrExpiredRoute,
        CoreError::InvalidLimits,
        CoreError::DeliveryTableFull,
        CoreError::CiphertextBufferFull,
        CoreError::RouteLimitExceeded,
        CoreError::CarrierLimitExceeded,
        CoreError::CarrierInFlightFull,
        CoreError::LaneUnsupported,
        CoreError::CarrierOperationUnsupported,
        CoreError::AdapterMismatch,
        CoreError::UnknownDelivery,
        CoreError::InvalidDeliveryTransition,
        CoreError::InvalidCarrierReceipt,
        CoreError::DuplicateCarrierReceipt,
        CoreError::CarrierUnavailable,
        CoreError::CarrierBackpressure,
        CoreError::CarrierSubmissionAmbiguous,
        CoreError::CarrierCancellationAmbiguous,
        CoreError::SizeOverflow,
        CoreError::DeliveryIdExhausted,
        CoreError::AccountingInvariantViolated,
    ];
    for error in errors {
        let rendered = error.to_string();
        assert_ne!(rendered.len(), 0);
        assert!(rendered.len() <= 64);
        assert!(rendered.is_ascii());
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains("attacker-controlled-canary"));
    }
}

#[test]
fn dispatch_and_cancel_call_carriers_only_after_capability_checks() {
    let dispatch = section(
        SOURCE,
        "pub fn dispatch<P: CarrierPort>",
        "/// Reconciles a fenced submission with a matching carrier receipt.",
    );
    let gate = dispatch
        .find("self.encryption_gate")
        .expect("dispatch encryption gate");
    let profile = dispatch.find("port.profile()").expect("validated profile");
    let adapter_match = dispatch
        .find("profile.adapter_id != record.route.adapter_id")
        .expect("adapter capability match");
    let carrier_limits = dispatch
        .find("profile.validate_submission")
        .expect("carrier lane and bound validation");
    let submit = dispatch.find("port.submit(").expect("carrier call");
    assert!(gate < profile);
    assert!(profile < adapter_match);
    assert!(adapter_match < carrier_limits);
    assert!(carrier_limits < submit);

    let cancel = section(
        SOURCE,
        "pub fn cancel<P: CarrierPort>",
        "/// Reconciles a fenced cancellation with one definitive carrier outcome.",
    );
    let cancel_adapter = cancel
        .find("profile.adapter_id != record.route.adapter_id")
        .expect("cancel adapter match");
    let cancel_capability = cancel
        .find("CarrierOperation::Cancel")
        .expect("explicit cancellation capability");
    let cancel_call = cancel.find("port.cancel(").expect("carrier cancel call");
    assert!(cancel_adapter < cancel_capability);
    assert!(cancel_capability < cancel_call);
}

#[test]
fn duplicate_reorder_expiry_and_cancel_guards_remain_explicit() {
    let dispatch = section(
        SOURCE,
        "pub fn dispatch<P: CarrierPort>",
        "/// Reconciles a fenced submission with a matching carrier receipt.",
    );
    assert!(dispatch.contains("DeliveryState::Queued | DeliveryState::Unavailable"));
    assert!(dispatch.contains("DuplicateCarrierReceipt"));
    assert!(dispatch.contains("receipt.delivery_id != delivery_id"));

    let progress = section(
        SOURCE,
        "pub fn record_carrier_progress",
        "/// Cancels locally queued work",
    );
    assert!(progress.contains("receipt.delivery_id != delivery_id"));
    assert!(progress.contains("receipt.id != retained.id"));
    assert!(progress.contains("carrier_acceptance_rank(receipt.acceptance)"));
    assert!(progress.contains("> carrier_acceptance_rank(retained.acceptance)"));
    assert!(!progress.contains("DeviceAcknowledged"));

    let cancel = section(
        SOURCE,
        "pub fn cancel<P: CarrierPort>",
        "/// Reconciles a fenced cancellation with one definitive carrier outcome.",
    );
    assert!(cancel.contains("DeliveryState::Queued"));
    assert!(cancel.contains("DeliveryState::Unavailable"));
    assert!(cancel.contains("record.state.is_terminal()"));
    assert!(cancel.contains("CarrierOperation::Cancel"));

    let expire = section(
        SOURCE,
        "pub fn expire(&mut self",
        "/// Removes one terminal delivery and releases its retained ciphertext.",
    );
    assert!(expire.contains("!record.state.is_terminal()"));
    assert!(expire.contains("record.route.expires_at_ms <= now_ms"));
    assert!(expire.contains("record.envelope.expires_at_ms <= now_ms"));
    assert!(expire.contains("DeliveryState::Expired"));
}

#[test]
fn ambiguous_submissions_are_quarantined_and_receipts_are_adapter_scoped() {
    let dispatch = section(
        SOURCE,
        "pub fn dispatch<P: CarrierPort>",
        "/// Reconciles a fenced submission with a matching carrier receipt.",
    );
    let invalid_receipt = section(
        dispatch,
        "if receipt.delivery_id != delivery_id {",
        "if self.records.values().any",
    );
    assert!(invalid_receipt.contains("DeliveryState::SubmissionAmbiguous"));
    assert!(invalid_receipt.contains("Err(CoreError::InvalidCarrierReceipt)"));

    let duplicate_receipt = section(
        dispatch,
        "if self.records.values().any",
        "let state = delivery_state_for_acceptance",
    );
    assert!(duplicate_receipt.contains("candidate.route.adapter_id == adapter_id"));
    assert!(duplicate_receipt.contains("existing.id == receipt.id"));
    assert!(duplicate_receipt.contains("DeliveryState::SubmissionAmbiguous"));
    assert!(duplicate_receipt.contains("Err(CoreError::DuplicateCarrierReceipt)"));

    let failed_closed = dispatch
        .split_once("Err(CarrierFailure::FailedClosed) =>")
        .expect("ambiguous carrier failure branch")
        .1;
    let quarantine = failed_closed
        .find("DeliveryState::SubmissionAmbiguous")
        .expect("submission quarantine");
    let error = failed_closed
        .find("CoreError::CarrierSubmissionAmbiguous")
        .expect("ambiguous submission error");
    assert!(quarantine < error);

    let reconcile = section(
        SOURCE,
        "pub fn reconcile_ambiguous_submission",
        "/// Applies duplicate, reordered, or advancing carrier-local progress.",
    );
    assert!(reconcile.contains("self.encryption_gate == EncryptionGate::Unavailable"));
    assert!(reconcile.contains("record.state != DeliveryState::SubmissionAmbiguous"));
    assert!(reconcile.contains("receipt.delivery_id != delivery_id"));
    assert!(reconcile.contains("candidate.route.adapter_id == adapter_id"));
    assert!(reconcile.contains("existing.id == receipt.id"));
    assert!(reconcile.contains("delivery_state_for_acceptance(receipt.acceptance)"));
    assert!(!reconcile.contains("DeviceAcknowledged"));
}

#[test]
fn unavailable_and_ambiguous_cancellation_paths_are_separate() {
    let dispatch = section(
        SOURCE,
        "pub fn dispatch<P: CarrierPort>",
        "/// Reconciles a fenced submission with a matching carrier receipt.",
    );
    assert!(dispatch.contains("DeliveryState::Queued | DeliveryState::Unavailable"));
    let unavailable = dispatch
        .split_once("Err(CarrierFailure::Unavailable) =>")
        .expect("unavailable branch")
        .1;
    assert!(unavailable.contains("DeliveryState::Unavailable"));
    assert!(unavailable.contains("Err(CoreError::CarrierUnavailable)"));

    let cancel = section(
        SOURCE,
        "pub fn cancel<P: CarrierPort>",
        "/// Reconciles a fenced cancellation with one definitive carrier outcome.",
    );
    let fenced = section(cancel, "if matches!(", "if record.state.is_terminal()");
    assert!(fenced.contains("DeliveryState::SubmissionAmbiguous"));
    assert!(fenced.contains("DeliveryState::CancellationAmbiguous"));
    assert!(fenced.contains("DeliveryState::CancellationTooLate"));
    let too_late = section(
        cancel,
        "Ok(CarrierCancelOutcome::TooLate) =>",
        "Err(CarrierFailure::Unavailable)",
    );
    assert!(too_late.contains("DeliveryState::CancellationTooLate"));
    let failed_closed = cancel
        .split_once("Err(CarrierFailure::FailedClosed) =>")
        .expect("ambiguous cancellation branch")
        .1;
    let quarantine = failed_closed
        .find("DeliveryState::CancellationAmbiguous")
        .expect("cancellation quarantine");
    let error = failed_closed
        .find("CoreError::CarrierCancellationAmbiguous")
        .expect("ambiguous cancellation error");
    assert!(quarantine < error);

    let reconcile = section(
        SOURCE,
        "pub fn reconcile_ambiguous_cancellation",
        "/// Expires every nonterminal record",
    );
    assert!(reconcile.contains("self.encryption_gate == EncryptionGate::Unavailable"));
    assert!(reconcile.contains("record.state != DeliveryState::CancellationAmbiguous"));
    assert!(reconcile.contains("CarrierCancelOutcome::Cancelled => DeliveryState::Cancelled"));
    assert!(
        reconcile.contains("CarrierCancelOutcome::TooLate => DeliveryState::CancellationTooLate")
    );

    let failure_contract = section(
        SOURCE,
        "pub enum CarrierFailure",
        "/// Narrow carrier boundary.",
    );
    assert_eq!(
        failure_contract
            .matches("created no operation state")
            .count(),
        3
    );
    assert!(failure_contract.contains("FailedClosed"));
}

#[test]
fn terminal_retirement_checks_and_releases_exact_accounted_bytes() {
    let retire = section(
        SOURCE,
        "pub fn retire_terminal",
        "/// Returns one delivery's current state.",
    );
    let terminal_check = retire
        .find("if !record.state.is_terminal()")
        .expect("terminal-state guard");
    let checked_subtract = retire
        .find(".checked_sub(record.ciphertext_bytes)")
        .expect("exact checked accounting release");
    let removal = retire
        .find(".remove(&delivery_id)")
        .expect("record removal");
    let commit = retire
        .find("self.buffered_ciphertext_bytes = next_buffered")
        .expect("accounting commit");
    assert!(terminal_check < checked_subtract);
    assert!(checked_subtract < removal);
    assert!(removal < commit);
    assert!(!retire.contains("saturating_sub"));
    assert!(retire.contains("CoreError::AccountingInvariantViolated"));
}

#[test]
fn tiny_carrier_bounds_do_not_imply_fragmentation_or_reassembly() {
    let adapter_id = adapter(1);
    let profile = CarrierProfile::new(
        adapter_id,
        BTreeSet::from([Lane::Bulk]),
        BTreeSet::from([CarrierOperation::Submit]),
        Directionality::OutboundOnly,
        CarrierMode::StoreAndForward,
        1,
        1,
    )
    .expect("one-byte ciphertext bound is representable");
    assert!(profile.supports_operation(CarrierOperation::Submit));
    let _capability = route(adapter_id, Lane::Bulk, 1_000, 1);

    let production_code = code_without_line_comments(section(
        SOURCE,
        "use std::collections",
        "#[cfg(test)]\nmod tests",
    ));
    for absent in [
        "pub fn fragment",
        "pub fn reassemble",
        "pub struct Fragment",
        "pub enum Fragment",
        "pub struct Reassembly",
    ] {
        assert!(!production_code.contains(absent), "unexpected {absent}");
    }
    assert!(SOURCE.contains("Fragmentation requires a future wire codec."));
    assert!(README.contains("canonical wire codec"));
}

#[test]
fn public_surface_has_no_crypto_provider_semantics_logs_jobs_or_io() {
    let production = section(SOURCE, "use std::collections", "#[cfg(test)]\nmod tests");
    let code = code_without_line_comments(production);

    for forbidden in [
        "std::net",
        "TcpListener",
        "TcpStream",
        "UdpSocket",
        "std::fs",
        "File::open",
        "OpenOptions",
        "std::process",
        "Command::new",
        "std::thread",
        "thread::spawn",
        "async fn",
        "impl Future",
        "println!",
        "eprintln!",
        "dbg!",
        "log::",
        "tracing::",
        "pub fn enable",
        "pub fn encrypt",
        "pub fn decrypt",
        "pub struct Plaintext",
        "pub struct ContentKey",
        "pub struct Message",
        "pub struct Room",
        "pub struct Identity",
        "pub struct Job",
        "pub struct Payment",
        "pub struct Value",
        "plaintext:",
        "content_key:",
        "message_body:",
        "room_id:",
        "filename:",
    ] {
        assert!(!code.contains(forbidden), "forbidden surface: {forbidden}");
    }
    assert!(!code.contains("pub fn new_for_synthetic_tests"));
    assert!(!code.contains("pub enum EncryptionGate"));

    let carrier_trait = code_without_line_comments(section(
        SOURCE,
        "pub trait CarrierPort",
        "/// Process-local retention limits.",
    ));
    assert_eq!(carrier_trait.matches("fn ").count(), 3);
    for forbidden in [
        "plaintext",
        "key",
        "decrypt",
        "identity",
        "room",
        "message",
        "filename",
    ] {
        assert!(
            !carrier_trait.to_ascii_lowercase().contains(forbidden),
            "carrier trait exposes {forbidden}"
        );
    }
}

fn is_client_source(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "wobbegong-local")
        || path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "py" | "js" | "html" | "css" | "cmd"))
}

fn client_source_files(root: &Path) -> Vec<PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).expect("read local-client directory") {
            let entry = entry.expect("read local-client entry");
            let path = entry.path();
            let file_type = entry.file_type().expect("inspect local-client entry");
            if file_type.is_dir() {
                let name = entry.file_name();
                if name != "tests" && name != "__pycache__" {
                    pending.push(path);
                }
            } else if file_type.is_file() && is_client_source(&path) {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[test]
fn dependency_graph_and_plaintext_local_client_remain_isolated() {
    assert_eq!(MANIFEST.matches("path = ").count(), 1);
    assert!(MANIFEST.contains("wobbegong-protocol = { path = \"../protocol\" }"));
    for absent in [
        "features =",
        "wobbegong-local",
        "discord",
        "tokio",
        "reqwest",
        "serde",
    ] {
        assert!(!MANIFEST.to_ascii_lowercase().contains(absent));
    }

    let client_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/wobbegong-local");
    let client_files = client_source_files(&client_root);
    assert!(
        !client_files.is_empty(),
        "local-client source must be present"
    );
    for path in client_files {
        let content = fs::read_to_string(&path).expect("local-client source must be UTF-8");
        let lowercase = content.to_ascii_lowercase();
        for forbidden in [
            "wobbegong-messaging-core",
            "wobbegong_messaging_core",
            "crates/messaging-core",
        ] {
            assert!(
                !lowercase.contains(forbidden),
                "{} imports the sealed messaging core via {forbidden}",
                path.display()
            );
        }
    }
    assert!(!SOURCE.to_ascii_lowercase().contains("discord"));
}
