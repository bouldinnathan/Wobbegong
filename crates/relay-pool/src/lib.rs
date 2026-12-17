//! Measured I2P-inspired participatory relay pools.
//!
//! Advertisements and idle heartbeats provide no usable capacity or earnings.
//! A relay becomes schedulable only after fresh, independent lower-bound
//! measurements. A reservation locks one physical-link budget, and only
//! authenticated delivery accepted against the consumer allocation can earn.
//! Offer/link claims and observer measurements are unusable until a mandatory
//! injected verifier authenticates their complete canonical records.
//!
//! Offer and reservation/replay records have explicit hard and deployment
//! caps. Terminal IDs, consumer commitments, and physical-reservation IDs are
//! never silently evicted, because doing so would reopen replay. [`RelayPool`]
//! is the deterministic state machine; [`RelayPoolStore`] is its crash-safe,
//! lifetime-exclusive coordinator. The store does not expose admission until a
//! versioned journal has rebuilt and validated every record, replay set,
//! capacity index, and authenticated-time watermark. A durable
//! installation-root delegation alone does not reconstruct those relay records.
//! Genesis uses explicit [`RelayPoolStore::create`]. Existing recovery either
//! uses rollback-vulnerable [`RelayPoolStore::open_local_unanchored`] or an
//! exact externally authenticated [`RelayPoolStore::open_verified`] tip; the
//! journal's FNV framing checksum is never treated as authentication.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

mod codec;
mod store;

pub use store::{
    MAX_RELAY_JOURNAL_BYTES, MAX_RELAY_RECOVERY_TIP_EVIDENCE_BYTES,
    MAX_RELAY_RECOVERY_TIP_SNAPSHOT_BYTES, RelayPoolStore, RelayRecoveryMode, RelayRecoveryTip,
    RelayRecoveryTipVerifier, RelayStoreError,
};

/// Hard bound on independently administered measurement observers.
pub const MAX_OBSERVER_ROSTER_MEMBERS: usize = 256;
/// Hard bound on retained authenticated relay offers.
pub const MAX_RELAY_OFFERS: usize = 4_096;
/// Hard bound on retained reservation/replay records.
pub const MAX_RELAY_RESERVATIONS: usize = 65_536;
/// Hard bound on one authenticated-time evidence blob.
pub const MAX_RELAY_TIME_EVIDENCE_BYTES: usize = 4_096;
/// Hard ceiling for one accepted wall-time advance (366 days).
pub const MAX_RELAY_TIME_FORWARD_JUMP_MS: u64 = 31_622_400_000;
/// The project-wide economic moratorium is active. Relay settlement receipts
/// remain provisional evidence and this crate intentionally exposes no mint,
/// transfer, redemption, or value-release operation.
pub const RELAY_SETTLEMENT_MORATORIUM_ACTIVE: bool = true;

/// Nonzero opaque local record identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RelayId(u128);

impl RelayId {
    /// Creates a nonzero identifier.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::ZeroIdentifier`] for zero.
    pub const fn new(value: u128) -> Result<Self, RelayError> {
        if value == 0 {
            return Err(RelayError::ZeroIdentifier);
        }
        Ok(Self(value))
    }

    /// Returns the complete opaque identifier for canonical cross-crate
    /// bindings; it must not be truncated or reinterpreted.
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0
    }
}

macro_rules! digest_id {
    ($name:ident) => {
        #[doc = "Authenticated opaque policy identifier."]
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Creates an identifier from an authenticated nonzero digest.
            ///
            /// # Errors
            ///
            /// Returns [`RelayError::ZeroIdentifier`] for the all-zero value.
            pub fn from_digest(bytes: [u8; 32]) -> Result<Self, RelayError> {
                if bytes == [0; 32] {
                    return Err(RelayError::ZeroIdentifier);
                }
                Ok(Self(bytes))
            }

            /// Returns the complete authenticated identifier.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }
    };
}

digest_id!(OperatorId);
digest_id!(PhysicalLinkId);
digest_id!(FailureDomainId);

/// An authenticated relay-clock position retained without its proof bytes.
/// Both components are monotonic within one recovered pool state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayTimePoint {
    /// Unix wall time in milliseconds.
    pub unix_ms: u64,
    /// Durable authority/key-set epoch that authenticated the time.
    pub authority_epoch: u64,
}

/// Consensus- or authority-authenticated relay time. The opaque evidence is
/// bounded before the verifier is called and is not retained by the pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedRelayTime {
    point: RelayTimePoint,
    evidence: Vec<u8>,
}

impl AuthenticatedRelayTime {
    /// Creates a nonzero authenticated-time claim with bounded evidence.
    ///
    /// # Errors
    ///
    /// Rejects zero time/epoch or missing/oversized evidence.
    pub fn new(unix_ms: u64, authority_epoch: u64, evidence: Vec<u8>) -> Result<Self, RelayError> {
        if unix_ms == 0 || authority_epoch == 0 || evidence.is_empty() {
            return Err(RelayError::UnauthenticatedTime);
        }
        if evidence.len() > MAX_RELAY_TIME_EVIDENCE_BYTES {
            return Err(RelayError::TimeEvidenceTooLarge);
        }
        Ok(Self {
            point: RelayTimePoint {
                unix_ms,
                authority_epoch,
            },
            evidence,
        })
    }

    /// Returns the authenticated clock position.
    #[must_use]
    pub const fn point(&self) -> RelayTimePoint {
        self.point
    }

    /// Returns the bounded opaque authority evidence.
    #[must_use]
    pub fn evidence(&self) -> &[u8] {
        &self.evidence
    }
}

/// Mandatory authority boundary for relay wall time and authority/key-set
/// epochs. Production implementations must reject evidence from retired or
/// unknown authority epochs even when an old key can still produce a valid
/// signature. The pool additionally retains a component-wise watermark.
pub trait RelayTimeVerifier {
    fn verify_relay_time(
        &self,
        time: &AuthenticatedRelayTime,
        canonical_time: &[u8],
        evidence: &[u8],
    ) -> bool;
}

/// Relay service lanes kept separate for admission and overload policy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RelayLane {
    /// Session/key/control ciphertext.
    Control,
    /// Persistent event ciphertext.
    Event,
    /// User-requested ciphertext blobs.
    UserBlob,
}

/// Network exposure class declared by a qualified relay path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivacyClass {
    /// Participants can learn one another's network address.
    DirectPeerIp,
    /// The relay hides participant addresses from one another.
    RelayHidesPeers,
    /// The route stays inside an anonymity overlay.
    AnonymityOverlay,
}

/// Fail-closed route privacy requirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivacyRequirement {
    /// Any explicitly accepted route is allowed.
    Any,
    /// A peer-IP-disclosing route is forbidden.
    HidePeerIp,
    /// Only an anonymity-overlay route is allowed.
    AnonymityOnly,
}

impl PrivacyRequirement {
    const fn accepts(self, class: PrivacyClass) -> bool {
        match self {
            Self::Any => true,
            Self::HidePeerIp => !matches!(class, PrivacyClass::DirectPeerIp),
            Self::AnonymityOnly => matches!(class, PrivacyClass::AnonymityOverlay),
        }
    }
}

/// Signed relay capacity advertisement. This alone contributes zero supply.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayOffer {
    /// One-use offer identifier.
    pub offer_id: RelayId,
    /// Effective administrative/failure bucket.
    pub operator: OperatorId,
    /// Installation-root physical link budget.
    pub physical_link: PhysicalLinkId,
    /// Observed failure-domain bucket.
    pub failure_domain: FailureDomainId,
    /// Monotonic offer generation.
    pub generation: u64,
    /// Maximum advertised contributed throughput.
    pub advertised_bps: u64,
    /// Throughput never allocated to donated work.
    pub protected_headroom_bps: u64,
    /// Explicitly enabled lanes.
    pub lanes: BTreeSet<RelayLane>,
    /// Route exposure class.
    pub privacy: PrivacyClass,
    /// Hard offer expiry in Unix milliseconds.
    pub expires_at_ms: u64,
}

impl RelayOffer {
    fn validate(&self) -> Result<(), RelayError> {
        if self.generation == 0
            || self.advertised_bps == 0
            || self.protected_headroom_bps >= self.advertised_bps
            || self.lanes.is_empty()
            || self.expires_at_ms == 0
        {
            return Err(RelayError::MalformedOffer);
        }
        Ok(())
    }
}

/// Independent observed lower bound for one exact offer generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayMeasurement {
    /// Observer's effective operator bucket.
    pub observer: OperatorId,
    /// Exact measured offer generation.
    pub offer_generation: u64,
    /// Conservative throughput lower bound.
    pub lower_bound_bps: u64,
    /// Observed round-trip time.
    pub rtt_ms: u32,
    /// Packet loss in parts per million.
    pub loss_ppm: u32,
    /// Measurement completion time.
    pub measured_at_ms: u64,
    /// Signed measurement expiry.
    pub valid_until_ms: u64,
}

/// Mandatory authentication boundary for offers and independent observer
/// measurements. A production implementation must verify operator signatures,
/// authoritative installation/link ownership, effective failure-domain
/// assignment, observer signatures, and the exact canonical bytes supplied.
pub trait RelayControlVerifier: RelayTimeVerifier {
    fn verify_offer_admission(
        &self,
        offer: &RelayOffer,
        admitted_at: RelayTimePoint,
        canonical_offer: &[u8],
        proof: &[u8],
    ) -> bool;

    fn verify_observer_measurement(
        &self,
        offer: &RelayOffer,
        measurement: &RelayMeasurement,
        authenticated_at: RelayTimePoint,
        canonical_measurement: &[u8],
        proof: &[u8],
    ) -> bool;
}

/// Mandatory authorization boundary for a funded physical relay reservation.
/// Production implementations must resolve the exact consumer-allocation
/// commitment to anchor-final typed bandwidth coverage and query the
/// authoritative installation ledger for the exact delegated physical root;
/// caller-set enum flags alone are never sufficient. The hook must fail closed
/// when either durable authority is unavailable or indeterminate. It is not a
/// substitute for rebuilding the pool's durable one-use sets after restart.
pub trait RelayReservationVerifier: RelayTimeVerifier {
    fn verify_reservation_admission(
        &self,
        request: &RelayReservationRequest,
        offer: &RelayOffer,
        admitted_at: RelayTimePoint,
        canonical_admission: &[u8],
        proof: &[u8],
    ) -> bool;
}

/// Qualification thresholds for a pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QualificationPolicy {
    /// Independently administered effective observer buckets.
    pub observer_roster: BTreeSet<OperatorId>,
    /// Required fresh distinct observer measurements.
    pub quorum: usize,
    /// Declared Byzantine observer bound.
    pub max_byzantine: usize,
    /// Declared simultaneously unavailable honest observer bound.
    pub max_unavailable: usize,
    /// Maximum qualifying RTT.
    pub maximum_rtt_ms: u32,
    /// Maximum qualifying loss.
    pub maximum_loss_ppm: u32,
    /// Hard upper bound on measurement validity.
    pub maximum_measurement_lifetime_ms: u64,
    /// Maximum accepted forward movement of authenticated wall time between
    /// fresh successful transitions.
    pub maximum_time_forward_jump_ms: u64,
    /// Deployment cap for retained offers, including expired offer IDs,
    /// bounded by [`MAX_RELAY_OFFERS`].
    pub maximum_offers: usize,
    /// Deployment cap for retained reservation/replay records, including every
    /// terminal outcome, bounded by [`MAX_RELAY_RESERVATIONS`].
    pub maximum_reservations: usize,
}

impl QualificationPolicy {
    fn validate(&self) -> Result<(), RelayError> {
        let member_count = self.observer_roster.len();
        if member_count == 0
            || member_count > MAX_OBSERVER_ROSTER_MEMBERS
            || self.quorum == 0
            || self.maximum_rtt_ms == 0
            || self.maximum_loss_ppm > 1_000_000
            || self.maximum_measurement_lifetime_ms == 0
            || self.maximum_time_forward_jump_ms == 0
            || self.maximum_time_forward_jump_ms > MAX_RELAY_TIME_FORWARD_JUMP_MS
            || self.maximum_offers == 0
            || self.maximum_offers > MAX_RELAY_OFFERS
            || self.maximum_reservations == 0
            || self.maximum_reservations > MAX_RELAY_RESERVATIONS
        {
            return Err(RelayError::InvalidQualificationPolicy);
        }
        let twice_quorum = self
            .quorum
            .checked_mul(2)
            .ok_or(RelayError::ArithmeticOverflow)?;
        let safety_floor = member_count
            .checked_add(self.max_byzantine)
            .ok_or(RelayError::ArithmeticOverflow)?;
        let unavailable_total = self
            .max_byzantine
            .checked_add(self.max_unavailable)
            .ok_or(RelayError::ArithmeticOverflow)?;
        let live_members = member_count
            .checked_sub(unavailable_total)
            .ok_or(RelayError::InvalidQualificationPolicy)?;
        if self.quorum <= self.max_byzantine
            || twice_quorum <= safety_floor
            || self.quorum > live_members
        {
            return Err(RelayError::InvalidQualificationPolicy);
        }
        Ok(())
    }
}

/// External finality of the consumer's purpose-created funding allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FundingFinality {
    /// Clearing is still provisional.
    Provisional,
    /// The complete clearing state passed its configured anchor policy.
    AnchorFinal,
}

/// Proof-state for the installation-wide physical capacity reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalCapacityCommitment {
    /// A scheduler proposal that has not reached the root ledger.
    Proposed,
    /// The installation resource ledger durably committed the exact window.
    InstallationLedgerCommitted,
}

/// One relay reservation request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayReservationRequest {
    /// One-use reservation identifier.
    pub reservation_id: RelayId,
    /// Selected qualified offer.
    pub offer_id: RelayId,
    /// Purpose-created consumer allocation identifier.
    pub consumer_allocation_id: RelayId,
    /// One-use reservation in the installation-wide physical resource ledger.
    pub physical_reservation_id: RelayId,
    /// Physical-ledger commit gate.
    pub physical_capacity: PhysicalCapacityCommitment,
    /// Funding finality gate.
    pub funding_finality: FundingFinality,
    /// Exact anchor-final purpose allocation commitment. Policy resolves this
    /// to typed bandwidth, beneficiary, ceilings, and terminal horizon.
    pub consumer_allocation_commitment: [u8; 32],
    /// Authenticated terminal horizon of the exact consumer allocation.
    pub consumer_allocation_terminal_horizon_ms: u64,
    /// Requested lane.
    pub lane: RelayLane,
    /// Fail-closed privacy constraint.
    pub privacy: PrivacyRequirement,
    /// Half-open start in Unix milliseconds.
    pub starts_at_ms: u64,
    /// Half-open end in Unix milliseconds.
    pub ends_at_ms: u64,
    /// Locked throughput.
    pub reserved_bps: u64,
}

/// Single terminal state for a relay reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayReservationState {
    /// Capacity is locked; idle time earns nothing.
    Active,
    /// Verified consumer delivery settled; the receipt is retained separately
    /// on [`RelayReservation`] to keep this state discriminator bounded.
    Settled,
    /// No delivery value was accepted.
    Cancelled,
    /// The service window elapsed without accepted evidence.
    Expired,
}

/// Retained capacity lock and outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayReservation {
    /// Original request.
    pub request: RelayReservationRequest,
    /// Capacity lower bound at admission.
    pub qualified_capacity_bps: u64,
    /// Exact consensus/authenticated admission time retained for replay.
    pub admitted_at: RelayTimePoint,
    /// Complete immutable offer generation used for this admission. Retained
    /// so exact retries and settlement survive later offer renewal.
    pub qualified_offer: RelayOffer,
    /// Current single-outcome state.
    pub state: RelayReservationState,
    /// Present exactly when `state` is [`RelayReservationState::Settled`].
    pub settlement_receipt: Option<RelaySettlementReceipt>,
    /// Consensus/authenticated close time present exactly for `Cancelled` or
    /// `Expired`, retained so retries cannot move the terminal transition.
    pub no_delivery_closed_at: Option<RelayTimePoint>,
}

/// Independent acceptance of authenticated consumer delivery evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryVerification {
    /// Evidence is not yet independently accepted.
    PendingOrInconclusive,
    /// The declared verifier policy accepted this exact allocation/evidence.
    Accepted,
    /// Evidence conclusively failed.
    Rejected,
}

/// Bounded relay delivery evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayDeliveryEvidence {
    /// Reservation being settled.
    pub reservation_id: RelayId,
    /// Exact consumer allocation bound before delivery.
    pub consumer_allocation_id: RelayId,
    /// Authenticated unique bytes delivered.
    pub delivered_bytes: u128,
    /// Inclusive beginning of independently observed delivery.
    pub interval_start_ms: u64,
    /// Exclusive end of independently observed delivery.
    pub interval_end_ms: u64,
    /// Independently measured delivery interval.
    pub delivered_duration_ms: u64,
    /// Application-specific independent verification result.
    pub verification: DeliveryVerification,
}

/// Stable provisional one-use source retained for exact settlement replay and
/// a future composite evidence-to-economics handoff. This receipt is not
/// directly mintable or externally final by itself, and an in-memory receipt
/// recovered from no authenticated journal must never cross that handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelaySettlementReceipt {
    pub reservation_id: RelayId,
    pub consumer_allocation_id: RelayId,
    pub offer_id: RelayId,
    pub offer_generation: u64,
    pub offer_operator: OperatorId,
    pub physical_link: PhysicalLinkId,
    pub consumer_allocation_commitment: [u8; 32],
    pub consumer_allocation_terminal_horizon_ms: u64,
    pub evidence: RelayDeliveryEvidence,
    pub settled_at_ms: u64,
    pub settlement_authority_epoch: u64,
    pub verified_bytes: u128,
}

impl RelaySettlementReceipt {
    /// Returns the stable, domain-separated canonical bytes for this complete
    /// provisional receipt.
    ///
    /// The encoding is suitable for the typed durable receipt adapter or digest
    /// binding. It does not make the receipt mintable, externally final, or a
    /// substitute for independently validating its recovered journal and the
    /// downstream composite handoff.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = b"wobbegong/relay-provisional-settlement-receipt/v1".to_vec();
        for id in [
            self.reservation_id,
            self.consumer_allocation_id,
            self.offer_id,
        ] {
            bytes.extend_from_slice(&id.get().to_be_bytes());
        }
        bytes.extend_from_slice(&self.offer_generation.to_be_bytes());
        bytes.extend_from_slice(self.offer_operator.as_bytes());
        bytes.extend_from_slice(self.physical_link.as_bytes());
        bytes.extend_from_slice(&self.consumer_allocation_commitment);
        bytes.extend_from_slice(&self.consumer_allocation_terminal_horizon_ms.to_be_bytes());
        bytes.extend_from_slice(&self.evidence.reservation_id.get().to_be_bytes());
        bytes.extend_from_slice(&self.evidence.consumer_allocation_id.get().to_be_bytes());
        bytes.extend_from_slice(&self.evidence.delivered_bytes.to_be_bytes());
        for value in [
            self.evidence.interval_start_ms,
            self.evidence.interval_end_ms,
            self.evidence.delivered_duration_ms,
        ] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.push(match self.evidence.verification {
            DeliveryVerification::PendingOrInconclusive => 0,
            DeliveryVerification::Accepted => 1,
            DeliveryVerification::Rejected => 2,
        });
        bytes.extend_from_slice(&self.settled_at_ms.to_be_bytes());
        bytes.extend_from_slice(&self.settlement_authority_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.verified_bytes.to_be_bytes());
        bytes
    }
}

/// Mandatory independent authentication of the exact delivery, reservation,
/// and consensus-pinned settlement time.
pub trait RelayDeliveryVerifier: RelayTimeVerifier {
    fn verify_accepted_delivery(
        &self,
        reservation: &RelayReservation,
        evidence: &RelayDeliveryEvidence,
        settled_at: RelayTimePoint,
        canonical_settlement: &[u8],
        proof: &[u8],
    ) -> bool;
}

/// Mandatory authorization and fresh-time boundary for cancellation or
/// expiry without accepted delivery.
pub trait RelayTerminalVerifier: RelayTimeVerifier {
    fn verify_no_delivery_transition(
        &self,
        reservation: &RelayReservation,
        terminal: RelayReservationState,
        closed_at: RelayTimePoint,
        canonical_transition: &[u8],
        proof: &[u8],
    ) -> bool;
}

/// Conservative capacity and demand report at one instant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScaleReport {
    /// Sum of one qualified lower bound per distinct declared
    /// [`PhysicalLinkId`]. Exact-ID deduplication is not proof that different
    /// IDs are physically independent or free of correlated bottlenecks.
    pub supply_lower_bound_bps: u128,
    /// Active reservations at the sampled instant.
    pub demand_upper_bound_bps: u128,
    /// Explicit audit/control/repair overhead upper bound.
    pub overhead_upper_bound_bps: u128,
    /// Whether supply strictly exceeds demand plus overhead.
    pub scale_positive: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OfferRecord {
    offer: RelayOffer,
    admitted_at: RelayTimePoint,
    measurements: BTreeMap<OperatorId, MeasurementRecord>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MeasurementRecord {
    measurement: RelayMeasurement,
    authenticated_at: RelayTimePoint,
}

/// Measured relay offers, reservations, and useful-delivery outcomes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayPool {
    policy: QualificationPolicy,
    latest_authenticated_time_ms: u64,
    latest_time_authority_epoch: u64,
    offers: BTreeMap<RelayId, OfferRecord>,
    physical_links: BTreeMap<PhysicalLinkId, RelayId>,
    reservations: BTreeMap<RelayId, RelayReservation>,
    consumer_allocations: BTreeSet<RelayId>,
    consumer_allocation_commitments: BTreeSet<[u8; 32]>,
    physical_reservations: BTreeSet<RelayId>,
}

impl RelayPool {
    /// Creates an empty measured relay pool.
    ///
    /// # Errors
    ///
    /// Returns an error for an unusable qualification policy.
    pub fn new(policy: QualificationPolicy) -> Result<Self, RelayError> {
        policy.validate()?;
        Ok(Self {
            policy,
            latest_authenticated_time_ms: 0,
            latest_time_authority_epoch: 0,
            offers: BTreeMap::new(),
            physical_links: BTreeMap::new(),
            reservations: BTreeMap::new(),
            consumer_allocations: BTreeSet::new(),
            consumer_allocation_commitments: BTreeSet::new(),
            physical_reservations: BTreeSet::new(),
        })
    }

    /// Latest successfully committed authenticated wall time and authority
    /// epoch. Exact retries may name an older retained point without moving it.
    #[must_use]
    pub const fn authenticated_time_watermark(&self) -> RelayTimePoint {
        RelayTimePoint {
            unix_ms: self.latest_authenticated_time_ms,
            authority_epoch: self.latest_time_authority_epoch,
        }
    }

    /// Returns one retained reservation, including its immutable offer binding
    /// and terminal outcome when present.
    #[must_use]
    pub fn reservation(&self, reservation_id: RelayId) -> Option<&RelayReservation> {
        self.reservations.get(&reservation_id)
    }

    /// Returns the complete provisional settlement receipt retained for a
    /// settled reservation.
    ///
    /// This accessor does not confer external finality or mint authority.
    #[must_use]
    pub fn settlement_receipt(&self, reservation_id: RelayId) -> Option<RelaySettlementReceipt> {
        self.reservation(reservation_id)?.settlement_receipt
    }

    /// Registers one declared physical-link offer. It contributes no supply
    /// yet. Duplicate exact link IDs fail closed, but proving that different
    /// IDs are physically independent requires external installation binding
    /// and correlated-bottleneck measurement.
    ///
    /// # Errors
    ///
    /// Rejects malformed/duplicate offers, invalid or mismatched bounded
    /// control proof, and attempts to multiply one declared physical-link ID
    /// through many identities.
    pub fn register_offer<V: RelayControlVerifier>(
        &mut self,
        offer: RelayOffer,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), RelayError> {
        let admitted_at = authenticated_at.point();
        offer.validate()?;
        if offer.expires_at_ms <= admitted_at.unix_ms {
            return Err(RelayError::InvalidOfferAdmissionTime);
        }
        if let Some(existing) = self.offers.get(&offer.offer_id) {
            if offer == existing.offer {
                return if admitted_at == existing.admitted_at {
                    Ok(())
                } else {
                    Err(RelayError::ConflictingOfferRetry)
                };
            }
            if offer.generation <= existing.offer.generation {
                return Err(RelayError::StaleOfferGeneration);
            }
            if !same_offer_identity(&existing.offer, &offer) {
                return Err(RelayError::OfferIdentityMismatch);
            }
            if admitted_at.unix_ms < existing.offer.expires_at_ms {
                return Err(RelayError::OfferRenewalTooEarly);
            }
            if self.reservations.values().any(|reservation| {
                reservation.request.offer_id == offer.offer_id
                    && reservation.state == RelayReservationState::Active
                    && reservation.request.starts_at_ms <= admitted_at.unix_ms
                    && admitted_at.unix_ms < reservation.request.ends_at_ms
            }) {
                return Err(RelayError::OfferHasActiveReservation);
            }
            self.validate_authenticated_time(authenticated_at, verifier)?;
            verify_offer_control(&offer, admitted_at, proof, verifier)?;
            let record = self
                .offers
                .get_mut(&offer.offer_id)
                .ok_or(RelayError::InvariantViolation)?;
            record.offer = offer;
            record.admitted_at = admitted_at;
            record.measurements.clear();
            self.commit_authenticated_time(authenticated_at);
            return Ok(());
        }
        if self.physical_links.contains_key(&offer.physical_link) {
            return Err(RelayError::PhysicalLinkAlreadyOffered);
        }
        if self.offers.len() >= self.policy.maximum_offers {
            return Err(RelayError::OfferRecordLimitReached);
        }
        self.validate_authenticated_time(authenticated_at, verifier)?;
        verify_offer_control(&offer, admitted_at, proof, verifier)?;
        self.physical_links
            .insert(offer.physical_link, offer.offer_id);
        self.offers.insert(
            offer.offer_id,
            OfferRecord {
                offer,
                admitted_at,
                measurements: BTreeMap::new(),
            },
        );
        self.commit_authenticated_time(authenticated_at);
        Ok(())
    }

    /// Records or refreshes one observer's exact-generation measurement.
    ///
    /// # Errors
    ///
    /// Rejects unknown offers, provider self-measurement, stale/wrong-generation
    /// evidence, malformed validity, metrics outside qualification policy, or
    /// an invalid/mismatched bounded observer proof.
    pub fn record_measurement<V: RelayControlVerifier>(
        &mut self,
        offer_id: RelayId,
        measurement: RelayMeasurement,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), RelayError> {
        let time_point = authenticated_at.point();
        let record = self.offers.get(&offer_id).ok_or(RelayError::UnknownOffer)?;
        if let Some(previous) = record.measurements.get(&measurement.observer)
            && previous.measurement == measurement
        {
            return if previous.authenticated_at == time_point {
                Ok(())
            } else {
                Err(RelayError::ConflictingMeasurementRetry)
            };
        }
        if !self.policy.observer_roster.contains(&measurement.observer) {
            return Err(RelayError::ObserverNotAuthorized);
        }
        if measurement.observer == record.offer.operator {
            return Err(RelayError::ProviderCannotMeasureItself);
        }
        let lifetime = measurement
            .valid_until_ms
            .checked_sub(measurement.measured_at_ms)
            .ok_or(RelayError::MalformedMeasurement)?;
        if measurement.offer_generation != record.offer.generation
            || measurement.lower_bound_bps == 0
            || measurement.rtt_ms > self.policy.maximum_rtt_ms
            || measurement.loss_ppm > self.policy.maximum_loss_ppm
            || lifetime == 0
            || lifetime > self.policy.maximum_measurement_lifetime_ms
            || measurement.valid_until_ms > record.offer.expires_at_ms
            || measurement.measured_at_ms > time_point.unix_ms
            || measurement.valid_until_ms <= time_point.unix_ms
        {
            return Err(RelayError::MalformedMeasurement);
        }
        if let Some(previous) = record.measurements.get(&measurement.observer)
            && measurement.measured_at_ms <= previous.measurement.measured_at_ms
        {
            return Err(RelayError::StaleMeasurement);
        }
        self.validate_authenticated_time(authenticated_at, verifier)?;
        verify_measurement_control(&record.offer, &measurement, time_point, proof, verifier)?;
        self.offers
            .get_mut(&offer_id)
            .ok_or(RelayError::InvariantViolation)?
            .measurements
            .insert(
                measurement.observer,
                MeasurementRecord {
                    measurement,
                    authenticated_at: time_point,
                },
            );
        self.commit_authenticated_time(authenticated_at);
        Ok(())
    }

    /// Returns the fresh conservative contributed capacity for one offer.
    ///
    /// Advertised capacity and heartbeats alone always return zero.
    ///
    /// # Errors
    ///
    /// Returns an error only if supply arithmetic overflows.
    pub fn qualified_capacity(&self, offer_id: RelayId, now_ms: u64) -> Result<u64, RelayError> {
        let Some(record) = self.offers.get(&offer_id) else {
            return Ok(0);
        };
        if record.offer.expires_at_ms <= now_ms {
            return Ok(0);
        }
        let valid: Vec<u64> = record
            .measurements
            .values()
            .map(|record| record.measurement)
            .filter(|measurement| {
                measurement.valid_until_ms > now_ms
                    && measurement.measured_at_ms <= now_ms
                    && measurement.rtt_ms <= self.policy.maximum_rtt_ms
                    && measurement.loss_ppm <= self.policy.maximum_loss_ppm
            })
            .map(|measurement| measurement.lower_bound_bps)
            .collect();
        if valid.len() < self.policy.quorum {
            return Ok(0);
        }
        let measured = valid
            .into_iter()
            .min()
            .ok_or(RelayError::InvariantViolation)?;
        Ok(record
            .offer
            .advertised_bps
            .min(measured)
            .saturating_sub(record.offer.protected_headroom_bps))
    }

    /// Locks a qualified physical-link budget for one funded consumer.
    ///
    /// Retrying the identical request is idempotent.
    ///
    /// # Errors
    ///
    /// Rejects non-final/reused funding, unsupported lanes/privacy, stale
    /// measurements, invalid windows, or overbooking.
    pub fn reserve<V: RelayReservationVerifier>(
        &mut self,
        request: RelayReservationRequest,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<RelayReservation, RelayError> {
        let admitted_at = authenticated_at.point();
        let now_ms = admitted_at.unix_ms;
        if let Some(existing) = self.reservations.get(&request.reservation_id) {
            if existing.request != request || existing.admitted_at != admitted_at {
                return Err(RelayError::ConflictingRetry);
            }
            return Ok(existing.clone());
        }
        if self.reservations.len() >= self.policy.maximum_reservations {
            return Err(RelayError::ReservationRecordLimitReached);
        }
        if request.funding_finality != FundingFinality::AnchorFinal {
            return Err(RelayError::FundingNotFinal);
        }
        if request.physical_capacity != PhysicalCapacityCommitment::InstallationLedgerCommitted {
            return Err(RelayError::PhysicalCapacityNotCommitted);
        }
        self.validate_new_reservation_replay_keys(&request)?;
        if request.reserved_bps == 0
            || request.consumer_allocation_commitment == [0; 32]
            || request.consumer_allocation_terminal_horizon_ms == 0
            || request.starts_at_ms < now_ms
            || request.starts_at_ms >= request.ends_at_ms
            || request.ends_at_ms >= request.consumer_allocation_terminal_horizon_ms
            || now_ms >= request.consumer_allocation_terminal_horizon_ms
        {
            return Err(RelayError::InvalidReservation);
        }
        let offer = &self
            .offers
            .get(&request.offer_id)
            .ok_or(RelayError::UnknownOffer)?
            .offer;
        if request.ends_at_ms >= offer.expires_at_ms
            || !offer.lanes.contains(&request.lane)
            || !request.privacy.accepts(offer.privacy)
        {
            return Err(RelayError::OfferIncompatible);
        }
        self.validate_authenticated_time(authenticated_at, verifier)?;
        verify_reservation_control(&request, offer, admitted_at, proof, verifier)?;
        let qualified_offer = offer.clone();
        let qualified = self.qualified_capacity(request.offer_id, now_ms)?;
        if qualified == 0 {
            return Err(RelayError::OfferNotQualified);
        }
        let already_reserved = self
            .reservations
            .values()
            .filter(|reservation| {
                reservation.request.offer_id == request.offer_id
                    && reservation.state == RelayReservationState::Active
                    && windows_overlap(
                        reservation.request.starts_at_ms,
                        reservation.request.ends_at_ms,
                        request.starts_at_ms,
                        request.ends_at_ms,
                    )
            })
            .try_fold(0_u64, |total, reservation| {
                total
                    .checked_add(reservation.request.reserved_bps)
                    .ok_or(RelayError::ArithmeticOverflow)
            })?;
        let proposed = already_reserved
            .checked_add(request.reserved_bps)
            .ok_or(RelayError::ArithmeticOverflow)?;
        if proposed > qualified {
            return Err(RelayError::CapacityExceeded);
        }
        let reservation = RelayReservation {
            request,
            qualified_capacity_bps: qualified,
            admitted_at,
            qualified_offer,
            state: RelayReservationState::Active,
            settlement_receipt: None,
            no_delivery_closed_at: None,
        };
        self.consumer_allocations
            .insert(request.consumer_allocation_id);
        self.consumer_allocation_commitments
            .insert(request.consumer_allocation_commitment);
        self.physical_reservations
            .insert(request.physical_reservation_id);
        self.reservations
            .insert(request.reservation_id, reservation.clone());
        self.commit_authenticated_time(authenticated_at);
        Ok(reservation)
    }

    /// Locks capacity only if the currently registered offer is byte-for-byte
    /// identical to the upstream role-bound offer projection.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::OfferBindingMismatch`] if an offer ID was relabeled
    /// across a restart or trust boundary; otherwise returns [`Self::reserve`]
    /// errors.
    pub fn reserve_against_offer<V: RelayReservationVerifier>(
        &mut self,
        request: RelayReservationRequest,
        expected_offer: &RelayOffer,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<RelayReservation, RelayError> {
        if let Some(existing) = self.reservations.get(&request.reservation_id) {
            if existing.request != request {
                return Err(RelayError::ConflictingRetry);
            }
            if &existing.qualified_offer != expected_offer {
                return Err(RelayError::OfferBindingMismatch);
            }
            return self.reserve(request, authenticated_at, proof, verifier);
        }
        if self
            .offers
            .get(&request.offer_id)
            .is_none_or(|record| &record.offer != expected_offer)
        {
            return Err(RelayError::OfferBindingMismatch);
        }
        self.reserve(request, authenticated_at, proof, verifier)
    }

    /// Settles verified delivery and returns a stable exact-replay receipt.
    ///
    /// Idle time, reservations without delivery, pending evidence, and claimed
    /// bytes above the throughput/time lock earn nothing.
    ///
    /// # Errors
    ///
    /// Rejects missing/conflicting/terminal reservations, wrong allocations,
    /// unverified or out-of-window evidence/time, empty delivery, or overclaim.
    pub fn settle_delivery<V: RelayDeliveryVerifier>(
        &mut self,
        evidence: RelayDeliveryEvidence,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<RelaySettlementReceipt, RelayError> {
        let settled_at = authenticated_at.point();
        let settled_at_ms = settled_at.unix_ms;
        let reservation = self
            .reservations
            .get(&evidence.reservation_id)
            .cloned()
            .ok_or(RelayError::UnknownReservation)?;
        match reservation.state {
            RelayReservationState::Settled => {
                let receipt = reservation
                    .settlement_receipt
                    .ok_or(RelayError::InvariantViolation)?;
                if receipt.evidence != evidence
                    || receipt.settled_at_ms != settled_at_ms
                    || receipt.settlement_authority_epoch != settled_at.authority_epoch
                {
                    return Err(RelayError::ConflictingOutcome);
                }
                return Ok(receipt);
            }
            RelayReservationState::Active
                if reservation.settlement_receipt.is_none()
                    && reservation.no_delivery_closed_at.is_none() => {}
            RelayReservationState::Active => return Err(RelayError::InvariantViolation),
            _ => return Err(RelayError::ConflictingOutcome),
        }
        if evidence.consumer_allocation_id != reservation.request.consumer_allocation_id {
            return Err(RelayError::WrongConsumerAllocation);
        }
        if evidence.verification != DeliveryVerification::Accepted {
            return Err(RelayError::DeliveryNotVerified);
        }
        let measured_duration = evidence
            .interval_end_ms
            .checked_sub(evidence.interval_start_ms)
            .ok_or(RelayError::InvalidDeliveryEvidence)?;
        if evidence.delivered_bytes == 0
            || evidence.delivered_duration_ms == 0
            || evidence.delivered_duration_ms != measured_duration
            || evidence.interval_start_ms < reservation.request.starts_at_ms
            || evidence.interval_end_ms > reservation.request.ends_at_ms
            || evidence.interval_end_ms > settled_at_ms
            || settled_at_ms > reservation.request.ends_at_ms
            || settled_at_ms >= reservation.request.consumer_allocation_terminal_horizon_ms
        {
            return Err(RelayError::InvalidDeliveryEvidence);
        }
        let maximum_bytes = u128::from(reservation.request.reserved_bps)
            .checked_mul(u128::from(evidence.delivered_duration_ms))
            .ok_or(RelayError::ArithmeticOverflow)?
            / 8_000;
        if evidence.delivered_bytes > maximum_bytes {
            return Err(RelayError::DeliveryOverclaim);
        }
        self.validate_authenticated_time(authenticated_at, verifier)?;
        verify_delivery_proof(&reservation, &evidence, settled_at, proof, verifier)?;
        let offer = &reservation.qualified_offer;
        let receipt = RelaySettlementReceipt {
            reservation_id: evidence.reservation_id,
            consumer_allocation_id: evidence.consumer_allocation_id,
            offer_id: offer.offer_id,
            offer_generation: reservation.qualified_offer.generation,
            offer_operator: offer.operator,
            physical_link: offer.physical_link,
            consumer_allocation_commitment: reservation.request.consumer_allocation_commitment,
            consumer_allocation_terminal_horizon_ms: reservation
                .request
                .consumer_allocation_terminal_horizon_ms,
            evidence,
            settled_at_ms,
            settlement_authority_epoch: settled_at.authority_epoch,
            verified_bytes: evidence.delivered_bytes,
        };
        let retained = self
            .reservations
            .get_mut(&evidence.reservation_id)
            .ok_or(RelayError::InvariantViolation)?;
        retained.state = RelayReservationState::Settled;
        retained.settlement_receipt = Some(receipt);
        self.commit_authenticated_time(authenticated_at);
        Ok(receipt)
    }

    /// Cancels or expires one active capacity lock without earnings.
    ///
    /// # Errors
    ///
    /// Rejects a missing reservation, a nonterminal requested state, or a
    /// conflicting prior outcome.
    pub fn close_without_delivery<V: RelayTerminalVerifier>(
        &mut self,
        reservation_id: RelayId,
        terminal: RelayReservationState,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), RelayError> {
        let closed_at = authenticated_at.point();
        let now_ms = closed_at.unix_ms;
        if !matches!(
            terminal,
            RelayReservationState::Cancelled | RelayReservationState::Expired
        ) {
            return Err(RelayError::InvalidTerminalState);
        }
        let reservation = self
            .reservations
            .get(&reservation_id)
            .cloned()
            .ok_or(RelayError::UnknownReservation)?;
        if terminal == RelayReservationState::Expired && now_ms < reservation.request.ends_at_ms {
            return Err(RelayError::TerminalTimeMismatch);
        }
        if reservation.state == terminal {
            if reservation.no_delivery_closed_at != Some(closed_at) {
                return Err(RelayError::ConflictingOutcome);
            }
            return Ok(());
        }
        if reservation.state != RelayReservationState::Active
            || reservation.settlement_receipt.is_some()
            || reservation.no_delivery_closed_at.is_some()
        {
            return Err(RelayError::ConflictingOutcome);
        }
        self.validate_authenticated_time(authenticated_at, verifier)?;
        verify_terminal_proof(&reservation, terminal, closed_at, proof, verifier)?;
        let retained = self
            .reservations
            .get_mut(&reservation_id)
            .ok_or(RelayError::InvariantViolation)?;
        retained.state = terminal;
        retained.no_delivery_closed_at = Some(closed_at);
        self.commit_authenticated_time(authenticated_at);
        Ok(())
    }

    /// Computes the honest scale-positive condition at one instant.
    ///
    /// # Errors
    ///
    /// Returns an error if aggregate supply/demand arithmetic overflows.
    pub fn scale_report(
        &self,
        at_ms: u64,
        overhead_upper_bound_bps: u128,
    ) -> Result<ScaleReport, RelayError> {
        let mut supply = 0_u128;
        for offer_id in self.offers.keys() {
            supply = supply
                .checked_add(u128::from(self.qualified_capacity(*offer_id, at_ms)?))
                .ok_or(RelayError::ArithmeticOverflow)?;
        }
        let demand = self
            .reservations
            .values()
            .filter(|reservation| {
                reservation.state == RelayReservationState::Active
                    && reservation.request.starts_at_ms <= at_ms
                    && at_ms < reservation.request.ends_at_ms
            })
            .try_fold(0_u128, |total, reservation| {
                total
                    .checked_add(u128::from(reservation.request.reserved_bps))
                    .ok_or(RelayError::ArithmeticOverflow)
            })?;
        let required = demand
            .checked_add(overhead_upper_bound_bps)
            .ok_or(RelayError::ArithmeticOverflow)?;
        Ok(ScaleReport {
            supply_lower_bound_bps: supply,
            demand_upper_bound_bps: demand,
            overhead_upper_bound_bps,
            scale_positive: supply > required,
        })
    }

    fn validate_authenticated_time<V: RelayTimeVerifier>(
        &self,
        authenticated_at: &AuthenticatedRelayTime,
        verifier: &V,
    ) -> Result<(), RelayError> {
        let point = authenticated_at.point();
        if point.unix_ms < self.latest_authenticated_time_ms
            || point.authority_epoch < self.latest_time_authority_epoch
        {
            return Err(RelayError::AuthenticatedTimeRollback);
        }
        if self.latest_authenticated_time_ms != 0
            && point.unix_ms - self.latest_authenticated_time_ms
                > self.policy.maximum_time_forward_jump_ms
        {
            return Err(RelayError::AuthenticatedTimeForwardJump);
        }
        if self.latest_time_authority_epoch != 0
            && point.authority_epoch - self.latest_time_authority_epoch > 1
        {
            return Err(RelayError::TimeAuthorityEpochJump);
        }
        let canonical = canonical_authenticated_time(point);
        if !verifier.verify_relay_time(authenticated_at, &canonical, authenticated_at.evidence()) {
            return Err(RelayError::UnauthenticatedTime);
        }
        Ok(())
    }

    fn validate_new_reservation_replay_keys(
        &self,
        request: &RelayReservationRequest,
    ) -> Result<(), RelayError> {
        if self
            .consumer_allocations
            .contains(&request.consumer_allocation_id)
            || self
                .consumer_allocation_commitments
                .contains(&request.consumer_allocation_commitment)
        {
            return Err(RelayError::ConsumerAllocationAlreadyUsed);
        }
        if self
            .physical_reservations
            .contains(&request.physical_reservation_id)
        {
            return Err(RelayError::PhysicalReservationAlreadyUsed);
        }
        Ok(())
    }

    fn commit_authenticated_time(&mut self, authenticated_at: &AuthenticatedRelayTime) {
        let point = authenticated_at.point();
        self.latest_authenticated_time_ms = point.unix_ms;
        self.latest_time_authority_epoch = point.authority_epoch;
    }

    /// Validates all persisted primary records, secondary indexes, replay
    /// tombstones, terminal outcomes, and the authenticated-time watermark.
    /// Recovery calls this before a store can expose any admission method.
    fn validate_recovered(&self) -> Result<(), String> {
        self.policy
            .validate()
            .map_err(|error| format!("persisted qualification policy is invalid: {error}"))?;
        let watermark = self.authenticated_time_watermark();
        if (watermark.unix_ms == 0) != (watermark.authority_epoch == 0) {
            return Err("authenticated-time watermark is only partially initialized".into());
        }
        if self.offers.len() > self.policy.maximum_offers || self.offers.len() > MAX_RELAY_OFFERS {
            return Err("offer count exceeds the persisted policy bound".into());
        }
        if self.reservations.len() > self.policy.maximum_reservations
            || self.reservations.len() > MAX_RELAY_RESERVATIONS
        {
            return Err("reservation count exceeds the persisted policy bound".into());
        }

        self.validate_recovered_offers(watermark)?;
        self.validate_recovered_reservations(watermark)?;
        self.validate_recovered_offer_capacity()?;

        // Exercise the exact active-capacity accounting paths for every
        // retained boundary. Stale measurements may legitimately make current
        // qualified supply zero, so recovery validates arithmetic and indexes,
        // not a new qualification decision.
        for reservation in self.reservations.values() {
            for at_ms in [
                reservation.request.starts_at_ms,
                reservation.request.ends_at_ms.saturating_sub(1),
            ] {
                self.scale_report(at_ms, 0).map_err(|error| {
                    format!("persisted capacity accounting is invalid: {error}")
                })?;
            }
        }
        Ok(())
    }

    /// Validates that one decoded snapshot is a direct, append-only state
    /// transition from this snapshot. Recovery has no retained operation
    /// proofs to re-run, so it accepts only the exact state shape of one public
    /// transition and relies on an externally authenticated recovery tip for
    /// protection against a malicious rewrite of the whole valid history.
    fn validate_recovered_successor(&self, next: &Self) -> Result<(), String> {
        if self.policy != next.policy {
            return Err("successor changed the qualification policy".into());
        }
        validate_recovered_time_successor(
            self.authenticated_time_watermark(),
            next.authenticated_time_watermark(),
            self.policy.maximum_time_forward_jump_ms,
        )?;

        if !self
            .consumer_allocations
            .is_subset(&next.consumer_allocations)
            || !self
                .consumer_allocation_commitments
                .is_subset(&next.consumer_allocation_commitments)
            || !self
                .physical_reservations
                .is_subset(&next.physical_reservations)
        {
            return Err("successor dropped a reservation replay tombstone".into());
        }

        let changed_offers = self
            .offers
            .iter()
            .filter(|(offer_id, record)| next.offers.get(offer_id) != Some(*record))
            .count();
        let new_offers = next
            .offers
            .keys()
            .filter(|offer_id| !self.offers.contains_key(offer_id))
            .count();
        if self
            .offers
            .keys()
            .any(|offer_id| !next.offers.contains_key(offer_id))
        {
            return Err("successor dropped a retained relay offer".into());
        }

        let changed_reservations = self
            .reservations
            .iter()
            .filter(|(reservation_id, reservation)| {
                next.reservations.get(reservation_id) != Some(*reservation)
            })
            .count();
        let new_reservations = next
            .reservations
            .keys()
            .filter(|reservation_id| !self.reservations.contains_key(reservation_id))
            .count();
        if self
            .reservations
            .keys()
            .any(|reservation_id| !next.reservations.contains_key(reservation_id))
        {
            return Err("successor dropped a retained relay reservation".into());
        }

        let offer_delta = changed_offers
            .checked_add(new_offers)
            .ok_or_else(|| "successor offer-delta count overflowed".to_owned())?;
        let reservation_delta = changed_reservations
            .checked_add(new_reservations)
            .ok_or_else(|| "successor reservation-delta count overflowed".to_owned())?;
        if offer_delta + reservation_delta != 1 {
            return Err("successor does not contain exactly one relay transition".into());
        }

        let transition_at = next.authenticated_time_watermark();
        if offer_delta == 1 {
            if self.reservations != next.reservations {
                return Err("offer successor also changed a reservation".into());
            }
            next.validate_recovered_offer_successor(self, transition_at)?;
        } else {
            if self.offers != next.offers || self.physical_links != next.physical_links {
                return Err("reservation successor also changed an offer".into());
            }
            next.validate_recovered_reservation_successor(self, transition_at)?;
        }
        Ok(())
    }

    fn validate_recovered_offer_successor(
        &self,
        previous: &Self,
        transition_at: RelayTimePoint,
    ) -> Result<(), String> {
        let changed = self
            .offers
            .iter()
            .find(|(offer_id, record)| previous.offers.get(offer_id) != Some(*record))
            .ok_or_else(|| "offer successor has no changed offer".to_owned())?;
        let (offer_id, next_record) = changed;
        let Some(previous_record) = previous.offers.get(offer_id) else {
            if next_record.admitted_at != transition_at || !next_record.measurements.is_empty() {
                return Err("new offer successor has invalid transition state".into());
            }
            return Ok(());
        };

        if previous_record.offer != next_record.offer {
            if !same_offer_identity(&previous_record.offer, &next_record.offer)
                || next_record.offer.generation <= previous_record.offer.generation
                || next_record.admitted_at != transition_at
                || transition_at.unix_ms < previous_record.offer.expires_at_ms
                || !next_record.measurements.is_empty()
                || previous.reservations.values().any(|reservation| {
                    reservation.request.offer_id == *offer_id
                        && reservation.state == RelayReservationState::Active
                        && reservation.request.starts_at_ms <= transition_at.unix_ms
                        && transition_at.unix_ms < reservation.request.ends_at_ms
                })
            {
                return Err("offer renewal successor is not a valid renewal shape".into());
            }
            return Ok(());
        }

        if previous_record.admitted_at != next_record.admitted_at {
            return Err("measurement successor changed offer admission time".into());
        }
        let measurement_changes = previous_record
            .measurements
            .iter()
            .filter(|(observer, record)| next_record.measurements.get(observer) != Some(*record))
            .count()
            + next_record
                .measurements
                .keys()
                .filter(|observer| !previous_record.measurements.contains_key(observer))
                .count();
        if previous_record
            .measurements
            .keys()
            .any(|observer| !next_record.measurements.contains_key(observer))
            || measurement_changes != 1
        {
            return Err("measurement successor dropped or changed multiple measurements".into());
        }
        let changed_measurement = next_record
            .measurements
            .iter()
            .find(|(observer, record)| previous_record.measurements.get(observer) != Some(*record))
            .ok_or_else(|| "measurement successor has no changed measurement".to_owned())?;
        if changed_measurement.1.authenticated_at != transition_at {
            return Err("measurement successor does not bind the transition watermark".into());
        }
        if let Some(previous_measurement) = previous_record.measurements.get(changed_measurement.0)
            && changed_measurement.1.measurement.measured_at_ms
                <= previous_measurement.measurement.measured_at_ms
        {
            return Err("measurement successor did not advance measured time".into());
        }
        Ok(())
    }

    fn validate_recovered_reservation_successor(
        &self,
        previous: &Self,
        transition_at: RelayTimePoint,
    ) -> Result<(), String> {
        let changed = self
            .reservations
            .iter()
            .find(|(reservation_id, reservation)| {
                previous.reservations.get(reservation_id) != Some(*reservation)
            })
            .ok_or_else(|| "reservation successor has no changed reservation".to_owned())?;
        let (reservation_id, next_reservation) = changed;
        let Some(previous_reservation) = previous.reservations.get(reservation_id) else {
            if next_reservation.state != RelayReservationState::Active
                || next_reservation.admitted_at != transition_at
                || next_reservation.settlement_receipt.is_some()
                || next_reservation.no_delivery_closed_at.is_some()
            {
                return Err("new reservation successor has invalid transition state".into());
            }
            let already_reserved = previous
                .reservations
                .values()
                .filter(|reservation| {
                    reservation.request.offer_id == next_reservation.request.offer_id
                        && reservation.state == RelayReservationState::Active
                        && windows_overlap(
                            reservation.request.starts_at_ms,
                            reservation.request.ends_at_ms,
                            next_reservation.request.starts_at_ms,
                            next_reservation.request.ends_at_ms,
                        )
                })
                .try_fold(0_u64, |total, reservation| {
                    total.checked_add(reservation.request.reserved_bps)
                })
                .ok_or_else(|| "successor reservation capacity overflowed".to_owned())?;
            let proposed = already_reserved
                .checked_add(next_reservation.request.reserved_bps)
                .ok_or_else(|| "successor reservation capacity overflowed".to_owned())?;
            if proposed > next_reservation.qualified_capacity_bps {
                return Err("successor overbooked its qualified offer capacity".into());
            }
            return Ok(());
        };

        if previous_reservation.state != RelayReservationState::Active
            || next_reservation.state == RelayReservationState::Active
            || previous_reservation.request != next_reservation.request
            || previous_reservation.qualified_capacity_bps
                != next_reservation.qualified_capacity_bps
            || previous_reservation.admitted_at != next_reservation.admitted_at
            || previous_reservation.qualified_offer != next_reservation.qualified_offer
        {
            return Err("terminal successor changed immutable reservation state".into());
        }
        let terminal_at = match next_reservation.state {
            RelayReservationState::Settled => {
                next_reservation
                    .settlement_receipt
                    .map(|receipt| RelayTimePoint {
                        unix_ms: receipt.settled_at_ms,
                        authority_epoch: receipt.settlement_authority_epoch,
                    })
            }
            RelayReservationState::Cancelled | RelayReservationState::Expired => {
                next_reservation.no_delivery_closed_at
            }
            RelayReservationState::Active => None,
        };
        if terminal_at != Some(transition_at) {
            return Err("terminal successor does not bind the transition watermark".into());
        }
        Ok(())
    }

    fn validate_recovered_offer_capacity(&self) -> Result<(), String> {
        type Capacity = (u64, u64);
        type BoundaryEvents = (Vec<Capacity>, Vec<Capacity>);
        let mut offers: BTreeMap<RelayId, BTreeMap<u64, BoundaryEvents>> = BTreeMap::new();
        for reservation in self
            .reservations
            .values()
            .filter(|reservation| reservation.state == RelayReservationState::Active)
        {
            let capacity = (
                reservation.request.reserved_bps,
                reservation.qualified_capacity_bps,
            );
            offers
                .entry(reservation.request.offer_id)
                .or_default()
                .entry(reservation.request.starts_at_ms)
                .or_default()
                .1
                .push(capacity);
            offers
                .entry(reservation.request.offer_id)
                .or_default()
                .entry(reservation.request.ends_at_ms)
                .or_default()
                .0
                .push(capacity);
        }

        for boundaries in offers.values() {
            let mut reserved = 0_u128;
            let mut qualified_ceilings = BTreeMap::<u64, usize>::new();
            for (ending, starting) in boundaries.values() {
                // End events precede starts at one boundary because windows
                // are half-open.
                for (released, ceiling) in ending {
                    reserved = reserved.checked_sub(u128::from(*released)).ok_or_else(|| {
                        "persisted per-offer capacity release underflowed".to_owned()
                    })?;
                    let count = qualified_ceilings.get_mut(ceiling).ok_or_else(|| {
                        "persisted per-offer capacity ceiling is unbalanced".to_owned()
                    })?;
                    *count -= 1;
                    if *count == 0 {
                        qualified_ceilings.remove(ceiling);
                    }
                }
                for (added, ceiling) in starting {
                    reserved = reserved
                        .checked_add(u128::from(*added))
                        .ok_or_else(|| "persisted per-offer capacity overflowed".to_owned())?;
                    *qualified_ceilings.entry(*ceiling).or_default() += 1;
                }
                let qualified_ceiling = qualified_ceilings
                    .last_key_value()
                    .map_or(0, |(ceiling, _)| *ceiling);
                if reserved > u128::from(qualified_ceiling) {
                    return Err("persisted reservations overbook one relay offer".into());
                }
            }
        }
        Ok(())
    }

    fn validate_recovered_offers(&self, watermark: RelayTimePoint) -> Result<(), String> {
        let mut expected_physical_links = BTreeMap::new();
        for (offer_id, record) in &self.offers {
            if *offer_id != record.offer.offer_id {
                return Err("offer map key differs from its retained offer ID".into());
            }
            record
                .offer
                .validate()
                .map_err(|error| format!("persisted relay offer is invalid: {error}"))?;
            if record.admitted_at.unix_ms == 0
                || record.admitted_at.authority_epoch == 0
                || record.offer.expires_at_ms <= record.admitted_at.unix_ms
                || !recovered_point_is_bounded(record.admitted_at, watermark)
            {
                return Err("offer has an invalid authenticated admission point".into());
            }
            if expected_physical_links
                .insert(record.offer.physical_link, *offer_id)
                .is_some()
            {
                return Err("multiple offers claim one physical link".into());
            }
            if record.measurements.len() > self.policy.observer_roster.len()
                || record.measurements.len() > MAX_OBSERVER_ROSTER_MEMBERS
            {
                return Err("offer measurement count exceeds the observer roster".into());
            }
            for (observer, measurement_record) in &record.measurements {
                let measurement = measurement_record.measurement;
                let lifetime = measurement
                    .valid_until_ms
                    .checked_sub(measurement.measured_at_ms)
                    .ok_or_else(|| "measurement validity interval underflowed".to_owned())?;
                if *observer != measurement.observer
                    || !self.policy.observer_roster.contains(observer)
                    || *observer == record.offer.operator
                    || measurement.offer_generation != record.offer.generation
                    || measurement.lower_bound_bps == 0
                    || measurement.rtt_ms > self.policy.maximum_rtt_ms
                    || measurement.loss_ppm > self.policy.maximum_loss_ppm
                    || lifetime == 0
                    || lifetime > self.policy.maximum_measurement_lifetime_ms
                    || measurement.valid_until_ms > record.offer.expires_at_ms
                    || measurement.measured_at_ms > measurement_record.authenticated_at.unix_ms
                    || measurement.valid_until_ms <= measurement_record.authenticated_at.unix_ms
                    || !recovered_point_is_bounded(measurement_record.authenticated_at, watermark)
                    || !recovered_point_follows(
                        measurement_record.authenticated_at,
                        record.admitted_at,
                    )
                {
                    return Err("persisted observer measurement is invalid".into());
                }
            }
        }
        if self.physical_links != expected_physical_links {
            return Err("physical-link accounting index does not match retained offers".into());
        }
        Ok(())
    }

    fn validate_recovered_reservations(&self, watermark: RelayTimePoint) -> Result<(), String> {
        let mut expected_consumer_allocations = BTreeSet::new();
        let mut expected_consumer_commitments = BTreeSet::new();
        let mut expected_physical_reservations = BTreeSet::new();
        for (reservation_id, reservation) in &self.reservations {
            if *reservation_id != reservation.request.reservation_id {
                return Err("reservation map key differs from its retained request ID".into());
            }
            validate_recovered_reservation(reservation, watermark)?;
            let current_offer = self
                .offers
                .get(&reservation.request.offer_id)
                .ok_or_else(|| "reservation references an absent offer".to_owned())?;
            if !same_offer_identity(&current_offer.offer, &reservation.qualified_offer)
                || current_offer.offer.generation < reservation.qualified_offer.generation
                || (current_offer.offer.generation == reservation.qualified_offer.generation
                    && current_offer.offer != reservation.qualified_offer)
            {
                return Err("reservation's immutable offer binding is inconsistent".into());
            }
            if !expected_consumer_allocations.insert(reservation.request.consumer_allocation_id)
                || !expected_consumer_commitments
                    .insert(reservation.request.consumer_allocation_commitment)
                || !expected_physical_reservations
                    .insert(reservation.request.physical_reservation_id)
            {
                return Err("reservation replay key was reused".into());
            }
        }
        if self.consumer_allocations != expected_consumer_allocations
            || self.consumer_allocation_commitments != expected_consumer_commitments
            || self.physical_reservations != expected_physical_reservations
        {
            return Err("reservation replay/claim sets do not match retained reservations".into());
        }
        Ok(())
    }
}

fn recovered_point_is_bounded(point: RelayTimePoint, watermark: RelayTimePoint) -> bool {
    point.unix_ms != 0
        && point.authority_epoch != 0
        && point.unix_ms <= watermark.unix_ms
        && point.authority_epoch <= watermark.authority_epoch
}

fn validate_recovered_time_successor(
    previous: RelayTimePoint,
    next: RelayTimePoint,
    maximum_forward_jump_ms: u64,
) -> Result<(), String> {
    if next.unix_ms < previous.unix_ms || next.authority_epoch < previous.authority_epoch {
        return Err("successor rolled back the authenticated-time watermark".into());
    }
    if previous.unix_ms != 0 && next.unix_ms - previous.unix_ms > maximum_forward_jump_ms {
        return Err("successor exceeds the authenticated-time forward-jump bound".into());
    }
    if previous.authority_epoch != 0 && next.authority_epoch - previous.authority_epoch > 1 {
        return Err("successor skips an authenticated-time authority epoch".into());
    }
    Ok(())
}

fn recovered_point_follows(point: RelayTimePoint, earlier: RelayTimePoint) -> bool {
    point.unix_ms >= earlier.unix_ms && point.authority_epoch >= earlier.authority_epoch
}

fn validate_recovered_reservation(
    reservation: &RelayReservation,
    watermark: RelayTimePoint,
) -> Result<(), String> {
    let request = reservation.request;
    let offer = &reservation.qualified_offer;
    offer
        .validate()
        .map_err(|error| format!("reservation retained an invalid offer: {error}"))?;
    if request.offer_id != offer.offer_id
        || request.funding_finality != FundingFinality::AnchorFinal
        || request.physical_capacity != PhysicalCapacityCommitment::InstallationLedgerCommitted
        || request.reserved_bps == 0
        || request.consumer_allocation_commitment == [0; 32]
        || request.consumer_allocation_terminal_horizon_ms == 0
        || request.starts_at_ms < reservation.admitted_at.unix_ms
        || request.starts_at_ms >= request.ends_at_ms
        || request.ends_at_ms >= request.consumer_allocation_terminal_horizon_ms
        || reservation.admitted_at.unix_ms >= request.consumer_allocation_terminal_horizon_ms
        || request.ends_at_ms >= offer.expires_at_ms
        || !offer.lanes.contains(&request.lane)
        || !request.privacy.accepts(offer.privacy)
        || reservation.qualified_capacity_bps == 0
        || request.reserved_bps > reservation.qualified_capacity_bps
        || reservation.qualified_capacity_bps
            > offer
                .advertised_bps
                .saturating_sub(offer.protected_headroom_bps)
        || !recovered_point_is_bounded(reservation.admitted_at, watermark)
    {
        return Err("persisted relay reservation is invalid".into());
    }

    match reservation.state {
        RelayReservationState::Active => {
            if reservation.settlement_receipt.is_some()
                || reservation.no_delivery_closed_at.is_some()
            {
                return Err("active reservation contains a terminal outcome".into());
            }
        }
        RelayReservationState::Settled => {
            if reservation.no_delivery_closed_at.is_some() {
                return Err("settled reservation also contains a no-delivery outcome".into());
            }
            let receipt = reservation
                .settlement_receipt
                .ok_or_else(|| "settled reservation lacks its receipt".to_owned())?;
            validate_recovered_receipt(reservation, &receipt, watermark)?;
        }
        RelayReservationState::Cancelled | RelayReservationState::Expired => {
            if reservation.settlement_receipt.is_some() {
                return Err("no-delivery reservation also contains a settlement".into());
            }
            let closed_at = reservation
                .no_delivery_closed_at
                .ok_or_else(|| "no-delivery reservation lacks its close point".to_owned())?;
            if !recovered_point_is_bounded(closed_at, watermark)
                || !recovered_point_follows(closed_at, reservation.admitted_at)
                || (reservation.state == RelayReservationState::Expired
                    && closed_at.unix_ms < request.ends_at_ms)
            {
                return Err("no-delivery reservation has an invalid close point".into());
            }
        }
    }
    Ok(())
}

fn validate_recovered_receipt(
    reservation: &RelayReservation,
    receipt: &RelaySettlementReceipt,
    watermark: RelayTimePoint,
) -> Result<(), String> {
    let request = reservation.request;
    let evidence = receipt.evidence;
    let settled_at = RelayTimePoint {
        unix_ms: receipt.settled_at_ms,
        authority_epoch: receipt.settlement_authority_epoch,
    };
    let measured_duration = evidence
        .interval_end_ms
        .checked_sub(evidence.interval_start_ms)
        .ok_or_else(|| "settlement evidence interval underflowed".to_owned())?;
    let maximum_bytes = u128::from(request.reserved_bps)
        .checked_mul(u128::from(evidence.delivered_duration_ms))
        .ok_or_else(|| "settlement byte ceiling overflowed".to_owned())?
        / 8_000;
    let offer = &reservation.qualified_offer;
    if receipt.reservation_id != request.reservation_id
        || receipt.consumer_allocation_id != request.consumer_allocation_id
        || receipt.offer_id != offer.offer_id
        || receipt.offer_generation != offer.generation
        || receipt.offer_operator != offer.operator
        || receipt.physical_link != offer.physical_link
        || receipt.consumer_allocation_commitment != request.consumer_allocation_commitment
        || receipt.consumer_allocation_terminal_horizon_ms
            != request.consumer_allocation_terminal_horizon_ms
        || evidence.reservation_id != request.reservation_id
        || evidence.consumer_allocation_id != request.consumer_allocation_id
        || evidence.verification != DeliveryVerification::Accepted
        || evidence.delivered_bytes == 0
        || receipt.verified_bytes != evidence.delivered_bytes
        || evidence.delivered_duration_ms == 0
        || evidence.delivered_duration_ms != measured_duration
        || evidence.interval_start_ms < request.starts_at_ms
        || evidence.interval_end_ms > request.ends_at_ms
        || evidence.interval_end_ms > receipt.settled_at_ms
        || receipt.settled_at_ms > request.ends_at_ms
        || receipt.settled_at_ms >= request.consumer_allocation_terminal_horizon_ms
        || evidence.delivered_bytes > maximum_bytes
        || !recovered_point_is_bounded(settled_at, watermark)
        || !recovered_point_follows(settled_at, reservation.admitted_at)
    {
        return Err("persisted relay settlement receipt is invalid".into());
    }
    Ok(())
}

const fn windows_overlap(
    first_start: u64,
    first_end: u64,
    second_start: u64,
    second_end: u64,
) -> bool {
    first_start < second_end && second_start < first_end
}

const MAX_DELIVERY_PROOF_BYTES: usize = 4_096;
const MAX_CONTROL_PROOF_BYTES: usize = 4_096;
const MAX_TERMINAL_PROOF_BYTES: usize = 4_096;
const MAX_RESERVATION_PROOF_BYTES: usize = 1_048_576;

fn canonical_authenticated_time(point: RelayTimePoint) -> Vec<u8> {
    let mut bytes = b"wobbegong/relay-authenticated-time/v1".to_vec();
    bytes.extend_from_slice(&point.unix_ms.to_be_bytes());
    bytes.extend_from_slice(&point.authority_epoch.to_be_bytes());
    bytes
}

fn verify_offer_control<V: RelayControlVerifier>(
    offer: &RelayOffer,
    admitted_at: RelayTimePoint,
    proof: &[u8],
    verifier: &V,
) -> Result<(), RelayError> {
    if proof.is_empty() || proof.len() > MAX_CONTROL_PROOF_BYTES {
        return Err(RelayError::InvalidControlProof);
    }
    if !verifier.verify_offer_admission(
        offer,
        admitted_at,
        &canonical_offer_admission(offer, admitted_at),
        proof,
    ) {
        return Err(RelayError::ControlProofMismatch);
    }
    Ok(())
}

fn same_offer_identity(previous: &RelayOffer, next: &RelayOffer) -> bool {
    previous.offer_id == next.offer_id
        && previous.operator == next.operator
        && previous.physical_link == next.physical_link
        && previous.failure_domain == next.failure_domain
}

fn verify_measurement_control<V: RelayControlVerifier>(
    offer: &RelayOffer,
    measurement: &RelayMeasurement,
    authenticated_at: RelayTimePoint,
    proof: &[u8],
    verifier: &V,
) -> Result<(), RelayError> {
    if proof.is_empty() || proof.len() > MAX_CONTROL_PROOF_BYTES {
        return Err(RelayError::InvalidControlProof);
    }
    let canonical = canonical_measurement(offer, measurement, authenticated_at);
    if !verifier.verify_observer_measurement(
        offer,
        measurement,
        authenticated_at,
        &canonical,
        proof,
    ) {
        return Err(RelayError::ControlProofMismatch);
    }
    Ok(())
}

fn verify_reservation_control<V: RelayReservationVerifier>(
    request: &RelayReservationRequest,
    offer: &RelayOffer,
    admitted_at: RelayTimePoint,
    proof: &[u8],
    verifier: &V,
) -> Result<(), RelayError> {
    if proof.is_empty() || proof.len() > MAX_RESERVATION_PROOF_BYTES {
        return Err(RelayError::InvalidReservationProof);
    }
    let canonical = canonical_reservation_admission(request, offer, admitted_at);
    if !verifier.verify_reservation_admission(request, offer, admitted_at, &canonical, proof) {
        return Err(RelayError::ReservationProofMismatch);
    }
    Ok(())
}

fn canonical_offer(offer: &RelayOffer) -> Vec<u8> {
    let mut bytes = b"wobbegong/relay-offer/v1".to_vec();
    bytes.extend_from_slice(&offer.offer_id.get().to_be_bytes());
    bytes.extend_from_slice(offer.operator.as_bytes());
    bytes.extend_from_slice(offer.physical_link.as_bytes());
    bytes.extend_from_slice(offer.failure_domain.as_bytes());
    for value in [
        offer.generation,
        offer.advertised_bps,
        offer.protected_headroom_bps,
    ] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.push(u8::try_from(offer.lanes.len()).expect("relay lane enum has at most three values"));
    for lane in &offer.lanes {
        bytes.push(match lane {
            RelayLane::Control => 1,
            RelayLane::Event => 2,
            RelayLane::UserBlob => 3,
        });
    }
    bytes.push(match offer.privacy {
        PrivacyClass::DirectPeerIp => 1,
        PrivacyClass::RelayHidesPeers => 2,
        PrivacyClass::AnonymityOverlay => 3,
    });
    bytes.extend_from_slice(&offer.expires_at_ms.to_be_bytes());
    bytes
}

fn canonical_offer_admission(offer: &RelayOffer, admitted_at: RelayTimePoint) -> Vec<u8> {
    let offer_bytes = canonical_offer(offer);
    let mut bytes = b"wobbegong/relay-offer-admission/v2".to_vec();
    bytes.extend_from_slice(
        &u64::try_from(offer_bytes.len())
            .expect("canonical relay offer has fixed bounded size")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&offer_bytes);
    push_time_point(&mut bytes, admitted_at);
    bytes
}

fn canonical_measurement(
    offer: &RelayOffer,
    measurement: &RelayMeasurement,
    authenticated_at: RelayTimePoint,
) -> Vec<u8> {
    let offer_bytes = canonical_offer(offer);
    let mut bytes = b"wobbegong/relay-measurement/v2".to_vec();
    bytes.extend_from_slice(&(offer_bytes.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&offer_bytes);
    bytes.extend_from_slice(measurement.observer.as_bytes());
    bytes.extend_from_slice(&measurement.offer_generation.to_be_bytes());
    bytes.extend_from_slice(&measurement.lower_bound_bps.to_be_bytes());
    bytes.extend_from_slice(&measurement.rtt_ms.to_be_bytes());
    bytes.extend_from_slice(&measurement.loss_ppm.to_be_bytes());
    bytes.extend_from_slice(&measurement.measured_at_ms.to_be_bytes());
    bytes.extend_from_slice(&measurement.valid_until_ms.to_be_bytes());
    push_time_point(&mut bytes, authenticated_at);
    bytes
}

fn verify_delivery_proof<V: RelayDeliveryVerifier>(
    reservation: &RelayReservation,
    evidence: &RelayDeliveryEvidence,
    settled_at: RelayTimePoint,
    proof: &[u8],
    verifier: &V,
) -> Result<(), RelayError> {
    if proof.is_empty() || proof.len() > MAX_DELIVERY_PROOF_BYTES {
        return Err(RelayError::InvalidDeliveryProof);
    }
    // A retry must present the verifier with the same pre-settlement view as
    // the first acceptance. The retained terminal receipt is deliberately not
    // part of the evidence it authenticated.
    let active_reservation = RelayReservation {
        state: RelayReservationState::Active,
        settlement_receipt: None,
        no_delivery_closed_at: None,
        ..reservation.clone()
    };
    let canonical = canonical_settlement(&active_reservation, evidence, settled_at);
    if !verifier.verify_accepted_delivery(
        &active_reservation,
        evidence,
        settled_at,
        &canonical,
        proof,
    ) {
        return Err(RelayError::DeliveryProofMismatch);
    }
    Ok(())
}

fn verify_terminal_proof<V: RelayTerminalVerifier>(
    reservation: &RelayReservation,
    terminal: RelayReservationState,
    closed_at: RelayTimePoint,
    proof: &[u8],
    verifier: &V,
) -> Result<(), RelayError> {
    if proof.is_empty() || proof.len() > MAX_TERMINAL_PROOF_BYTES {
        return Err(RelayError::InvalidTerminalProof);
    }
    let active_reservation = RelayReservation {
        state: RelayReservationState::Active,
        settlement_receipt: None,
        no_delivery_closed_at: None,
        ..reservation.clone()
    };
    let canonical = canonical_no_delivery(&active_reservation, terminal, closed_at);
    if !verifier.verify_no_delivery_transition(
        &active_reservation,
        terminal,
        closed_at,
        &canonical,
        proof,
    ) {
        return Err(RelayError::TerminalProofMismatch);
    }
    Ok(())
}

fn canonical_reservation_admission(
    request: &RelayReservationRequest,
    offer: &RelayOffer,
    admitted_at: RelayTimePoint,
) -> Vec<u8> {
    let mut bytes = b"wobbegong/relay-reservation-admission/v2".to_vec();
    let offer_bytes = canonical_offer(offer);
    bytes.extend_from_slice(
        &u64::try_from(offer_bytes.len())
            .expect("canonical relay offer has fixed bounded size")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&offer_bytes);
    for id in [
        request.reservation_id,
        request.offer_id,
        request.consumer_allocation_id,
        request.physical_reservation_id,
    ] {
        bytes.extend_from_slice(&id.get().to_be_bytes());
    }
    bytes.push(match request.physical_capacity {
        PhysicalCapacityCommitment::Proposed => 0,
        PhysicalCapacityCommitment::InstallationLedgerCommitted => 1,
    });
    bytes.push(match request.funding_finality {
        FundingFinality::Provisional => 0,
        FundingFinality::AnchorFinal => 1,
    });
    bytes.extend_from_slice(&request.consumer_allocation_commitment);
    bytes.extend_from_slice(
        &request
            .consumer_allocation_terminal_horizon_ms
            .to_be_bytes(),
    );
    bytes.push(match request.lane {
        RelayLane::Control => 1,
        RelayLane::Event => 2,
        RelayLane::UserBlob => 3,
    });
    bytes.push(match request.privacy {
        PrivacyRequirement::Any => 1,
        PrivacyRequirement::HidePeerIp => 2,
        PrivacyRequirement::AnonymityOnly => 3,
    });
    for value in [
        request.starts_at_ms,
        request.ends_at_ms,
        request.reserved_bps,
    ] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    push_time_point(&mut bytes, admitted_at);
    bytes
}

fn canonical_reservation(reservation: &RelayReservation) -> Vec<u8> {
    let admission = canonical_reservation_admission(
        &reservation.request,
        &reservation.qualified_offer,
        reservation.admitted_at,
    );
    let mut bytes = b"wobbegong/relay-reservation/v3".to_vec();
    bytes.extend_from_slice(
        &u64::try_from(admission.len())
            .expect("canonical relay admission has fixed bounded size")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&admission);
    bytes.extend_from_slice(&reservation.qualified_capacity_bps.to_be_bytes());
    bytes
}

fn canonical_settlement(
    reservation: &RelayReservation,
    evidence: &RelayDeliveryEvidence,
    settled_at: RelayTimePoint,
) -> Vec<u8> {
    let reservation_bytes = canonical_reservation(reservation);
    let mut bytes = b"wobbegong/relay-settlement/v3".to_vec();
    bytes.extend_from_slice(
        &u64::try_from(reservation_bytes.len())
            .expect("canonical relay reservation has fixed bounded size")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&reservation_bytes);
    bytes.extend_from_slice(&evidence.reservation_id.get().to_be_bytes());
    bytes.extend_from_slice(&evidence.consumer_allocation_id.get().to_be_bytes());
    bytes.extend_from_slice(&evidence.delivered_bytes.to_be_bytes());
    for value in [
        evidence.interval_start_ms,
        evidence.interval_end_ms,
        evidence.delivered_duration_ms,
    ] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    push_time_point(&mut bytes, settled_at);
    bytes.push(match evidence.verification {
        DeliveryVerification::PendingOrInconclusive => 0,
        DeliveryVerification::Accepted => 1,
        DeliveryVerification::Rejected => 2,
    });
    bytes
}

fn canonical_no_delivery(
    reservation: &RelayReservation,
    terminal: RelayReservationState,
    closed_at: RelayTimePoint,
) -> Vec<u8> {
    let reservation_bytes = canonical_reservation(reservation);
    let mut bytes = b"wobbegong/relay-no-delivery/v2".to_vec();
    bytes.extend_from_slice(
        &u64::try_from(reservation_bytes.len())
            .expect("canonical relay reservation has fixed bounded size")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&reservation_bytes);
    bytes.push(match terminal {
        RelayReservationState::Cancelled => 1,
        RelayReservationState::Expired => 2,
        RelayReservationState::Active | RelayReservationState::Settled => 0,
    });
    push_time_point(&mut bytes, closed_at);
    bytes
}

fn push_time_point(bytes: &mut Vec<u8>, point: RelayTimePoint) {
    bytes.extend_from_slice(&point.unix_ms.to_be_bytes());
    bytes.extend_from_slice(&point.authority_epoch.to_be_bytes());
}

/// Deterministic relay-pool transition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayError {
    /// A reserved zero identifier was supplied.
    ZeroIdentifier,
    /// Qualification thresholds are unusable.
    InvalidQualificationPolicy,
    /// Authenticated time is zero, lacks evidence, or failed authority review.
    UnauthenticatedTime,
    /// Authenticated-time evidence exceeds the protocol hard bound.
    TimeEvidenceTooLarge,
    /// A fresh successful transition would move wall time or authority epoch
    /// behind the retained component-wise watermark.
    AuthenticatedTimeRollback,
    /// A fresh successful transition would move wall time too far forward.
    AuthenticatedTimeForwardJump,
    /// A live authority rotation skipped more than one epoch.
    TimeAuthorityEpochJump,
    /// An upstream projection named a different authenticated time point.
    AuthenticatedTimeBindingMismatch,
    /// Offer has invalid capacity, generation, lanes, or lifetime.
    MalformedOffer,
    /// Offer identifier is already present.
    DuplicateOffer,
    /// Signed offer admission time is zero or outside the offered lifetime.
    InvalidOfferAdmissionTime,
    /// An otherwise exact offer retry changed its authenticated admission time.
    ConflictingOfferRetry,
    /// A replacement did not strictly advance the offer generation.
    StaleOfferGeneration,
    /// A generation renewal changed operator, physical link, or failure domain.
    OfferIdentityMismatch,
    /// A generation renewal was admitted before the prior generation expired.
    OfferRenewalTooEarly,
    /// A generation renewal would cross an in-progress reservation.
    OfferHasActiveReservation,
    /// The configured retained-offer bound was reached.
    OfferRecordLimitReached,
    /// One physical link is already counted by another offer.
    PhysicalLinkAlreadyOffered,
    /// Offer does not exist.
    UnknownOffer,
    /// Provider attempted to qualify its own offer.
    ProviderCannotMeasureItself,
    /// Measurement observer is outside the signed roster.
    ObserverNotAuthorized,
    /// Offer or observer proof is empty or exceeds protocol bounds.
    InvalidControlProof,
    /// Offer/link ownership or observer measurement authentication failed.
    ControlProofMismatch,
    /// Measurement has invalid generation, bounds, metrics, or lifetime.
    MalformedMeasurement,
    /// Observer supplied an older/equal measurement.
    StaleMeasurement,
    /// An otherwise exact measurement retry changed authenticated time.
    ConflictingMeasurementRetry,
    /// An internal retained-state invariant failed.
    InvariantViolation,
    /// A retry changed immutable request fields.
    ConflictingRetry,
    /// Consumer funding has not reached external finality.
    FundingNotFinal,
    /// The installation-wide root ledger has not committed physical capacity.
    PhysicalCapacityNotCommitted,
    /// One purpose-created consumer allocation was reused.
    ConsumerAllocationAlreadyUsed,
    /// One root-ledger physical reservation was reused.
    PhysicalReservationAlreadyUsed,
    /// Reservation has zero units or an invalid/past window.
    InvalidReservation,
    /// Reservation authorization proof is empty or exceeds protocol bounds.
    InvalidReservationProof,
    /// Funding or physical-root authorization did not bind the exact request.
    ReservationProofMismatch,
    /// Offer cannot meet lane, privacy, or lifetime constraints.
    OfferIncompatible,
    /// The current offer differs from the exact upstream-bound offer.
    OfferBindingMismatch,
    /// Too few fresh independent measurements remain.
    OfferNotQualified,
    /// Proposed overlapping obligations exceed measured capacity.
    CapacityExceeded,
    /// Checked arithmetic failed.
    ArithmeticOverflow,
    /// Reservation does not exist.
    UnknownReservation,
    /// The configured retained reservation/replay bound was reached.
    ReservationRecordLimitReached,
    /// Another terminal outcome already committed.
    ConflictingOutcome,
    /// Evidence names another consumer allocation.
    WrongConsumerAllocation,
    /// Delivery has not reached independent acceptance.
    DeliveryNotVerified,
    /// Delivery proof is empty or exceeds protocol bounds.
    InvalidDeliveryProof,
    /// Independent delivery proof does not bind the exact evidence/time.
    DeliveryProofMismatch,
    /// Delivery units or duration are empty/out of bounds.
    InvalidDeliveryEvidence,
    /// Claimed bytes exceed the throughput/time reservation.
    DeliveryOverclaim,
    /// Caller requested an active/settled state as a no-delivery outcome.
    InvalidTerminalState,
    /// An expiry was requested before the reservation window elapsed.
    TerminalTimeMismatch,
    /// Cancellation/expiry proof is empty or exceeds protocol bounds.
    InvalidTerminalProof,
    /// Cancellation/expiry authority or authenticated time proof failed.
    TerminalProofMismatch,
}

impl Display for RelayError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ZeroIdentifier => "identifier must be nonzero",
            Self::InvalidQualificationPolicy => "relay qualification policy is invalid",
            Self::UnauthenticatedTime => "relay time or authority epoch is not authenticated",
            Self::TimeEvidenceTooLarge => {
                "relay authenticated-time evidence exceeds the protocol bound"
            }
            Self::AuthenticatedTimeRollback => {
                "authenticated relay time or authority epoch moved backwards"
            }
            Self::AuthenticatedTimeForwardJump => "authenticated relay time moved too far forward",
            Self::TimeAuthorityEpochJump => {
                "relay time authority rotation skipped more than one epoch"
            }
            Self::AuthenticatedTimeBindingMismatch => {
                "relay authenticated time differs from the upstream projection"
            }
            Self::MalformedOffer => "relay offer is malformed",
            Self::DuplicateOffer => "relay offer identifier already exists",
            Self::InvalidOfferAdmissionTime => {
                "relay offer admission time is outside the offered lifetime"
            }
            Self::ConflictingOfferRetry => {
                "exact relay offer retry changed its authenticated admission time"
            }
            Self::StaleOfferGeneration => "relay offer replacement did not advance its generation",
            Self::OfferIdentityMismatch => "relay offer renewal changed its physical identity",
            Self::OfferRenewalTooEarly => "relay offer renewal precedes prior generation expiry",
            Self::OfferHasActiveReservation => {
                "relay offer renewal crosses an in-progress reservation"
            }
            Self::OfferRecordLimitReached => "relay retained-offer limit was reached",
            Self::PhysicalLinkAlreadyOffered => "physical link is already offered",
            Self::UnknownOffer => "relay offer does not exist",
            Self::ProviderCannotMeasureItself => "provider cannot qualify its own offer",
            Self::ObserverNotAuthorized => "measurement observer is not authorized",
            Self::InvalidControlProof => "relay control proof is empty or exceeds protocol bounds",
            Self::ControlProofMismatch => {
                "relay control proof does not bind the exact offer or measurement"
            }
            Self::MalformedMeasurement => "relay measurement is malformed",
            Self::StaleMeasurement => "relay measurement is stale",
            Self::ConflictingMeasurementRetry => {
                "exact relay measurement retry changed authenticated time"
            }
            Self::InvariantViolation => "relay-pool invariant was violated",
            Self::ConflictingRetry => "retry conflicts with retained request",
            Self::FundingNotFinal => "consumer funding is not anchor-final",
            Self::PhysicalCapacityNotCommitted => {
                "installation-wide physical capacity is not committed"
            }
            Self::ConsumerAllocationAlreadyUsed => "consumer allocation was already used",
            Self::PhysicalReservationAlreadyUsed => {
                "physical capacity reservation was already used"
            }
            Self::InvalidReservation => "relay reservation is invalid",
            Self::InvalidReservationProof => {
                "relay reservation proof is empty or exceeds protocol bounds"
            }
            Self::ReservationProofMismatch => {
                "relay reservation proof does not bind exact funding and physical capacity"
            }
            Self::OfferIncompatible => "relay offer is incompatible with the request",
            Self::OfferBindingMismatch => "relay offer differs from the bound projection",
            Self::OfferNotQualified => "relay offer is not freshly qualified",
            Self::CapacityExceeded => "measured relay capacity would be exceeded",
            Self::ArithmeticOverflow => "relay accounting arithmetic overflow",
            Self::UnknownReservation => "relay reservation does not exist",
            Self::ReservationRecordLimitReached => {
                "relay retained reservation/replay limit was reached"
            }
            Self::ConflictingOutcome => "another terminal relay outcome already committed",
            Self::WrongConsumerAllocation => "delivery names the wrong consumer allocation",
            Self::DeliveryNotVerified => "delivery evidence is not independently accepted",
            Self::InvalidDeliveryProof => "delivery proof is empty or exceeds protocol bounds",
            Self::DeliveryProofMismatch => {
                "delivery proof does not bind the exact reservation, evidence, and time"
            }
            Self::InvalidDeliveryEvidence => "delivery evidence is invalid",
            Self::DeliveryOverclaim => "delivery exceeds its throughput/time lock",
            Self::InvalidTerminalState => "requested no-delivery outcome is not terminal",
            Self::TerminalTimeMismatch => "relay expiry precedes the reservation window end",
            Self::InvalidTerminalProof => {
                "relay no-delivery terminal proof is empty or exceeds protocol bounds"
            }
            Self::TerminalProofMismatch => {
                "relay no-delivery proof does not bind the exact outcome and time"
            }
        })
    }
}

impl Error for RelayError {}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDeliveryVerifier;

    struct TestControlVerifier;

    struct TestTerminalVerifier;

    struct TestReservationVerifier;

    macro_rules! impl_time_verifier {
        ($($verifier:ty),+ $(,)?) => {
            $(
                impl RelayTimeVerifier for $verifier {
                    fn verify_relay_time(
                        &self,
                        _time: &AuthenticatedRelayTime,
                        canonical_time: &[u8],
                        evidence: &[u8],
                    ) -> bool {
                        canonical_time == evidence
                    }
                }
            )+
        };
    }

    impl_time_verifier!(
        TestDeliveryVerifier,
        TestControlVerifier,
        TestTerminalVerifier,
        TestReservationVerifier,
    );

    impl RelayReservationVerifier for TestReservationVerifier {
        fn verify_reservation_admission(
            &self,
            request: &RelayReservationRequest,
            _offer: &RelayOffer,
            _admitted_at: RelayTimePoint,
            canonical_admission: &[u8],
            proof: &[u8],
        ) -> bool {
            request.funding_finality == FundingFinality::AnchorFinal
                && request.physical_capacity
                    == PhysicalCapacityCommitment::InstallationLedgerCommitted
                && canonical_admission == proof
        }
    }

    impl RelayTerminalVerifier for TestTerminalVerifier {
        fn verify_no_delivery_transition(
            &self,
            reservation: &RelayReservation,
            _terminal: RelayReservationState,
            _closed_at: RelayTimePoint,
            canonical_transition: &[u8],
            proof: &[u8],
        ) -> bool {
            reservation.state == RelayReservationState::Active
                && reservation.settlement_receipt.is_none()
                && reservation.no_delivery_closed_at.is_none()
                && canonical_transition == proof
        }
    }

    impl RelayControlVerifier for TestControlVerifier {
        fn verify_offer_admission(
            &self,
            _offer: &RelayOffer,
            _admitted_at: RelayTimePoint,
            canonical_offer: &[u8],
            proof: &[u8],
        ) -> bool {
            canonical_offer == proof
        }

        fn verify_observer_measurement(
            &self,
            _offer: &RelayOffer,
            _measurement: &RelayMeasurement,
            _authenticated_at: RelayTimePoint,
            canonical_measurement: &[u8],
            proof: &[u8],
        ) -> bool {
            canonical_measurement == proof
        }
    }

    impl RelayDeliveryVerifier for TestDeliveryVerifier {
        fn verify_accepted_delivery(
            &self,
            reservation: &RelayReservation,
            _evidence: &RelayDeliveryEvidence,
            _settled_at: RelayTimePoint,
            canonical_settlement: &[u8],
            proof: &[u8],
        ) -> bool {
            reservation.state == RelayReservationState::Active
                && !canonical_settlement.is_empty()
                && proof == b"valid-delivery-proof"
        }
    }

    fn id(value: u128) -> RelayId {
        RelayId::new(value).expect("nonzero fixture")
    }

    fn operator(byte: u8) -> OperatorId {
        OperatorId::from_digest([byte; 32]).expect("nonzero fixture")
    }

    fn indexed_operator(index: u16) -> OperatorId {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&index.to_be_bytes());
        OperatorId::from_digest(bytes).expect("nonzero fixture")
    }

    fn link(byte: u8) -> PhysicalLinkId {
        PhysicalLinkId::from_digest([byte; 32]).expect("nonzero fixture")
    }

    fn domain(byte: u8) -> FailureDomainId {
        FailureDomainId::from_digest([byte; 32]).expect("nonzero fixture")
    }

    fn policy() -> QualificationPolicy {
        QualificationPolicy {
            observer_roster: BTreeSet::from([
                operator(10),
                operator(11),
                operator(12),
                operator(13),
                operator(14),
                operator(15),
            ]),
            quorum: 4,
            max_byzantine: 1,
            max_unavailable: 1,
            maximum_rtt_ms: 500,
            maximum_loss_ppm: 50_000,
            maximum_measurement_lifetime_ms: 10_000,
            maximum_time_forward_jump_ms: 20_000,
            maximum_offers: 16,
            maximum_reservations: 1_024,
        }
    }

    fn offer(offer_id: u128, operator_byte: u8, link_byte: u8) -> RelayOffer {
        RelayOffer {
            offer_id: id(offer_id),
            operator: operator(operator_byte),
            physical_link: link(link_byte),
            failure_domain: domain(operator_byte),
            generation: 1,
            advertised_bps: 10_000_000,
            protected_headroom_bps: 2_000_000,
            lanes: BTreeSet::from([RelayLane::Control, RelayLane::Event, RelayLane::UserBlob]),
            privacy: PrivacyClass::RelayHidesPeers,
            expires_at_ms: 20_000,
        }
    }

    fn register(pool: &mut RelayPool, offer: RelayOffer) -> Result<(), RelayError> {
        let point = pool.authenticated_time_watermark();
        let admitted_at_ms = point.unix_ms.max(500);
        let authority_epoch = point.authority_epoch.max(1);
        register_at_epoch(pool, offer, admitted_at_ms, authority_epoch)
    }

    fn register_at(
        pool: &mut RelayPool,
        offer: RelayOffer,
        admitted_at_ms: u64,
    ) -> Result<(), RelayError> {
        register_at_epoch(pool, offer, admitted_at_ms, 1)
    }

    fn register_at_epoch(
        pool: &mut RelayPool,
        offer: RelayOffer,
        admitted_at_ms: u64,
        authority_epoch: u64,
    ) -> Result<(), RelayError> {
        let authenticated_at = time(admitted_at_ms, authority_epoch);
        let proof = canonical_offer_admission(&offer, authenticated_at.point());
        pool.register_offer(offer, &authenticated_at, &proof, &TestControlVerifier)
    }

    fn record(
        pool: &mut RelayPool,
        offer_id: RelayId,
        measurement: RelayMeasurement,
    ) -> Result<(), RelayError> {
        let offer = pool
            .offers
            .get(&offer_id)
            .expect("offer fixture exists")
            .offer
            .clone();
        let point = pool.authenticated_time_watermark();
        let authenticated_at = time(
            measurement.measured_at_ms.max(point.unix_ms),
            point.authority_epoch.max(1),
        );
        let proof = canonical_measurement(&offer, &measurement, authenticated_at.point());
        pool.record_measurement(
            offer_id,
            measurement,
            &authenticated_at,
            &proof,
            &TestControlVerifier,
        )
    }

    fn no_delivery_proof(
        pool: &RelayPool,
        reservation_id: RelayId,
        terminal: RelayReservationState,
        closed_at_ms: u64,
    ) -> Vec<u8> {
        let reservation = pool
            .reservations
            .get(&reservation_id)
            .expect("reservation fixture exists");
        canonical_no_delivery(reservation, terminal, time(closed_at_ms, 1).point())
    }

    fn reserve(
        pool: &mut RelayPool,
        request: RelayReservationRequest,
        admitted_at_ms: u64,
    ) -> Result<RelayReservation, RelayError> {
        let offer = pool
            .reservations
            .get(&request.reservation_id)
            .map(|reservation| &reservation.qualified_offer)
            .or_else(|| {
                pool.offers
                    .get(&request.offer_id)
                    .map(|record| &record.offer)
            })
            .expect("offer fixture exists")
            .clone();
        let authenticated_at = time(admitted_at_ms, 1);
        let proof = canonical_reservation_admission(&request, &offer, authenticated_at.point());
        pool.reserve(request, &authenticated_at, &proof, &TestReservationVerifier)
    }

    fn reserve_against(
        pool: &mut RelayPool,
        request: RelayReservationRequest,
        expected_offer: &RelayOffer,
        admitted_at_ms: u64,
    ) -> Result<RelayReservation, RelayError> {
        let authenticated_at = time(admitted_at_ms, 1);
        let proof =
            canonical_reservation_admission(&request, expected_offer, authenticated_at.point());
        pool.reserve_against_offer(
            request,
            expected_offer,
            &authenticated_at,
            &proof,
            &TestReservationVerifier,
        )
    }

    fn time(unix_ms: u64, authority_epoch: u64) -> AuthenticatedRelayTime {
        let point = RelayTimePoint {
            unix_ms,
            authority_epoch,
        };
        AuthenticatedRelayTime::new(
            unix_ms,
            authority_epoch,
            canonical_authenticated_time(point),
        )
        .expect("valid authenticated-time fixture")
    }

    fn measure(pool: &mut RelayPool, offer_id: RelayId, observer_byte: u8, bps: u64) {
        measure_at(pool, offer_id, observer_byte, bps, 1_000);
    }

    fn measure_at(
        pool: &mut RelayPool,
        offer_id: RelayId,
        observer_byte: u8,
        bps: u64,
        measured_at_ms: u64,
    ) {
        let offer_record = pool.offers.get(&offer_id).expect("offer fixture exists");
        let generation = offer_record.offer.generation;
        let valid_until_ms = measured_at_ms
            .checked_add(9_000)
            .expect("fixture time does not overflow")
            .min(offer_record.offer.expires_at_ms);
        record(
            pool,
            offer_id,
            RelayMeasurement {
                observer: operator(observer_byte),
                offer_generation: generation,
                lower_bound_bps: bps,
                rtt_ms: 50,
                loss_ppm: 1_000,
                measured_at_ms,
                valid_until_ms,
            },
        )
        .expect("valid measurement");
    }

    fn qualified_pool() -> RelayPool {
        let mut pool = RelayPool::new(policy()).expect("valid policy");
        register(&mut pool, offer(1, 1, 1)).expect("valid offer");
        measure(&mut pool, id(1), 10, 9_000_000);
        measure(&mut pool, id(1), 11, 8_000_000);
        measure(&mut pool, id(1), 12, 8_500_000);
        measure(&mut pool, id(1), 13, 8_250_000);
        pool
    }

    fn reservation_request() -> RelayReservationRequest {
        RelayReservationRequest {
            reservation_id: id(2),
            offer_id: id(1),
            consumer_allocation_id: id(3),
            physical_reservation_id: id(30),
            physical_capacity: PhysicalCapacityCommitment::InstallationLedgerCommitted,
            funding_finality: FundingFinality::AnchorFinal,
            consumer_allocation_commitment: [3; 32],
            consumer_allocation_terminal_horizon_ms: 5_000,
            lane: RelayLane::Event,
            privacy: PrivacyRequirement::HidePeerIp,
            starts_at_ms: 2_000,
            ends_at_ms: 4_000,
            reserved_bps: 4_000_000,
        }
    }

    #[test]
    fn recovered_snapshots_reject_overbooking_and_nonmonotonic_successors() {
        let mut pool = qualified_pool();
        let mut first = reservation_request();
        first.ends_at_ms = 3_000;
        reserve(&mut pool, first, 1_100).expect("first nonoverlapping reservation");
        let previous = pool.clone();

        let mut second = reservation_request();
        second.reservation_id = id(22);
        second.consumer_allocation_id = id(23);
        second.physical_reservation_id = id(24);
        second.consumer_allocation_commitment = [23; 32];
        second.starts_at_ms = 3_000;
        reserve(&mut pool, second, 1_101).expect("second nonoverlapping reservation");
        pool.validate_recovered().expect("valid recovered state");
        previous
            .validate_recovered_successor(&pool)
            .expect("exact reservation successor");

        let mut dropped_tombstone = pool.clone();
        dropped_tombstone
            .consumer_allocations
            .remove(&first.consumer_allocation_id);
        assert!(
            previous
                .validate_recovered_successor(&dropped_tombstone)
                .is_err()
        );

        let mut rolled_back_watermark = pool.clone();
        rolled_back_watermark.latest_authenticated_time_ms =
            previous.latest_authenticated_time_ms.saturating_sub(1);
        assert!(
            previous
                .validate_recovered_successor(&rolled_back_watermark)
                .is_err()
        );

        pool.reservations
            .get_mut(&second.reservation_id)
            .expect("second reservation exists")
            .request
            .starts_at_ms = 2_500;
        assert!(matches!(
            pool.validate_recovered(),
            Err(reason) if reason.contains("overbook")
        ));
    }

    #[test]
    fn idle_offer_adds_no_capacity_and_cannot_earn() {
        let mut pool = RelayPool::new(policy()).expect("valid policy");
        register(&mut pool, offer(1, 1, 1)).expect("valid offer");
        assert_eq!(pool.qualified_capacity(id(1), 2_000), Ok(0));
        assert_eq!(
            pool.settle_delivery(
                RelayDeliveryEvidence {
                    reservation_id: id(2),
                    consumer_allocation_id: id(3),
                    delivered_bytes: 1,
                    interval_start_ms: 1,
                    interval_end_ms: 2,
                    delivered_duration_ms: 1,
                    verification: DeliveryVerification::Accepted,
                },
                &time(2, 1),
                b"valid-delivery-proof",
                &TestDeliveryVerifier
            ),
            Err(RelayError::UnknownReservation)
        );
    }

    #[test]
    fn independent_users_add_measured_net_bandwidth() {
        let mut pool = qualified_pool();
        let first = pool.scale_report(2_000, 1_000_000).expect("report");
        assert_eq!(first.supply_lower_bound_bps, 6_000_000);
        register(&mut pool, offer(2, 2, 2)).expect("second link");
        measure(&mut pool, id(2), 10, 7_000_000);
        measure(&mut pool, id(2), 11, 7_500_000);
        measure(&mut pool, id(2), 12, 7_250_000);
        measure(&mut pool, id(2), 13, 7_100_000);
        let second = pool.scale_report(2_000, 1_000_000).expect("report");
        assert_eq!(second.supply_lower_bound_bps, 11_000_000);
        assert!(second.supply_lower_bound_bps > first.supply_lower_bound_bps);
        assert!(second.scale_positive);
    }

    #[test]
    fn same_declared_physical_link_id_cannot_be_counted_twice() {
        let mut pool = RelayPool::new(policy()).expect("valid policy");
        assert_eq!(
            pool.register_offer(
                offer(1, 1, 1),
                &time(500, 1),
                b"wrong-proof",
                &TestControlVerifier,
            ),
            Err(RelayError::ControlProofMismatch)
        );
        register(&mut pool, offer(1, 1, 1)).expect("valid offer");
        assert_eq!(
            register(&mut pool, offer(2, 2, 1)),
            Err(RelayError::PhysicalLinkAlreadyOffered)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn signed_offer_generation_renewal_is_safe_and_requalifies() {
        let mut limited_policy = policy();
        limited_policy.maximum_offers = 1;
        let mut pool = RelayPool::new(limited_policy).expect("valid policy");
        let original = offer(1, 1, 1);
        register(&mut pool, original.clone()).expect("initial offer");
        assert_eq!(register(&mut pool, original.clone()), Ok(()));
        assert_eq!(
            pool.register_offer(
                original.clone(),
                &time(500, 1),
                b"rotated-key-no-longer-verifies",
                &TestControlVerifier,
            ),
            Ok(())
        );
        for observer in 10..14 {
            measure(&mut pool, id(1), observer, 9_000_000);
        }
        assert_eq!(pool.qualified_capacity(id(1), 2_000), Ok(7_000_000));

        let request = reservation_request();
        let admitted = reserve(&mut pool, request, 2_000).expect("old-generation lock");
        assert_eq!(admitted.qualified_offer, original);
        assert_eq!(
            pool.reserve(
                request,
                &time(2_000, 1),
                b"rotated-key-no-longer-verifies",
                &TestReservationVerifier,
            ),
            Ok(admitted.clone())
        );

        let mut same_generation_changed = original.clone();
        same_generation_changed.advertised_bps += 1;
        same_generation_changed.expires_at_ms = 40_000;
        assert_eq!(
            register_at(&mut pool, same_generation_changed, 20_000),
            Err(RelayError::StaleOfferGeneration)
        );

        let mut changed_identity = original.clone();
        changed_identity.generation = 2;
        changed_identity.failure_domain = domain(99);
        changed_identity.expires_at_ms = 40_000;
        assert_eq!(
            register_at(&mut pool, changed_identity, 20_000),
            Err(RelayError::OfferIdentityMismatch)
        );

        let mut renewed = original.clone();
        renewed.generation = 2;
        renewed.advertised_bps = 12_000_000;
        renewed.expires_at_ms = 40_000;
        assert_eq!(
            register_at(&mut pool, renewed.clone(), 19_999),
            Err(RelayError::OfferRenewalTooEarly)
        );
        assert_eq!(
            register_at(&mut pool, offer(2, 2, 2), 500),
            Err(RelayError::OfferRecordLimitReached)
        );

        // Renewal at the prior end-exclusive expiry reuses the same offer
        // slot, drops all generation-1 measurements, and retains the complete
        // old offer on its reservation for exact replay.
        assert_eq!(register_at(&mut pool, renewed.clone(), 20_000), Ok(()));
        assert_eq!(pool.qualified_capacity(id(1), 20_000), Ok(0));
        assert_eq!(
            record(
                &mut pool,
                id(1),
                RelayMeasurement {
                    observer: operator(10),
                    offer_generation: 1,
                    lower_bound_bps: 9_000_000,
                    rtt_ms: 50,
                    loss_ppm: 1_000,
                    measured_at_ms: 20_000,
                    valid_until_ms: 29_000,
                },
            ),
            Err(RelayError::MalformedMeasurement)
        );
        for observer in 10..14 {
            measure_at(&mut pool, id(1), observer, 11_000_000, 20_000);
        }
        assert_eq!(pool.qualified_capacity(id(1), 21_000), Ok(9_000_000));
        assert_eq!(
            reserve_against(&mut pool, request, &original, 2_000),
            Ok(admitted.clone())
        );
        assert_eq!(
            reserve_against(&mut pool, request, &renewed, 2_000),
            Err(RelayError::OfferBindingMismatch)
        );

        let mut invalid_time_pool = RelayPool::new(policy()).expect("valid policy");
        assert_eq!(
            register_at(&mut invalid_time_pool, offer(1, 1, 1), 20_000),
            Err(RelayError::InvalidOfferAdmissionTime)
        );
    }

    #[test]
    fn retained_offer_and_reservation_records_are_bounded() {
        let mut limited_policy = policy();
        limited_policy.maximum_offers = 1;
        let mut offer_limited = RelayPool::new(limited_policy).expect("valid bounded policy");
        register(&mut offer_limited, offer(1, 1, 1)).expect("first offer");
        assert_eq!(
            register(&mut offer_limited, offer(2, 2, 2)),
            Err(RelayError::OfferRecordLimitReached)
        );

        let mut reservation_limited = qualified_pool();
        reservation_limited.policy.maximum_reservations = 1;
        let first = reservation_request();
        assert!(reserve(&mut reservation_limited, first, 2_000).is_ok());
        assert!(reserve(&mut reservation_limited, first, 2_000).is_ok());
        let second = RelayReservationRequest {
            reservation_id: id(4),
            consumer_allocation_id: id(5),
            physical_reservation_id: id(50),
            consumer_allocation_commitment: [5; 32],
            reserved_bps: 1,
            ..first
        };
        assert_eq!(
            reserve(&mut reservation_limited, second, 2_000),
            Err(RelayError::ReservationRecordLimitReached)
        );
    }

    #[test]
    fn observer_roster_and_quorum_fail_closed() {
        let mut unsafe_policy = policy();
        unsafe_policy.quorum = 3;
        assert_eq!(
            RelayPool::new(unsafe_policy),
            Err(RelayError::InvalidQualificationPolicy)
        );

        let mut oversized_policy = policy();
        oversized_policy.observer_roster = (1..=257).map(indexed_operator).collect();
        oversized_policy.quorum = 130;
        assert_eq!(
            RelayPool::new(oversized_policy),
            Err(RelayError::InvalidQualificationPolicy)
        );

        let mut pool = RelayPool::new(policy()).expect("valid policy");
        register(&mut pool, offer(1, 1, 1)).expect("valid offer");
        let unauthorized = RelayMeasurement {
            observer: operator(99),
            offer_generation: 1,
            lower_bound_bps: 8_000_000,
            rtt_ms: 50,
            loss_ppm: 1_000,
            measured_at_ms: 1_000,
            valid_until_ms: 10_000,
        };
        assert_eq!(
            record(&mut pool, id(1), unauthorized),
            Err(RelayError::ObserverNotAuthorized)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn authenticated_time_epoch_watermark_is_bounded_atomic_and_retry_safe() {
        assert_eq!(
            AuthenticatedRelayTime::new(1, 1, vec![0; MAX_RELAY_TIME_EVIDENCE_BYTES + 1]),
            Err(RelayError::TimeEvidenceTooLarge)
        );

        let mut pool = qualified_pool();
        assert_eq!(
            pool.authenticated_time_watermark(),
            RelayTimePoint {
                unix_ms: 1_000,
                authority_epoch: 1,
            }
        );

        let second = offer(2, 2, 2);
        let forged_time = AuthenticatedRelayTime::new(1_100, 1, b"forged".to_vec())
            .expect("structurally bounded forged time");
        let forged_offer_proof = canonical_offer_admission(&second, forged_time.point());
        assert_eq!(
            pool.register_offer(
                second.clone(),
                &forged_time,
                &forged_offer_proof,
                &TestControlVerifier,
            ),
            Err(RelayError::UnauthenticatedTime)
        );
        assert!(!pool.offers.contains_key(&second.offer_id));
        assert_eq!(pool.authenticated_time_watermark().unix_ms, 1_000);

        assert_eq!(
            register_at_epoch(&mut pool, second.clone(), 999, 1),
            Err(RelayError::AuthenticatedTimeRollback)
        );
        assert_eq!(
            register_at_epoch(&mut pool, second.clone(), 1_000, 3),
            Err(RelayError::TimeAuthorityEpochJump)
        );
        assert_eq!(
            register_at_epoch(&mut pool, second.clone(), 1_000, 2),
            Ok(())
        );

        // An exact retained retry remains idempotent after both clock and key
        // epochs advance; it does not re-run retired admission proof logic.
        assert_eq!(
            pool.register_offer(
                offer(1, 1, 1),
                &time(500, 1),
                b"retired-key-no-longer-verifies",
                &TestControlVerifier,
            ),
            Ok(())
        );

        let stale_epoch_measurement = RelayMeasurement {
            observer: operator(10),
            offer_generation: 1,
            lower_bound_bps: 7_000_000,
            rtt_ms: 50,
            loss_ppm: 1_000,
            measured_at_ms: 1_000,
            valid_until_ms: 10_000,
        };
        let stale_epoch_time = time(1_100, 1);
        let stale_epoch_proof =
            canonical_measurement(&second, &stale_epoch_measurement, stale_epoch_time.point());
        assert_eq!(
            pool.record_measurement(
                second.offer_id,
                stale_epoch_measurement,
                &stale_epoch_time,
                &stale_epoch_proof,
                &TestControlVerifier,
            ),
            Err(RelayError::AuthenticatedTimeRollback)
        );

        // This is the rotated/old-verifier case: a later wall time cannot
        // compensate for an authority epoch behind the retained watermark.
        let request = reservation_request();
        let old_epoch_time = time(2_000, 1);
        let first_offer = offer(1, 1, 1);
        let old_epoch_proof =
            canonical_reservation_admission(&request, &first_offer, old_epoch_time.point());
        assert_eq!(
            pool.reserve(
                request,
                &old_epoch_time,
                &old_epoch_proof,
                &TestReservationVerifier,
            ),
            Err(RelayError::AuthenticatedTimeRollback)
        );

        let admitted_at = time(2_000, 2);
        let admission_proof =
            canonical_reservation_admission(&request, &first_offer, admitted_at.point());
        let admitted = pool
            .reserve(
                request,
                &admitted_at,
                &admission_proof,
                &TestReservationVerifier,
            )
            .expect("current epoch admits reservation");

        let later_measurement = RelayMeasurement {
            measured_at_ms: 2_200,
            valid_until_ms: 10_000,
            ..stale_epoch_measurement
        };
        let later_time = time(2_200, 2);
        let later_proof = canonical_measurement(&second, &later_measurement, later_time.point());
        pool.record_measurement(
            second.offer_id,
            later_measurement,
            &later_time,
            &later_proof,
            &TestControlVerifier,
        )
        .expect("fresh current-epoch measurement");

        assert_eq!(
            pool.reserve(
                request,
                &admitted_at,
                b"retired-key-no-longer-verifies",
                &TestReservationVerifier,
            ),
            Ok(admitted)
        );

        let evidence = RelayDeliveryEvidence {
            reservation_id: request.reservation_id,
            consumer_allocation_id: request.consumer_allocation_id,
            delivered_bytes: 1,
            interval_start_ms: 2_000,
            interval_end_ms: 2_100,
            delivered_duration_ms: 100,
            verification: DeliveryVerification::Accepted,
        };
        assert_eq!(
            pool.settle_delivery(
                evidence,
                &time(2_100, 2),
                b"valid-delivery-proof",
                &TestDeliveryVerifier,
            ),
            Err(RelayError::AuthenticatedTimeRollback)
        );
        let cancellation = canonical_no_delivery(
            pool.reservations
                .get(&request.reservation_id)
                .expect("active reservation retained"),
            RelayReservationState::Cancelled,
            time(2_100, 2).point(),
        );
        assert_eq!(
            pool.close_without_delivery(
                request.reservation_id,
                RelayReservationState::Cancelled,
                &time(2_100, 2),
                &cancellation,
                &TestTerminalVerifier,
            ),
            Err(RelayError::AuthenticatedTimeRollback)
        );

        let mut bounded_policy = policy();
        bounded_policy.maximum_time_forward_jump_ms = 100;
        let mut bounded = RelayPool::new(bounded_policy).expect("bounded clock policy");
        register_at(&mut bounded, offer(1, 1, 1), 500).expect("initial clock point");
        assert_eq!(
            register_at(&mut bounded, offer(2, 2, 2), 601),
            Err(RelayError::AuthenticatedTimeForwardJump)
        );
        assert_eq!(bounded.authenticated_time_watermark().unix_ms, 500);
        assert!(!bounded.offers.contains_key(&id(2)));
    }

    #[test]
    fn reservation_is_finality_privacy_and_capacity_bounded() {
        let mut pool = qualified_pool();
        let request = reservation_request();
        assert_eq!(
            pool.reserve(
                request,
                &time(2_000, 1),
                b"caller-set-finality-flags-only",
                &TestReservationVerifier,
            ),
            Err(RelayError::ReservationProofMismatch)
        );
        assert!(reserve(&mut pool, request, 2_000).is_ok());
        let reused_commitment = RelayReservationRequest {
            reservation_id: id(12),
            consumer_allocation_id: id(13),
            physical_reservation_id: id(130),
            reserved_bps: 1,
            ..request
        };
        assert_eq!(
            reserve(&mut pool, reused_commitment, 2_000),
            Err(RelayError::ConsumerAllocationAlreadyUsed)
        );
        let overbooked = RelayReservationRequest {
            reservation_id: id(4),
            consumer_allocation_id: id(5),
            physical_reservation_id: id(50),
            consumer_allocation_commitment: [5; 32],
            reserved_bps: 3_000_000,
            ..request
        };
        assert_eq!(
            reserve(&mut pool, overbooked, 2_000),
            Err(RelayError::CapacityExceeded)
        );
        let provisional = RelayReservationRequest {
            reservation_id: id(6),
            consumer_allocation_id: id(7),
            physical_reservation_id: id(70),
            funding_finality: FundingFinality::Provisional,
            reserved_bps: 1,
            ..request
        };
        assert_eq!(
            reserve(&mut pool, provisional, 2_000),
            Err(RelayError::FundingNotFinal)
        );
        let uncommitted = RelayReservationRequest {
            reservation_id: id(8),
            consumer_allocation_id: id(9),
            physical_reservation_id: id(90),
            funding_finality: FundingFinality::AnchorFinal,
            physical_capacity: PhysicalCapacityCommitment::Proposed,
            reserved_bps: 1,
            ..request
        };
        assert_eq!(
            reserve(&mut pool, uncommitted, 2_000),
            Err(RelayError::PhysicalCapacityNotCommitted)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn allocation_and_offer_terminal_fences_are_end_exclusive() {
        let mut pool = qualified_pool();
        let request = reservation_request();
        assert!(reserve(&mut pool, request, 2_000).is_ok());
        let expired_funding = RelayReservationRequest {
            reservation_id: id(10),
            consumer_allocation_id: id(11),
            physical_reservation_id: id(110),
            consumer_allocation_commitment: [11; 32],
            consumer_allocation_terminal_horizon_ms: 3_999,
            funding_finality: FundingFinality::AnchorFinal,
            physical_capacity: PhysicalCapacityCommitment::InstallationLedgerCommitted,
            reserved_bps: 1,
            ..request
        };
        assert_eq!(
            reserve(&mut pool, expired_funding, 2_000),
            Err(RelayError::InvalidReservation)
        );
        let horizon_equality = RelayReservationRequest {
            reservation_id: id(14),
            consumer_allocation_id: id(15),
            physical_reservation_id: id(150),
            consumer_allocation_commitment: [15; 32],
            consumer_allocation_terminal_horizon_ms: request.ends_at_ms,
            funding_finality: FundingFinality::AnchorFinal,
            physical_capacity: PhysicalCapacityCommitment::InstallationLedgerCommitted,
            reserved_bps: 1,
            ..request
        };
        assert_eq!(
            reserve(&mut pool, horizon_equality, 2_000),
            Err(RelayError::InvalidReservation)
        );
        let offer_expiry_equality = RelayReservationRequest {
            reservation_id: id(16),
            consumer_allocation_id: id(17),
            physical_reservation_id: id(170),
            consumer_allocation_commitment: [17; 32],
            consumer_allocation_terminal_horizon_ms: 21_000,
            ends_at_ms: 20_000,
            funding_finality: FundingFinality::AnchorFinal,
            physical_capacity: PhysicalCapacityCommitment::InstallationLedgerCommitted,
            reserved_bps: 1,
            ..request
        };
        assert_eq!(
            reserve(&mut pool, offer_expiry_equality, 2_000),
            Err(RelayError::OfferIncompatible)
        );
        assert_eq!(
            pool.close_without_delivery(
                id(2),
                RelayReservationState::Expired,
                &time(3_999, 1),
                b"authenticated-future-time",
                &TestTerminalVerifier,
            ),
            Err(RelayError::TerminalTimeMismatch)
        );
        let proof = no_delivery_proof(&pool, id(2), RelayReservationState::Expired, 4_000);
        assert_eq!(
            pool.close_without_delivery(
                id(2),
                RelayReservationState::Expired,
                &time(4_000, 1),
                &proof,
                &TestTerminalVerifier,
            ),
            Ok(())
        );
        assert_eq!(
            pool.close_without_delivery(
                id(2),
                RelayReservationState::Expired,
                &time(4_000, 1),
                b"rotated-key-no-longer-verifies",
                &TestTerminalVerifier,
            ),
            Ok(())
        );
        assert_eq!(
            pool.close_without_delivery(
                id(2),
                RelayReservationState::Expired,
                &time(4_001, 1),
                &proof,
                &TestTerminalVerifier,
            ),
            Err(RelayError::ConflictingOutcome)
        );

        let mut cancelled = qualified_pool();
        assert!(reserve(&mut cancelled, reservation_request(), 2_000).is_ok());
        assert_eq!(
            cancelled.close_without_delivery(
                id(2),
                RelayReservationState::Cancelled,
                &time(2_000, 1),
                b"wrong-proof",
                &TestTerminalVerifier,
            ),
            Err(RelayError::TerminalProofMismatch)
        );
        let cancellation =
            no_delivery_proof(&cancelled, id(2), RelayReservationState::Cancelled, 2_000);
        assert_eq!(
            cancelled.close_without_delivery(
                id(2),
                RelayReservationState::Cancelled,
                &time(2_000, 1),
                &cancellation,
                &TestTerminalVerifier,
            ),
            Ok(())
        );
    }

    #[test]
    fn only_verified_bounded_delivery_earns() {
        let mut pool = qualified_pool();
        reserve(
            &mut pool,
            RelayReservationRequest {
                consumer_allocation_terminal_horizon_ms: 3_500,
                ends_at_ms: 3_000,
                ..reservation_request()
            },
            2_000,
        )
        .expect("valid reservation");
        let pending = RelayDeliveryEvidence {
            reservation_id: id(2),
            consumer_allocation_id: id(3),
            delivered_bytes: 100_000,
            interval_start_ms: 2_000,
            interval_end_ms: 3_000,
            delivered_duration_ms: 1_000,
            verification: DeliveryVerification::PendingOrInconclusive,
        };
        assert_eq!(
            pool.settle_delivery(
                pending,
                &time(3_000, 1),
                b"valid-delivery-proof",
                &TestDeliveryVerifier
            ),
            Err(RelayError::DeliveryNotVerified)
        );
        let accepted = RelayDeliveryEvidence {
            verification: DeliveryVerification::Accepted,
            ..pending
        };
        assert_eq!(
            pool.settle_delivery(
                accepted,
                &time(3_000, 1),
                b"wrong-proof",
                &TestDeliveryVerifier,
            ),
            Err(RelayError::DeliveryProofMismatch)
        );
        let receipt = pool
            .settle_delivery(
                accepted,
                &time(3_000, 1),
                b"valid-delivery-proof",
                &TestDeliveryVerifier,
            )
            .unwrap();
        assert_eq!(receipt.verified_bytes, 100_000);
        assert_eq!(receipt.consumer_allocation_commitment, [3; 32]);
        assert_eq!(receipt.consumer_allocation_terminal_horizon_ms, 3_500);
        assert_eq!(
            pool.settle_delivery(
                accepted,
                &time(3_000, 1),
                b"rotated-key-no-longer-verifies",
                &TestDeliveryVerifier,
            ),
            Ok(receipt)
        );
        let changed_same_bytes = RelayDeliveryEvidence {
            interval_start_ms: 2_100,
            delivered_duration_ms: 900,
            ..accepted
        };
        assert_eq!(
            pool.settle_delivery(
                changed_same_bytes,
                &time(3_000, 1),
                b"valid-delivery-proof",
                &TestDeliveryVerifier,
            ),
            Err(RelayError::ConflictingOutcome)
        );
    }
}
