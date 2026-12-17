use wobbegong_relay_pool::{
    AuthenticatedRelayTime, FundingFinality, PhysicalCapacityCommitment, PrivacyClass,
    PrivacyRequirement, RelayError, RelayId, RelayLane, RelayOffer, RelayPool, RelayReservation,
    RelayReservationRequest, RelayReservationVerifier,
};
use wobbegong_resource_ledger::{
    DelegationId, LedgerError, LedgerSnapshot, LedgerStore, Reservation, ReservationClass,
    ReservationId, ReservationStatus, ResourceVector, TimeWindow,
};
use wobbegong_work_verification::{
    AssignmentParties, AuthenticatedWorkTime, CapacityFinality, DataPolicy, FundingAuthorization,
    MAX_AUTHENTICATED_WORK_TIME_EVIDENCE_BYTES, ProviderCapacityAuthorization, ResourceKind,
    WorkAssignmentVerifier, WorkCoordinator, WorkError, WorkId, WorkUnitManifest,
};

use crate::encoding::Encoder;
use crate::{
    CapacityBankError, MAX_FINALITY_EVIDENCE_BYTES, MAX_PROOF_BYTES, MAX_ROLE_ROSTER_MEMBERS,
};

const WORK_PHYSICAL_ID_DOMAIN: u16 = 0xca01;
const RELAY_PHYSICAL_ID_DOMAIN: u16 = 0xca02;
const MAX_NAMESPACE: u64 = (1u64 << 48) - 1;

/// Globally assigned 48-bit installation namespace. Together with the full
/// 64-bit root-ledger reservation ID and a 16-bit domain tag it forms an exact,
/// collision-free target identifier without hashing or truncation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InstallationNamespace(u64);

impl InstallationNamespace {
    /// Creates a nonzero namespace that fits its reserved 48-bit ID field.
    ///
    /// # Errors
    ///
    /// Returns [`CapacityBankError::InvalidInstallationNamespace`] outside
    /// `1..2^48`.
    pub const fn new(value: u64) -> Result<Self, CapacityBankError> {
        if value == 0 || value > MAX_NAMESPACE {
            Err(CapacityBankError::InvalidInstallationNamespace)
        } else {
            Ok(Self(value))
        }
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ProjectedOpaqueId(u128);

impl ProjectedOpaqueId {
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0
    }
}

/// Authenticated conversion from the root ledger's rollback-resistant
/// installation clock to the Unix-millisecond clock required downstream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedUnixTimeWindow {
    start_ms: u64,
    end_ms: u64,
    conversion_evidence: Vec<u8>,
}

impl AuthenticatedUnixTimeWindow {
    /// Creates a bounded, nonempty clock conversion claim.
    ///
    /// # Errors
    ///
    /// Rejects zero/reversed Unix windows and missing or oversized evidence.
    pub fn new(
        start_ms: u64,
        end_ms: u64,
        conversion_evidence: Vec<u8>,
    ) -> Result<Self, CapacityBankError> {
        if start_ms == 0
            || start_ms >= end_ms
            || conversion_evidence.is_empty()
            || conversion_evidence.len() > MAX_PROOF_BYTES
        {
            return Err(CapacityBankError::InvalidClockConversion);
        }
        Ok(Self {
            start_ms,
            end_ms,
            conversion_evidence,
        })
    }

    #[must_use]
    pub const fn start_ms(&self) -> u64 {
        self.start_ms
    }

    #[must_use]
    pub const fn end_ms(&self) -> u64 {
        self.end_ms
    }

    #[must_use]
    pub fn conversion_evidence(&self) -> &[u8] {
        &self.conversion_evidence
    }

    fn encode(&self, encoder: &mut Encoder) -> Result<(), CapacityBankError> {
        encoder.u64(self.start_ms);
        encoder.u64(self.end_ms);
        encoder.bytes(&self.conversion_evidence)
    }
}

/// Exact root-ledger claim authenticated before projection. No specialized
/// provider is allowed to create an independent capacity counter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhysicalReservationClaim {
    pub installation_namespace: InstallationNamespace,
    pub reservation_id: ReservationId,
    pub idempotency_key: String,
    pub owner: String,
    pub class: ReservationClass,
    pub window: TimeWindow,
    pub resources: ResourceVector,
    pub created_generation: u64,
    pub observed_generation: u64,
}

impl PhysicalReservationClaim {
    /// Encodes the complete root-ledger claim without reconstructing dimensions.
    ///
    /// # Errors
    ///
    /// Returns [`CapacityBankError::CanonicalValueTooLarge`] for a label that
    /// cannot fit the canonical length prefix.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CapacityBankError> {
        let mut encoder = Encoder::default();
        encoder.string("wobbegong/capacity-bank/physical-reservation/v1")?;
        encoder.u64(self.installation_namespace.0);
        encoder.u64(self.reservation_id.0);
        encoder.string(&self.idempotency_key)?;
        encoder.string(&self.owner)?;
        encoder.u8(reservation_class_tag(&self.class));
        encoder.u64(self.window.start);
        encoder.u64(self.window.end);
        encode_resource_vector(&mut encoder, self.resources);
        encoder.u64(self.created_generation);
        encoder.u64(self.observed_generation);
        encoder.finish_bounded()
    }
}

/// Work role and downstream target bound to one root reservation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkProjectionContext {
    pub assignment_id: WorkId,
    pub manifest: WorkUnitManifest,
    pub funding: FundingAuthorization,
    pub parties: AssignmentParties,
    /// Exact authenticated admission time reverified by the work assignment
    /// boundary and retained for exact retry after key rotation.
    pub admission_time: AuthenticatedWorkTime,
    /// Anchor-final evidence for the exact funding budget.
    pub funding_finality_evidence: Vec<u8>,
}

/// Work role and downstream target bound to one root reservation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExactWorkProjection {
    pub claim: PhysicalReservationClaim,
    pub projected_id: ProjectedOpaqueId,
    pub context: WorkProjectionContext,
    pub resource: ResourceKind,
    pub target_window: AuthenticatedUnixTimeWindow,
}

impl ExactWorkProjection {
    /// Encodes the complete root claim, target identity, role, and clock
    /// conversion covered by the injected authorization proof.
    ///
    /// # Errors
    ///
    /// Returns an error if a bounded canonical field cannot be encoded.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CapacityBankError> {
        let mut encoder = Encoder::default();
        encoder.string("wobbegong/capacity-bank/work-role-projection/v1")?;
        encoder.bytes(&self.claim.canonical_bytes()?)?;
        encoder.u128(self.projected_id.0);
        encoder.u128(self.context.assignment_id.get());
        encode_work_manifest(&mut encoder, &self.context.manifest)?;
        encode_work_funding(&mut encoder, self.context.funding)?;
        encode_assignment_parties(&mut encoder, self.context.parties);
        encoder.u64(self.context.admission_time.unix_ms);
        encoder.u64(self.context.admission_time.authority_epoch);
        encoder.bytes(&self.context.admission_time.evidence)?;
        encoder.u8(work_resource_tag(self.resource));
        encoder.bytes(&self.context.funding_finality_evidence)?;
        self.target_window.encode(&mut encoder)?;
        encoder.finish_bounded()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayReservationContext {
    pub reservation_id: RelayId,
    pub consumer_allocation_id: RelayId,
    pub lane: RelayLane,
    pub privacy: PrivacyRequirement,
    /// Consensus-pinned Unix-millisecond admission time.
    pub admission_time_ms: u64,
    /// Durable relay time-authority/key-set epoch for admission.
    pub admission_time_authority_epoch: u64,
    /// Commitment resolved by policy to the exact typed bandwidth allocation,
    /// beneficiary, amount/byte ceiling, and terminal horizon.
    pub consumer_allocation_commitment: [u8; 32],
    /// Authenticated terminal horizon of that exact consumer allocation.
    pub consumer_allocation_terminal_horizon_ms: u64,
    /// Anchor-final evidence for the exact consumer funding allocation. The
    /// physical role proof is not allowed to manufacture funding finality.
    pub consumer_allocation_finality_evidence: Vec<u8>,
}

/// Relay role and all downstream targets bound to one root reservation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExactRelayProjection {
    pub claim: PhysicalReservationClaim,
    pub projected_id: ProjectedOpaqueId,
    pub offer: RelayOffer,
    pub context: RelayReservationContext,
    pub target_window: AuthenticatedUnixTimeWindow,
    pub reserved_bps: u64,
}

impl ExactRelayProjection {
    /// Encodes the complete root claim, relay identifiers/policy, and clock
    /// conversion covered by the injected authorization proof.
    ///
    /// # Errors
    ///
    /// Returns an error if a bounded canonical field cannot be encoded.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CapacityBankError> {
        let mut encoder = Encoder::default();
        encoder.string("wobbegong/capacity-bank/relay-role-projection/v2")?;
        encoder.bytes(&self.claim.canonical_bytes()?)?;
        encoder.u128(self.projected_id.0);
        encoder.u128(self.context.reservation_id.get());
        encoder.u128(self.context.consumer_allocation_id.get());
        encode_relay_offer(&mut encoder, &self.offer)?;
        encoder.u8(relay_lane_tag(self.context.lane));
        encoder.u8(privacy_requirement_tag(self.context.privacy));
        encoder.u64(self.context.admission_time_ms);
        encoder.u64(self.context.admission_time_authority_epoch);
        encoder.fixed(&self.context.consumer_allocation_commitment);
        encoder.u64(self.context.consumer_allocation_terminal_horizon_ms);
        encoder.bytes(&self.context.consumer_allocation_finality_evidence)?;
        self.target_window.encode(&mut encoder)?;
        encoder.u64(self.reserved_bps);
        encoder.finish_bounded()
    }
}

/// Typed view supplied to the mandatory live-root authorization hook.
#[derive(Clone, Copy, Debug)]
pub enum PhysicalProjection<'a> {
    Work(&'a ExactWorkProjection),
    Relay(&'a ExactRelayProjection),
}

impl PhysicalProjection<'_> {
    #[must_use]
    pub const fn claim(&self) -> &PhysicalReservationClaim {
        match self {
            Self::Work(projection) => &projection.claim,
            Self::Relay(projection) => &projection.claim,
        }
    }

    #[must_use]
    pub const fn target_window(&self) -> &AuthenticatedUnixTimeWindow {
        match self {
            Self::Work(projection) => &projection.target_window,
            Self::Relay(projection) => &projection.target_window,
        }
    }
}

/// Fail-closed outcome from the authoritative root-projection journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalProjectionRejection {
    RootNotLive,
    AlreadyConsumed,
    InvalidProofOrPolicy,
    Indeterminate,
}

/// Mandatory stateful hook for role-scoped root-capacity consumption.
///
/// A production implementation must, in one durable operation: compare the
/// complete claim with the live active root record at `observed_generation`,
/// verify the monotonic-clock conversion, work funding or relay consumer-
/// allocation finality, and role proof over `canonical`, and
/// consume `(installation_namespace, reservation_id)` exactly once across all
/// roles. Work authorization must reproduce only the bound assignment,
/// manifest, and budget. Relay authorization must additionally resolve the
/// complete bound offer against authoritative relay state and verify its owner/
/// link corresponds to the root claim, and resolve the consumer-allocation
/// commitment to typed bandwidth coverage for the exact lane/window/bps before
/// promoting finality. Work policy likewise maps the root owner to the bound
/// provider. An exact
/// retry of the same canonical projection must return success without consuming
/// twice; a different role or target for the same root key returns
/// `AlreadyConsumed`. Ambiguous persistence returns `Indeterminate` rather than
/// authorizing a retry.
pub trait PhysicalCapacityVerifier {
    /// Authenticates and durably consumes one exact role projection.
    ///
    /// # Errors
    ///
    /// Returns a fail-closed rejection for stale/consumed root state, invalid
    /// policy evidence, or an indeterminate durable outcome.
    fn verify_and_consume_projection(
        &mut self,
        projection: PhysicalProjection<'_>,
        canonical: &[u8],
        proof: &[u8],
    ) -> Result<(), PhysicalProjectionRejection>;
}

/// Fail-closed result from a reviewed projection policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalProjectionPolicyError {
    InvalidProofOrPolicy,
    Indeterminate,
}

/// Reviewed policy used by [`LedgerStorePhysicalVerifier`].
///
/// Implementations authenticate the role proof and clock conversion, resolve
/// work funding/provider ownership or relay funding/offer/link ownership, then
/// return a domain-separated cryptographic commitment to the complete
/// `canonical` projection. No permissive implementation is supplied.
pub trait ReviewedPhysicalProjectionPolicy {
    /// Authenticates the full canonical projection and derives its stable
    /// collision-resistant delegation commitment.
    ///
    /// # Errors
    ///
    /// Returns a fail-closed policy rejection or an indeterminate verification
    /// outcome; neither authorizes downstream effects.
    fn verify_and_commit_projection(
        &mut self,
        projection: PhysicalProjection<'_>,
        canonical: &[u8],
        proof: &[u8],
    ) -> Result<DelegationId, PhysicalProjectionPolicyError>;
}

/// Concrete live-root verifier that makes downstream projection a durable
/// `LedgerStore` delegation before returning authorization. Its installation
/// namespace is pinned at construction and is not selected by each caller.
pub struct LedgerStorePhysicalVerifier<'store, P> {
    store: &'store mut LedgerStore,
    installation_namespace: InstallationNamespace,
    policy: P,
}

impl<'store, P> LedgerStorePhysicalVerifier<'store, P> {
    #[must_use]
    pub const fn new(
        store: &'store mut LedgerStore,
        installation_namespace: InstallationNamespace,
        policy: P,
    ) -> Self {
        Self {
            store,
            installation_namespace,
            policy,
        }
    }

    #[must_use]
    pub const fn installation_namespace(&self) -> InstallationNamespace {
        self.installation_namespace
    }

    #[must_use]
    pub const fn policy(&self) -> &P {
        &self.policy
    }

    #[must_use]
    pub fn policy_mut(&mut self) -> &mut P {
        &mut self.policy
    }
}

impl<P: ReviewedPhysicalProjectionPolicy> PhysicalCapacityVerifier
    for LedgerStorePhysicalVerifier<'_, P>
{
    fn verify_and_consume_projection(
        &mut self,
        projection: PhysicalProjection<'_>,
        canonical: &[u8],
        proof: &[u8],
    ) -> Result<(), PhysicalProjectionRejection> {
        if projection.claim().installation_namespace != self.installation_namespace {
            return Err(PhysicalProjectionRejection::RootNotLive);
        }
        let snapshot = self
            .store
            .snapshot()
            .map_err(|error| map_ledger_projection_error(&error))?;
        let expected_claim = physical_reservation_claim(
            &snapshot,
            projection.claim().reservation_id,
            self.installation_namespace,
        )
        .map_err(|_| PhysicalProjectionRejection::RootNotLive)?;
        if &expected_claim != projection.claim() {
            return Err(PhysicalProjectionRejection::RootNotLive);
        }
        let commitment = self
            .policy
            .verify_and_commit_projection(projection, canonical, proof)
            .map_err(|error| match error {
                PhysicalProjectionPolicyError::InvalidProofOrPolicy => {
                    PhysicalProjectionRejection::InvalidProofOrPolicy
                }
                PhysicalProjectionPolicyError::Indeterminate => {
                    PhysicalProjectionRejection::Indeterminate
                }
            })?;
        self.store
            .delegate(
                projection.claim().reservation_id,
                snapshot.generation,
                commitment,
            )
            .map(|_| ())
            .map_err(|error| map_ledger_projection_error(&error))
    }
}

fn map_ledger_projection_error(error: &LedgerError) -> PhysicalProjectionRejection {
    match error {
        LedgerError::DelegationConflict(_) => PhysicalProjectionRejection::AlreadyConsumed,
        LedgerError::ReservationNotFound(_)
        | LedgerError::ReservationNotActive(_)
        | LedgerError::ReservationDelegated(_)
        | LedgerError::ReconciliationRequired
        | LedgerError::StaleGeneration { .. } => PhysicalProjectionRejection::RootNotLive,
        _ => PhysicalProjectionRejection::Indeterminate,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkPhysicalCapacityAuthorization {
    exact_projection: ExactWorkProjection,
    authorization: ProviderCapacityAuthorization,
}

/// Failure while applying a role-bound physical authorization to the work
/// coordinator.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WorkProjectionApplyError {
    #[error(transparent)]
    Work(#[from] WorkError),
}

impl WorkPhysicalCapacityAuthorization {
    /// Returns the immutable, verified projection for auditing and journaling.
    #[must_use]
    pub const fn exact_projection(&self) -> &ExactWorkProjection {
        &self.exact_projection
    }

    /// Applies only the exact assignment/manifest/budget consumed in the root
    /// projection. An exact retry reproduces the same semantic assignment.
    ///
    /// # Errors
    ///
    /// Rejects any target relabel before delegating to `WorkCoordinator`.
    pub fn assign<V: WorkAssignmentVerifier>(
        self,
        coordinator: &mut WorkCoordinator,
        verifier: &mut V,
    ) -> Result<(), WorkProjectionApplyError> {
        let context = self.exact_projection.context;
        coordinator
            .assign(
                context.assignment_id,
                context.manifest,
                context.funding,
                self.authorization,
                context.parties,
                context.admission_time,
                verifier,
            )
            .map_err(WorkProjectionApplyError::from)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayPhysicalCapacityAuthorization {
    exact_projection: ExactRelayProjection,
}

impl RelayPhysicalCapacityAuthorization {
    /// Returns the immutable, verified projection for auditing and journaling.
    #[must_use]
    pub const fn exact_projection(&self) -> &ExactRelayProjection {
        &self.exact_projection
    }

    /// Applies the exact request only if the relay pool's current immutable
    /// offer is identical to the offer consumed in the root projection.
    ///
    /// # Errors
    ///
    /// Returns relay admission errors, including fail-closed offer relabeling
    /// or funding/root-delegation proof mismatch.
    pub fn reserve<V: RelayReservationVerifier>(
        self,
        pool: &mut RelayPool,
        authenticated_at: &AuthenticatedRelayTime,
        admission_proof: &[u8],
        verifier: &V,
    ) -> Result<RelayReservation, RelayError> {
        let exact = self.exact_projection;
        if authenticated_at.point().unix_ms != exact.context.admission_time_ms
            || authenticated_at.point().authority_epoch
                != exact.context.admission_time_authority_epoch
        {
            return Err(RelayError::AuthenticatedTimeBindingMismatch);
        }
        let physical_reservation_id = RelayId::new(exact.projected_id.0)?;
        let request = RelayReservationRequest {
            reservation_id: exact.context.reservation_id,
            offer_id: exact.offer.offer_id,
            consumer_allocation_id: exact.context.consumer_allocation_id,
            physical_reservation_id,
            physical_capacity: PhysicalCapacityCommitment::InstallationLedgerCommitted,
            funding_finality: FundingFinality::AnchorFinal,
            consumer_allocation_commitment: exact.context.consumer_allocation_commitment,
            consumer_allocation_terminal_horizon_ms: exact
                .context
                .consumer_allocation_terminal_horizon_ms,
            lane: exact.context.lane,
            privacy: exact.context.privacy,
            starts_at_ms: exact.target_window.start_ms,
            ends_at_ms: exact.target_window.end_ms,
            reserved_bps: exact.reserved_bps,
        };
        pool.reserve_against_offer(
            request,
            &exact.offer,
            authenticated_at,
            admission_proof,
            verifier,
        )
    }
}

/// Extract and validate an active reservation from a trusted `LedgerStore`
/// snapshot. The returned canonical bytes are suitable for durable composite
/// intent digests, but are not sufficient authorization without the live hook.
///
/// # Errors
///
/// Rejects reconciliation-required snapshots, missing/inactive reservations,
/// and inconsistent or unbounded retained records.
pub fn physical_reservation_claim(
    snapshot: &LedgerSnapshot,
    reservation_id: ReservationId,
    namespace: InstallationNamespace,
) -> Result<PhysicalReservationClaim, CapacityBankError> {
    if snapshot.reconciliation_required {
        return Err(CapacityBankError::ResourceLedgerRequiresReconciliation);
    }
    let reservation = snapshot
        .reservations
        .get(&reservation_id)
        .ok_or(CapacityBankError::UnknownPhysicalReservation)?;
    validate_active_reservation(snapshot, reservation_id, reservation)?;
    let observed_generation = match reservation.status {
        ReservationStatus::Active => snapshot.generation,
        ReservationStatus::Delegated => reservation
            .delegation_claim_generation
            .ok_or(CapacityBankError::InvalidPhysicalReservation)?,
        ReservationStatus::Released => {
            return Err(CapacityBankError::PhysicalReservationNotActive);
        }
    };
    Ok(PhysicalReservationClaim {
        installation_namespace: namespace,
        reservation_id,
        idempotency_key: reservation.idempotency_key.clone(),
        owner: reservation.owner.clone(),
        class: reservation.class.clone(),
        window: reservation.window,
        resources: reservation.resources,
        created_generation: reservation.created_generation,
        observed_generation,
    })
}

/// Builds the exact work role object used by signers and journal verifiers.
///
/// # Errors
///
/// Rejects invalid root reservations and resource-role mismatches.
pub fn exact_work_projection_object(
    snapshot: &LedgerSnapshot,
    reservation_id: ReservationId,
    namespace: InstallationNamespace,
    context: WorkProjectionContext,
    target_window: AuthenticatedUnixTimeWindow,
) -> Result<ExactWorkProjection, CapacityBankError> {
    let claim = physical_reservation_claim(snapshot, reservation_id, namespace)?;
    let resource = work_resource(&claim)?;
    if context.funding_finality_evidence.is_empty()
        || context.funding_finality_evidence.len() > MAX_FINALITY_EVIDENCE_BYTES
    {
        return Err(CapacityBankError::InvalidWorkFundingFinalityEvidence);
    }
    validate_work_context(&context, &target_window, resource)?;
    Ok(ExactWorkProjection {
        claim,
        projected_id: projected_id(WORK_PHYSICAL_ID_DOMAIN, namespace, reservation_id),
        context,
        resource,
        target_window,
    })
}

/// Produces work-verification capacity by atomically consuming one live root
/// reservation for this exact target role.
///
/// # Errors
///
/// Rejects invalid reservations/proofs, stale or consumed root state,
/// incompatible resource classes, and target ID construction failures.
#[allow(clippy::too_many_arguments)]
pub fn project_work_capacity<V: PhysicalCapacityVerifier>(
    snapshot: &LedgerSnapshot,
    reservation_id: ReservationId,
    namespace: InstallationNamespace,
    context: WorkProjectionContext,
    target_window: AuthenticatedUnixTimeWindow,
    proof: &[u8],
    verifier: &mut V,
) -> Result<WorkPhysicalCapacityAuthorization, CapacityBankError> {
    let exact_projection =
        exact_work_projection_object(snapshot, reservation_id, namespace, context, target_window)?;
    verify_and_consume(
        PhysicalProjection::Work(&exact_projection),
        &exact_projection.canonical_bytes()?,
        proof,
        verifier,
    )?;
    let work_id = WorkId::new(exact_projection.projected_id.0)
        .map_err(|_| CapacityBankError::InvalidTargetIdentifier)?;
    let authorization = ProviderCapacityAuthorization {
        reservation_id: work_id,
        provider: exact_projection.context.parties.provider,
        resource: exact_projection.resource,
        compatibility: exact_projection.context.manifest.compatibility,
        window_start_ms: exact_projection.target_window.start_ms,
        window_end_ms: exact_projection.target_window.end_ms,
        ledger_generation: exact_projection.claim.observed_generation,
        finality: CapacityFinality::InstallationLedgerCommitted,
    };
    Ok(WorkPhysicalCapacityAuthorization {
        exact_projection,
        authorization,
    })
}

/// Builds the exact relay role object used by signers and journal verifiers.
///
/// # Errors
///
/// Rejects invalid/non-bandwidth roots, asymmetric links, and colliding relay
/// identifiers before any capacity is consumed.
pub fn exact_relay_projection_object(
    snapshot: &LedgerSnapshot,
    reservation_id: ReservationId,
    namespace: InstallationNamespace,
    offer: RelayOffer,
    context: RelayReservationContext,
    target_window: AuthenticatedUnixTimeWindow,
) -> Result<ExactRelayProjection, CapacityBankError> {
    let claim = physical_reservation_claim(snapshot, reservation_id, namespace)?;
    if claim.class != ReservationClass::Bandwidth {
        return Err(CapacityBankError::PhysicalClassMismatch);
    }
    let ingress = claim.resources.ingress.get();
    let egress = claim.resources.egress.get();
    if ingress == 0 || ingress != egress {
        return Err(CapacityBankError::InvalidRelayBandwidth);
    }
    let projected_id = projected_id(RELAY_PHYSICAL_ID_DOMAIN, namespace, reservation_id);
    let physical_reservation_id =
        RelayId::new(projected_id.0).map_err(|_| CapacityBankError::InvalidTargetIdentifier)?;
    validate_relay_context(&context, &offer, &target_window, physical_reservation_id)?;
    Ok(ExactRelayProjection {
        claim,
        projected_id,
        offer,
        context,
        target_window,
        reserved_bps: ingress,
    })
}

/// Produces relay capacity by atomically consuming one live root reservation
/// for the exact logical targets, lane, privacy policy, and converted window.
///
/// # Errors
///
/// Rejects invalid reservations/proofs, stale or consumed root state,
/// non-bandwidth classes, asymmetric links, and colliding target identifiers.
#[allow(clippy::too_many_arguments)]
pub fn project_relay_capacity<V: PhysicalCapacityVerifier>(
    snapshot: &LedgerSnapshot,
    reservation_id: ReservationId,
    namespace: InstallationNamespace,
    offer: RelayOffer,
    context: RelayReservationContext,
    target_window: AuthenticatedUnixTimeWindow,
    proof: &[u8],
    verifier: &mut V,
) -> Result<RelayPhysicalCapacityAuthorization, CapacityBankError> {
    let exact_projection = exact_relay_projection_object(
        snapshot,
        reservation_id,
        namespace,
        offer,
        context,
        target_window,
    )?;
    verify_and_consume(
        PhysicalProjection::Relay(&exact_projection),
        &exact_projection.canonical_bytes()?,
        proof,
        verifier,
    )?;
    Ok(RelayPhysicalCapacityAuthorization { exact_projection })
}

fn verify_and_consume<V: PhysicalCapacityVerifier>(
    projection: PhysicalProjection<'_>,
    canonical: &[u8],
    proof: &[u8],
    verifier: &mut V,
) -> Result<(), CapacityBankError> {
    if proof.is_empty() || proof.len() > MAX_PROOF_BYTES {
        return Err(CapacityBankError::InvalidPhysicalProof);
    }
    verifier
        .verify_and_consume_projection(projection, canonical, proof)
        .map_err(|rejection| match rejection {
            PhysicalProjectionRejection::RootNotLive => {
                CapacityBankError::PhysicalReservationNoLongerLive
            }
            PhysicalProjectionRejection::AlreadyConsumed => {
                CapacityBankError::PhysicalProjectionAlreadyConsumed
            }
            PhysicalProjectionRejection::InvalidProofOrPolicy => {
                CapacityBankError::PhysicalProofMismatch
            }
            PhysicalProjectionRejection::Indeterminate => {
                CapacityBankError::PhysicalProjectionIndeterminate
            }
        })
}

fn validate_relay_context(
    context: &RelayReservationContext,
    offer: &RelayOffer,
    target_window: &AuthenticatedUnixTimeWindow,
    physical_reservation_id: RelayId,
) -> Result<(), CapacityBankError> {
    if context.reservation_id == offer.offer_id
        || context.reservation_id == context.consumer_allocation_id
        || offer.offer_id == context.consumer_allocation_id
        || context.reservation_id == physical_reservation_id
        || offer.offer_id == physical_reservation_id
        || context.consumer_allocation_id == physical_reservation_id
    {
        return Err(CapacityBankError::RelayIdentifierCollision);
    }
    if context.consumer_allocation_finality_evidence.is_empty()
        || context.consumer_allocation_finality_evidence.len() > MAX_FINALITY_EVIDENCE_BYTES
    {
        return Err(CapacityBankError::InvalidRelayFundingFinalityEvidence);
    }
    if context.consumer_allocation_commitment == [0; 32] {
        return Err(CapacityBankError::InvalidRelayFundingAllocation);
    }
    if context.consumer_allocation_terminal_horizon_ms == 0
        || context.admission_time_authority_epoch == 0
        || target_window.end_ms >= context.consumer_allocation_terminal_horizon_ms
        || context.admission_time_ms >= context.consumer_allocation_terminal_horizon_ms
    {
        return Err(CapacityBankError::InvalidRelayFundingAllocation);
    }
    if offer.generation == 0
        || offer.advertised_bps == 0
        || offer.protected_headroom_bps >= offer.advertised_bps
        || target_window.end_ms >= offer.expires_at_ms
        || !offer.lanes.contains(&context.lane)
        || !privacy_requirement_accepts(context.privacy, offer.privacy)
        || context.admission_time_ms == 0
        || context.admission_time_ms > target_window.start_ms
        || context.admission_time_ms >= offer.expires_at_ms
    {
        return Err(CapacityBankError::InvalidRelayOfferProjection);
    }
    Ok(())
}

fn validate_work_context(
    context: &WorkProjectionContext,
    target_window: &AuthenticatedUnixTimeWindow,
    resource: ResourceKind,
) -> Result<(), CapacityBankError> {
    let manifest = &context.manifest;
    let funding = context.funding;
    let parties = context.parties;
    let policy = &manifest.verification;
    let fault_sum = policy
        .max_byzantine
        .checked_add(policy.max_unavailable)
        .ok_or(CapacityBankError::InvalidWorkProjectionContext)?;
    let live_verifiers = policy
        .roster
        .len()
        .checked_sub(fault_sum)
        .ok_or(CapacityBankError::InvalidWorkProjectionContext)?;
    let conflicts = [
        manifest.requester,
        parties.scheduler,
        parties.provider,
        parties.beneficiary,
    ];
    let eligible = policy
        .roster
        .iter()
        .filter(|member| !conflicts.contains(member))
        .count();
    if context.admission_time.unix_ms == 0
        || context.admission_time.authority_epoch == 0
        || context.admission_time.evidence.is_empty()
        || context.admission_time.evidence.len() > MAX_AUTHENTICATED_WORK_TIME_EVIDENCE_BYTES
        || context.admission_time.unix_ms < target_window.start_ms
        || context.admission_time.unix_ms >= target_window.end_ms
        || context.admission_time.unix_ms >= manifest.deadline_ms
        || context.admission_time.unix_ms >= funding.terminal_horizon_ms
        || !funding.anchor_final
        || manifest.resource != resource
        || funding.resource != resource
        || funding.requester != manifest.requester
        || funding.compatibility != manifest.compatibility
        || funding.max_units == 0
        || funding.max_units > manifest.issuance_ceiling
        || manifest.issuance_ceiling == 0
        || manifest.deadline_ms > funding.terminal_horizon_ms
        || manifest.deadline_ms > target_window.end_ms
        || manifest.max_copies == 0
        || manifest.input_commitment == [0; 32]
        || manifest.output_schema_commitment == [0; 32]
        || policy.roster.is_empty()
        || policy.roster.len() > MAX_ROLE_ROSTER_MEMBERS
        || policy.quorum == 0
        || policy.quorum <= policy.max_byzantine
        || policy.quorum > live_verifiers
        || eligible < policy.quorum
        || policy.comparator.is_empty()
        || policy.comparator.len() > 96
        || !policy
            .comparator
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
        || parties.provider == manifest.requester
        || parties.scheduler == parties.provider
        || parties.beneficiary == manifest.requester
    {
        return Err(CapacityBankError::InvalidWorkProjectionContext);
    }
    Ok(())
}

fn validate_active_reservation(
    snapshot: &LedgerSnapshot,
    indexed_id: ReservationId,
    reservation: &Reservation,
) -> Result<(), CapacityBankError> {
    if reservation.status == ReservationStatus::Released {
        return Err(CapacityBankError::PhysicalReservationNotActive);
    }
    if reservation.id != indexed_id
        || reservation.id.0 == 0
        || reservation.created_generation == 0
        || reservation.created_generation > snapshot.generation
        || reservation.terminal_generation.is_some()
        || (reservation.status == ReservationStatus::Active
            && (reservation.delegation_id.is_some()
                || reservation.delegation_claim_generation.is_some()))
        || (reservation.status == ReservationStatus::Delegated
            && (reservation.delegation_id.is_none()
                || reservation
                    .delegation_claim_generation
                    .is_none_or(|generation| {
                        generation < reservation.created_generation
                            || generation >= snapshot.generation
                    })))
        || reservation.idempotency_key.is_empty()
        || reservation.idempotency_key.len() > 512
        || reservation.owner.is_empty()
        || reservation.owner.len() > 512
        || reservation.window.start >= reservation.window.end
        || reservation.resources.is_zero()
    {
        return Err(CapacityBankError::InvalidPhysicalReservation);
    }
    Ok(())
}

fn work_resource(claim: &PhysicalReservationClaim) -> Result<ResourceKind, CapacityBankError> {
    match claim.class {
        ReservationClass::Storage | ReservationClass::StagingCheckpoint
            if claim.resources.storage.get() > 0 =>
        {
            Ok(ResourceKind::SharedStore)
        }
        // Bandwidth is relay-only until a composite projection journal can
        // consume the root reservation once across every downstream role.
        ReservationClass::CpuCompute
        | ReservationClass::Verification
        | ReservationClass::RepairAudit
        | ReservationClass::Media
            if claim.resources.cpu.get() > 0 =>
        {
            Ok(ResourceKind::Cpu)
        }
        ReservationClass::GpuCompute if claim.resources.gpu.get() > 0 => Ok(ResourceKind::Gpu),
        _ => Err(CapacityBankError::PhysicalClassMismatch),
    }
}

const fn projected_id(
    domain: u16,
    namespace: InstallationNamespace,
    reservation_id: ReservationId,
) -> ProjectedOpaqueId {
    ProjectedOpaqueId(
        (domain as u128) << 112 | (namespace.0 as u128) << 64 | reservation_id.0 as u128,
    )
}

fn reservation_class_tag(class: &ReservationClass) -> u8 {
    match class {
        ReservationClass::Storage => 1,
        ReservationClass::Bandwidth => 2,
        ReservationClass::RepairAudit => 3,
        ReservationClass::Media => 4,
        ReservationClass::CpuCompute => 5,
        ReservationClass::GpuCompute => 6,
        ReservationClass::Verification => 7,
        ReservationClass::StagingCheckpoint => 8,
        ReservationClass::HardCapacity => 9,
        ReservationClass::Recovered => 10,
    }
}

const fn work_resource_tag(resource: ResourceKind) -> u8 {
    match resource {
        ResourceKind::SharedStore => 1,
        ResourceKind::Bandwidth => 2,
        ResourceKind::Cpu => 3,
        ResourceKind::Gpu => 4,
    }
}

const fn relay_lane_tag(lane: RelayLane) -> u8 {
    match lane {
        RelayLane::Control => 1,
        RelayLane::Event => 2,
        RelayLane::UserBlob => 3,
    }
}

const fn privacy_requirement_tag(privacy: PrivacyRequirement) -> u8 {
    match privacy {
        PrivacyRequirement::Any => 1,
        PrivacyRequirement::HidePeerIp => 2,
        PrivacyRequirement::AnonymityOnly => 3,
    }
}

const fn privacy_class_tag(privacy: PrivacyClass) -> u8 {
    match privacy {
        PrivacyClass::DirectPeerIp => 1,
        PrivacyClass::RelayHidesPeers => 2,
        PrivacyClass::AnonymityOverlay => 3,
    }
}

const fn privacy_requirement_accepts(requirement: PrivacyRequirement, class: PrivacyClass) -> bool {
    match requirement {
        PrivacyRequirement::Any => true,
        PrivacyRequirement::HidePeerIp => !matches!(class, PrivacyClass::DirectPeerIp),
        PrivacyRequirement::AnonymityOnly => matches!(class, PrivacyClass::AnonymityOverlay),
    }
}

fn encode_relay_offer(encoder: &mut Encoder, offer: &RelayOffer) -> Result<(), CapacityBankError> {
    encoder.u128(offer.offer_id.get());
    encoder.fixed(offer.operator.as_bytes());
    encoder.fixed(offer.physical_link.as_bytes());
    encoder.fixed(offer.failure_domain.as_bytes());
    encoder.u64(offer.generation);
    encoder.u64(offer.advertised_bps);
    encoder.u64(offer.protected_headroom_bps);
    let lane_count =
        u32::try_from(offer.lanes.len()).map_err(|_| CapacityBankError::CanonicalValueTooLarge)?;
    encoder.u32(lane_count);
    for lane in &offer.lanes {
        encoder.u8(relay_lane_tag(*lane));
    }
    encoder.u8(privacy_class_tag(offer.privacy));
    encoder.u64(offer.expires_at_ms);
    Ok(())
}

fn encode_work_manifest(
    encoder: &mut Encoder,
    manifest: &WorkUnitManifest,
) -> Result<(), CapacityBankError> {
    encoder.u128(manifest.manifest_id.get());
    encoder.fixed(manifest.requester.as_bytes());
    encoder.string(manifest.runner.as_str())?;
    encoder.u8(work_resource_tag(manifest.resource));
    encoder.string(manifest.compatibility.as_str())?;
    encoder.u128(manifest.issuance_ceiling);
    encoder.u64(manifest.deadline_ms);
    encoder.u16(manifest.max_copies);
    encoder.fixed(&manifest.input_commitment);
    encoder.fixed(&manifest.output_schema_commitment);
    encoder.u8(data_policy_tag(manifest.data_policy));
    let roster_len = u32::try_from(manifest.verification.roster.len())
        .map_err(|_| CapacityBankError::CanonicalValueTooLarge)?;
    encoder.u32(roster_len);
    for member in &manifest.verification.roster {
        encoder.fixed(member.as_bytes());
    }
    encoder.u64(
        u64::try_from(manifest.verification.quorum)
            .map_err(|_| CapacityBankError::CanonicalValueTooLarge)?,
    );
    encoder.u64(
        u64::try_from(manifest.verification.max_byzantine)
            .map_err(|_| CapacityBankError::CanonicalValueTooLarge)?,
    );
    encoder.u64(
        u64::try_from(manifest.verification.max_unavailable)
            .map_err(|_| CapacityBankError::CanonicalValueTooLarge)?,
    );
    encoder.string(manifest.verification.comparator)?;
    Ok(())
}

fn encode_work_funding(
    encoder: &mut Encoder,
    funding: FundingAuthorization,
) -> Result<(), CapacityBankError> {
    encoder.u128(funding.budget_id.get());
    encoder.fixed(funding.requester.as_bytes());
    encoder.u8(work_resource_tag(funding.resource));
    encoder.string(funding.compatibility.as_str())?;
    encoder.u128(funding.max_units);
    encoder.u64(funding.terminal_horizon_ms);
    encoder.u8(u8::from(funding.anchor_final));
    Ok(())
}

fn encode_assignment_parties(encoder: &mut Encoder, parties: AssignmentParties) {
    encoder.fixed(parties.scheduler.as_bytes());
    encoder.fixed(parties.provider.as_bytes());
    encoder.fixed(parties.beneficiary.as_bytes());
}

const fn data_policy_tag(policy: DataPolicy) -> u8 {
    match policy {
        DataPolicy::PublicNonSensitive => 1,
        DataPolicy::CiphertextOnly => 2,
    }
}

fn encode_resource_vector(encoder: &mut Encoder, resources: ResourceVector) {
    encoder.u64(resources.storage.get());
    encoder.u64(resources.ingress.get());
    encoder.u64(resources.egress.get());
    encoder.u64(resources.packet_rate.get());
    encoder.u64(resources.cpu.get());
    encoder.u64(resources.gpu.get());
    encoder.u64(resources.ram.get());
    encoder.u64(resources.vram.get());
    encoder.u64(resources.iops.get());
    encoder.u64(resources.power.get());
    encoder.u64(resources.processes.get());
    encoder.u64(resources.connections.get());
    encoder.u64(resources.concurrency.get());
}
