use std::collections::{BTreeMap, BTreeSet};

use crate::store::RelayStoreError;
use crate::{
    DeliveryVerification, FailureDomainId, FundingFinality, MAX_OBSERVER_ROSTER_MEMBERS,
    MAX_RELAY_OFFERS, MAX_RELAY_RESERVATIONS, MeasurementRecord, OfferRecord, OperatorId,
    PhysicalCapacityCommitment, PhysicalLinkId, PrivacyClass, PrivacyRequirement,
    QualificationPolicy, RelayDeliveryEvidence, RelayId, RelayLane, RelayOffer, RelayPool,
    RelayReservation, RelayReservationRequest, RelayReservationState, RelaySettlementReceipt,
    RelayTimePoint,
};

pub(crate) const SNAPSHOT_VERSION: u16 = 1;

pub(crate) struct PersistedRelayPool {
    pub(crate) generation: u64,
    pub(crate) pool: RelayPool,
}

pub(crate) fn encode(generation: u64, pool: &RelayPool) -> Result<Vec<u8>, RelayStoreError> {
    pool.validate_recovered()
        .map_err(RelayStoreError::CorruptJournal)?;
    let mut output = Vec::new();
    put_u16(&mut output, SNAPSHOT_VERSION);
    put_u64(&mut output, generation);
    encode_policy(&mut output, &pool.policy)?;
    put_time_point(&mut output, pool.authenticated_time_watermark());

    put_len_u32(&mut output, pool.offers.len())?;
    for record in pool.offers.values() {
        encode_offer(&mut output, &record.offer)?;
        put_time_point(&mut output, record.admitted_at);
        put_len_u32(&mut output, record.measurements.len())?;
        for measurement in record.measurements.values() {
            encode_measurement(&mut output, measurement);
        }
    }

    put_len_u32(&mut output, pool.physical_links.len())?;
    for (physical_link, offer_id) in &pool.physical_links {
        output.extend_from_slice(physical_link.as_bytes());
        put_relay_id(&mut output, *offer_id);
    }

    put_len_u32(&mut output, pool.reservations.len())?;
    for reservation in pool.reservations.values() {
        encode_reservation(&mut output, reservation)?;
    }

    put_len_u32(&mut output, pool.consumer_allocations.len())?;
    for allocation_id in &pool.consumer_allocations {
        put_relay_id(&mut output, *allocation_id);
    }
    put_len_u32(&mut output, pool.consumer_allocation_commitments.len())?;
    for commitment in &pool.consumer_allocation_commitments {
        output.extend_from_slice(commitment);
    }
    put_len_u32(&mut output, pool.physical_reservations.len())?;
    for reservation_id in &pool.physical_reservations {
        put_relay_id(&mut output, *reservation_id);
    }
    Ok(output)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<PersistedRelayPool, RelayStoreError> {
    let mut decoder = Decoder { bytes, position: 0 };
    let version = decoder.u16()?;
    if version != SNAPSHOT_VERSION {
        return Err(RelayStoreError::UnsupportedSnapshotVersion(version));
    }
    let generation = decoder.u64()?;
    let policy = decode_policy(&mut decoder)?;
    let watermark = decoder.time_point()?;
    let offers = decode_offers(&mut decoder, &policy)?;
    let physical_links = decode_physical_links(&mut decoder)?;
    let reservations = decode_reservations(&mut decoder, &policy)?;
    let (consumer_allocations, consumer_allocation_commitments, physical_reservations) =
        decode_replay_sets(&mut decoder)?;
    if decoder.position != bytes.len() {
        return Err(corrupt("snapshot contains trailing bytes"));
    }

    let pool = RelayPool {
        policy,
        latest_authenticated_time_ms: watermark.unix_ms,
        latest_time_authority_epoch: watermark.authority_epoch,
        offers,
        physical_links,
        reservations,
        consumer_allocations,
        consumer_allocation_commitments,
        physical_reservations,
    };
    pool.validate_recovered()
        .map_err(RelayStoreError::CorruptJournal)?;
    Ok(PersistedRelayPool { generation, pool })
}

fn decode_offers(
    decoder: &mut Decoder<'_>,
    policy: &QualificationPolicy,
) -> Result<BTreeMap<RelayId, OfferRecord>, RelayStoreError> {
    let offer_count = decoder.count(policy.maximum_offers.min(MAX_RELAY_OFFERS), "offer count")?;
    let mut offers = BTreeMap::new();
    for _ in 0..offer_count {
        let offer = decode_offer(decoder)?;
        let offer_id = offer.offer_id;
        let admitted_at = decoder.time_point()?;
        let measurement_count = decoder.count(
            policy
                .observer_roster
                .len()
                .min(MAX_OBSERVER_ROSTER_MEMBERS),
            "measurement count",
        )?;
        let mut measurements = BTreeMap::new();
        for _ in 0..measurement_count {
            let measurement_record = decode_measurement(decoder)?;
            if measurements
                .insert(measurement_record.measurement.observer, measurement_record)
                .is_some()
            {
                return Err(corrupt("duplicate observer measurement"));
            }
        }
        if offers
            .insert(
                offer_id,
                OfferRecord {
                    offer,
                    admitted_at,
                    measurements,
                },
            )
            .is_some()
        {
            return Err(corrupt("duplicate relay offer ID"));
        }
    }
    Ok(offers)
}

fn decode_physical_links(
    decoder: &mut Decoder<'_>,
) -> Result<BTreeMap<PhysicalLinkId, RelayId>, RelayStoreError> {
    let count = decoder.count(MAX_RELAY_OFFERS, "physical-link index count")?;
    let mut physical_links = BTreeMap::new();
    for _ in 0..count {
        let physical_link = decoder.physical_link_id()?;
        let offer_id = decoder.relay_id()?;
        if physical_links.insert(physical_link, offer_id).is_some() {
            return Err(corrupt("duplicate physical-link index key"));
        }
    }
    Ok(physical_links)
}

fn decode_reservations(
    decoder: &mut Decoder<'_>,
    policy: &QualificationPolicy,
) -> Result<BTreeMap<RelayId, RelayReservation>, RelayStoreError> {
    let count = decoder.count(
        policy.maximum_reservations.min(MAX_RELAY_RESERVATIONS),
        "reservation count",
    )?;
    let mut reservations = BTreeMap::new();
    for _ in 0..count {
        let reservation = decode_reservation(decoder)?;
        if reservations
            .insert(reservation.request.reservation_id, reservation)
            .is_some()
        {
            return Err(corrupt("duplicate relay reservation ID"));
        }
    }
    Ok(reservations)
}

type ReplaySets = (BTreeSet<RelayId>, BTreeSet<[u8; 32]>, BTreeSet<RelayId>);

fn decode_replay_sets(decoder: &mut Decoder<'_>) -> Result<ReplaySets, RelayStoreError> {
    let allocation_count = decoder.count(MAX_RELAY_RESERVATIONS, "consumer allocation count")?;
    let mut consumer_allocations = BTreeSet::new();
    for _ in 0..allocation_count {
        if !consumer_allocations.insert(decoder.relay_id()?) {
            return Err(corrupt("duplicate consumer allocation replay key"));
        }
    }
    let commitment_count = decoder.count(MAX_RELAY_RESERVATIONS, "consumer commitment count")?;
    let mut consumer_allocation_commitments = BTreeSet::new();
    for _ in 0..commitment_count {
        if !consumer_allocation_commitments.insert(decoder.array_32()?) {
            return Err(corrupt("duplicate consumer commitment replay key"));
        }
    }
    let physical_count = decoder.count(MAX_RELAY_RESERVATIONS, "physical reservation count")?;
    let mut physical_reservations = BTreeSet::new();
    for _ in 0..physical_count {
        if !physical_reservations.insert(decoder.relay_id()?) {
            return Err(corrupt("duplicate physical reservation replay key"));
        }
    }
    Ok((
        consumer_allocations,
        consumer_allocation_commitments,
        physical_reservations,
    ))
}

fn encode_policy(
    output: &mut Vec<u8>,
    policy: &QualificationPolicy,
) -> Result<(), RelayStoreError> {
    put_len_u32(output, policy.observer_roster.len())?;
    for observer in &policy.observer_roster {
        output.extend_from_slice(observer.as_bytes());
    }
    for value in [policy.quorum, policy.max_byzantine, policy.max_unavailable] {
        put_u32(
            output,
            value
                .try_into()
                .map_err(|_| RelayStoreError::SnapshotTooLarge)?,
        );
    }
    put_u32(output, policy.maximum_rtt_ms);
    put_u32(output, policy.maximum_loss_ppm);
    put_u64(output, policy.maximum_measurement_lifetime_ms);
    put_u64(output, policy.maximum_time_forward_jump_ms);
    for value in [policy.maximum_offers, policy.maximum_reservations] {
        put_u32(
            output,
            value
                .try_into()
                .map_err(|_| RelayStoreError::SnapshotTooLarge)?,
        );
    }
    Ok(())
}

fn decode_policy(decoder: &mut Decoder<'_>) -> Result<QualificationPolicy, RelayStoreError> {
    let observer_count = decoder.count(MAX_OBSERVER_ROSTER_MEMBERS, "observer roster count")?;
    let mut observer_roster = BTreeSet::new();
    for _ in 0..observer_count {
        if !observer_roster.insert(decoder.operator_id()?) {
            return Err(corrupt("duplicate observer roster member"));
        }
    }
    Ok(QualificationPolicy {
        observer_roster,
        quorum: decoder.u32()? as usize,
        max_byzantine: decoder.u32()? as usize,
        max_unavailable: decoder.u32()? as usize,
        maximum_rtt_ms: decoder.u32()?,
        maximum_loss_ppm: decoder.u32()?,
        maximum_measurement_lifetime_ms: decoder.u64()?,
        maximum_time_forward_jump_ms: decoder.u64()?,
        maximum_offers: decoder.u32()? as usize,
        maximum_reservations: decoder.u32()? as usize,
    })
}

fn encode_offer(output: &mut Vec<u8>, offer: &RelayOffer) -> Result<(), RelayStoreError> {
    put_relay_id(output, offer.offer_id);
    output.extend_from_slice(offer.operator.as_bytes());
    output.extend_from_slice(offer.physical_link.as_bytes());
    output.extend_from_slice(offer.failure_domain.as_bytes());
    put_u64(output, offer.generation);
    put_u64(output, offer.advertised_bps);
    put_u64(output, offer.protected_headroom_bps);
    let lane_count: u8 = offer
        .lanes
        .len()
        .try_into()
        .map_err(|_| RelayStoreError::SnapshotTooLarge)?;
    put_u8(output, lane_count);
    for lane in &offer.lanes {
        put_u8(output, encode_lane(*lane));
    }
    put_u8(output, encode_privacy_class(offer.privacy));
    put_u64(output, offer.expires_at_ms);
    Ok(())
}

fn decode_offer(decoder: &mut Decoder<'_>) -> Result<RelayOffer, RelayStoreError> {
    let offer_id = decoder.relay_id()?;
    let operator = decoder.operator_id()?;
    let physical_link = decoder.physical_link_id()?;
    let failure_domain = decoder.failure_domain_id()?;
    let generation = decoder.u64()?;
    let advertised_bps = decoder.u64()?;
    let protected_headroom_bps = decoder.u64()?;
    let lane_count = decoder.u8()? as usize;
    if lane_count > 3 {
        return Err(corrupt("relay lane count exceeds the enum bound"));
    }
    let mut lanes = BTreeSet::new();
    for _ in 0..lane_count {
        if !lanes.insert(decode_lane(decoder.u8()?)?) {
            return Err(corrupt("duplicate relay lane"));
        }
    }
    let privacy = decode_privacy_class(decoder.u8()?)?;
    let expires_at_ms = decoder.u64()?;
    Ok(RelayOffer {
        offer_id,
        operator,
        physical_link,
        failure_domain,
        generation,
        advertised_bps,
        protected_headroom_bps,
        lanes,
        privacy,
        expires_at_ms,
    })
}

fn encode_measurement(output: &mut Vec<u8>, record: &MeasurementRecord) {
    let measurement = record.measurement;
    output.extend_from_slice(measurement.observer.as_bytes());
    put_u64(output, measurement.offer_generation);
    put_u64(output, measurement.lower_bound_bps);
    put_u32(output, measurement.rtt_ms);
    put_u32(output, measurement.loss_ppm);
    put_u64(output, measurement.measured_at_ms);
    put_u64(output, measurement.valid_until_ms);
    put_time_point(output, record.authenticated_at);
}

fn decode_measurement(decoder: &mut Decoder<'_>) -> Result<MeasurementRecord, RelayStoreError> {
    Ok(MeasurementRecord {
        measurement: crate::RelayMeasurement {
            observer: decoder.operator_id()?,
            offer_generation: decoder.u64()?,
            lower_bound_bps: decoder.u64()?,
            rtt_ms: decoder.u32()?,
            loss_ppm: decoder.u32()?,
            measured_at_ms: decoder.u64()?,
            valid_until_ms: decoder.u64()?,
        },
        authenticated_at: decoder.time_point()?,
    })
}

fn encode_reservation(
    output: &mut Vec<u8>,
    reservation: &RelayReservation,
) -> Result<(), RelayStoreError> {
    encode_request(output, reservation.request);
    put_u64(output, reservation.qualified_capacity_bps);
    put_time_point(output, reservation.admitted_at);
    encode_offer(output, &reservation.qualified_offer)?;
    put_u8(output, encode_reservation_state(reservation.state));
    put_bool(output, reservation.settlement_receipt.is_some());
    if let Some(receipt) = &reservation.settlement_receipt {
        encode_receipt(output, receipt);
    }
    put_bool(output, reservation.no_delivery_closed_at.is_some());
    if let Some(closed_at) = reservation.no_delivery_closed_at {
        put_time_point(output, closed_at);
    }
    Ok(())
}

fn decode_reservation(decoder: &mut Decoder<'_>) -> Result<RelayReservation, RelayStoreError> {
    let request = decode_request(decoder)?;
    let qualified_capacity_bps = decoder.u64()?;
    let admitted_at = decoder.time_point()?;
    let qualified_offer = decode_offer(decoder)?;
    let state = decode_reservation_state(decoder.u8()?)?;
    let settlement_receipt = if decoder.bool()? {
        Some(decode_receipt(decoder)?)
    } else {
        None
    };
    let no_delivery_closed_at = if decoder.bool()? {
        Some(decoder.time_point()?)
    } else {
        None
    };
    Ok(RelayReservation {
        request,
        qualified_capacity_bps,
        admitted_at,
        qualified_offer,
        state,
        settlement_receipt,
        no_delivery_closed_at,
    })
}

fn encode_request(output: &mut Vec<u8>, request: RelayReservationRequest) {
    for id in [
        request.reservation_id,
        request.offer_id,
        request.consumer_allocation_id,
        request.physical_reservation_id,
    ] {
        put_relay_id(output, id);
    }
    put_u8(
        output,
        match request.physical_capacity {
            PhysicalCapacityCommitment::Proposed => 0,
            PhysicalCapacityCommitment::InstallationLedgerCommitted => 1,
        },
    );
    put_u8(
        output,
        match request.funding_finality {
            FundingFinality::Provisional => 0,
            FundingFinality::AnchorFinal => 1,
        },
    );
    output.extend_from_slice(&request.consumer_allocation_commitment);
    put_u64(output, request.consumer_allocation_terminal_horizon_ms);
    put_u8(output, encode_lane(request.lane));
    put_u8(output, encode_privacy_requirement(request.privacy));
    put_u64(output, request.starts_at_ms);
    put_u64(output, request.ends_at_ms);
    put_u64(output, request.reserved_bps);
}

fn decode_request(decoder: &mut Decoder<'_>) -> Result<RelayReservationRequest, RelayStoreError> {
    let reservation_id = decoder.relay_id()?;
    let offer_id = decoder.relay_id()?;
    let consumer_allocation_id = decoder.relay_id()?;
    let physical_reservation_id = decoder.relay_id()?;
    let physical_capacity = match decoder.u8()? {
        0 => PhysicalCapacityCommitment::Proposed,
        1 => PhysicalCapacityCommitment::InstallationLedgerCommitted,
        value => return Err(corrupt(format!("invalid physical-capacity state {value}"))),
    };
    let funding_finality = match decoder.u8()? {
        0 => FundingFinality::Provisional,
        1 => FundingFinality::AnchorFinal,
        value => return Err(corrupt(format!("invalid funding finality {value}"))),
    };
    Ok(RelayReservationRequest {
        reservation_id,
        offer_id,
        consumer_allocation_id,
        physical_reservation_id,
        physical_capacity,
        funding_finality,
        consumer_allocation_commitment: decoder.array_32()?,
        consumer_allocation_terminal_horizon_ms: decoder.u64()?,
        lane: decode_lane(decoder.u8()?)?,
        privacy: decode_privacy_requirement(decoder.u8()?)?,
        starts_at_ms: decoder.u64()?,
        ends_at_ms: decoder.u64()?,
        reserved_bps: decoder.u64()?,
    })
}

fn encode_receipt(output: &mut Vec<u8>, receipt: &RelaySettlementReceipt) {
    put_relay_id(output, receipt.reservation_id);
    put_relay_id(output, receipt.consumer_allocation_id);
    put_relay_id(output, receipt.offer_id);
    put_u64(output, receipt.offer_generation);
    output.extend_from_slice(receipt.offer_operator.as_bytes());
    output.extend_from_slice(receipt.physical_link.as_bytes());
    output.extend_from_slice(&receipt.consumer_allocation_commitment);
    put_u64(output, receipt.consumer_allocation_terminal_horizon_ms);
    encode_evidence(output, receipt.evidence);
    put_u64(output, receipt.settled_at_ms);
    put_u64(output, receipt.settlement_authority_epoch);
    put_u128(output, receipt.verified_bytes);
}

fn decode_receipt(decoder: &mut Decoder<'_>) -> Result<RelaySettlementReceipt, RelayStoreError> {
    Ok(RelaySettlementReceipt {
        reservation_id: decoder.relay_id()?,
        consumer_allocation_id: decoder.relay_id()?,
        offer_id: decoder.relay_id()?,
        offer_generation: decoder.u64()?,
        offer_operator: decoder.operator_id()?,
        physical_link: decoder.physical_link_id()?,
        consumer_allocation_commitment: decoder.array_32()?,
        consumer_allocation_terminal_horizon_ms: decoder.u64()?,
        evidence: decode_evidence(decoder)?,
        settled_at_ms: decoder.u64()?,
        settlement_authority_epoch: decoder.u64()?,
        verified_bytes: decoder.u128()?,
    })
}

fn encode_evidence(output: &mut Vec<u8>, evidence: RelayDeliveryEvidence) {
    put_relay_id(output, evidence.reservation_id);
    put_relay_id(output, evidence.consumer_allocation_id);
    put_u128(output, evidence.delivered_bytes);
    put_u64(output, evidence.interval_start_ms);
    put_u64(output, evidence.interval_end_ms);
    put_u64(output, evidence.delivered_duration_ms);
    put_u8(
        output,
        match evidence.verification {
            DeliveryVerification::PendingOrInconclusive => 0,
            DeliveryVerification::Accepted => 1,
            DeliveryVerification::Rejected => 2,
        },
    );
}

fn decode_evidence(decoder: &mut Decoder<'_>) -> Result<RelayDeliveryEvidence, RelayStoreError> {
    let reservation_id = decoder.relay_id()?;
    let consumer_allocation_id = decoder.relay_id()?;
    let delivered_bytes = decoder.u128()?;
    let interval_start_ms = decoder.u64()?;
    let interval_end_ms = decoder.u64()?;
    let delivered_duration_ms = decoder.u64()?;
    let verification = match decoder.u8()? {
        0 => DeliveryVerification::PendingOrInconclusive,
        1 => DeliveryVerification::Accepted,
        2 => DeliveryVerification::Rejected,
        value => return Err(corrupt(format!("invalid delivery verification {value}"))),
    };
    Ok(RelayDeliveryEvidence {
        reservation_id,
        consumer_allocation_id,
        delivered_bytes,
        interval_start_ms,
        interval_end_ms,
        delivered_duration_ms,
        verification,
    })
}

fn encode_lane(lane: RelayLane) -> u8 {
    match lane {
        RelayLane::Control => 1,
        RelayLane::Event => 2,
        RelayLane::UserBlob => 3,
    }
}

fn decode_lane(value: u8) -> Result<RelayLane, RelayStoreError> {
    match value {
        1 => Ok(RelayLane::Control),
        2 => Ok(RelayLane::Event),
        3 => Ok(RelayLane::UserBlob),
        _ => Err(corrupt(format!("invalid relay lane {value}"))),
    }
}

fn encode_privacy_class(privacy: PrivacyClass) -> u8 {
    match privacy {
        PrivacyClass::DirectPeerIp => 1,
        PrivacyClass::RelayHidesPeers => 2,
        PrivacyClass::AnonymityOverlay => 3,
    }
}

fn decode_privacy_class(value: u8) -> Result<PrivacyClass, RelayStoreError> {
    match value {
        1 => Ok(PrivacyClass::DirectPeerIp),
        2 => Ok(PrivacyClass::RelayHidesPeers),
        3 => Ok(PrivacyClass::AnonymityOverlay),
        _ => Err(corrupt(format!("invalid relay privacy class {value}"))),
    }
}

fn encode_privacy_requirement(privacy: PrivacyRequirement) -> u8 {
    match privacy {
        PrivacyRequirement::Any => 1,
        PrivacyRequirement::HidePeerIp => 2,
        PrivacyRequirement::AnonymityOnly => 3,
    }
}

fn decode_privacy_requirement(value: u8) -> Result<PrivacyRequirement, RelayStoreError> {
    match value {
        1 => Ok(PrivacyRequirement::Any),
        2 => Ok(PrivacyRequirement::HidePeerIp),
        3 => Ok(PrivacyRequirement::AnonymityOnly),
        _ => Err(corrupt(format!(
            "invalid relay privacy requirement {value}"
        ))),
    }
}

fn encode_reservation_state(state: RelayReservationState) -> u8 {
    match state {
        RelayReservationState::Active => 0,
        RelayReservationState::Settled => 1,
        RelayReservationState::Cancelled => 2,
        RelayReservationState::Expired => 3,
    }
}

fn decode_reservation_state(value: u8) -> Result<RelayReservationState, RelayStoreError> {
    match value {
        0 => Ok(RelayReservationState::Active),
        1 => Ok(RelayReservationState::Settled),
        2 => Ok(RelayReservationState::Cancelled),
        3 => Ok(RelayReservationState::Expired),
        _ => Err(corrupt(format!("invalid relay reservation state {value}"))),
    }
}

fn put_relay_id(output: &mut Vec<u8>, id: RelayId) {
    put_u128(output, id.get());
}

fn put_time_point(output: &mut Vec<u8>, point: RelayTimePoint) {
    put_u64(output, point.unix_ms);
    put_u64(output, point.authority_epoch);
}

fn put_len_u32(output: &mut Vec<u8>, length: usize) -> Result<(), RelayStoreError> {
    put_u32(
        output,
        length
            .try_into()
            .map_err(|_| RelayStoreError::SnapshotTooLarge)?,
    );
    Ok(())
}

fn put_bool(output: &mut Vec<u8>, value: bool) {
    put_u8(output, u8::from(value));
}

fn put_u8(output: &mut Vec<u8>, value: u8) {
    output.push(value);
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u128(output: &mut Vec<u8>, value: u128) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn corrupt(reason: impl Into<String>) -> RelayStoreError {
    RelayStoreError::CorruptJournal(reason.into())
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Decoder<'_> {
    fn take(&mut self, length: usize) -> Result<&[u8], RelayStoreError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| corrupt("snapshot offset overflow"))?;
        if end > self.bytes.len() {
            return Err(corrupt("truncated snapshot payload"));
        }
        let result = &self.bytes[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn count(&mut self, maximum: usize, label: &str) -> Result<usize, RelayStoreError> {
        let count = self.u32()? as usize;
        if count > maximum {
            return Err(corrupt(format!("{label} exceeds its decoder bound")));
        }
        Ok(count)
    }

    fn bool(&mut self) -> Result<bool, RelayStoreError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(corrupt(format!("invalid boolean value {value}"))),
        }
    }

    fn u8(&mut self) -> Result<u8, RelayStoreError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, RelayStoreError> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("fixed length");
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, RelayStoreError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("fixed length");
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, RelayStoreError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("fixed length");
        Ok(u64::from_le_bytes(bytes))
    }

    fn u128(&mut self) -> Result<u128, RelayStoreError> {
        let bytes: [u8; 16] = self.take(16)?.try_into().expect("fixed length");
        Ok(u128::from_le_bytes(bytes))
    }

    fn array_32(&mut self) -> Result<[u8; 32], RelayStoreError> {
        Ok(self.take(32)?.try_into().expect("fixed length"))
    }

    fn relay_id(&mut self) -> Result<RelayId, RelayStoreError> {
        RelayId::new(self.u128()?).map_err(|_| corrupt("zero relay identifier"))
    }

    fn operator_id(&mut self) -> Result<OperatorId, RelayStoreError> {
        OperatorId::from_digest(self.array_32()?)
            .map_err(|_| corrupt("zero relay operator identifier"))
    }

    fn physical_link_id(&mut self) -> Result<PhysicalLinkId, RelayStoreError> {
        PhysicalLinkId::from_digest(self.array_32()?)
            .map_err(|_| corrupt("zero physical-link identifier"))
    }

    fn failure_domain_id(&mut self) -> Result<FailureDomainId, RelayStoreError> {
        FailureDomainId::from_digest(self.array_32()?)
            .map_err(|_| corrupt("zero failure-domain identifier"))
    }

    fn time_point(&mut self) -> Result<RelayTimePoint, RelayStoreError> {
        Ok(RelayTimePoint {
            unix_ms: self.u64()?,
            authority_epoch: self.u64()?,
        })
    }
}
