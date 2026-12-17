use std::collections::BTreeMap;

use crate::ledger::InstallationResourceLedger;
use crate::model::{
    InstallationLimits, MAX_RETAINED_RESERVATIONS, Reservation, ReservationClass, ReservationId,
    ReservationStatus, TimeWindow,
};
use crate::quantity::{
    BandwidthBps, ConcurrencySlots, Connections, CpuMillicores, GpuMilliDevices, Iops, MilliWatts,
    PacketsPerSecond, Processes, RamBytes, ResourceVector, StorageBytes, VramBytes,
};
use crate::store::LedgerError;

const CODEC_VERSION: u16 = 3;
const MAX_STRING_BYTES: usize = 512;

pub(crate) fn encode(ledger: &InstallationResourceLedger) -> Result<Vec<u8>, LedgerError> {
    if ledger.reservations.len() > MAX_RETAINED_RESERVATIONS {
        return Err(LedgerError::SnapshotTooLarge);
    }
    let mut output = Vec::new();
    put_u16(&mut output, CODEC_VERSION);
    put_u64(&mut output, ledger.generation);
    put_u64(&mut output, ledger.next_reservation_id);
    put_vector(&mut output, ledger.limits.capacity);
    put_vector(&mut output, ledger.limits.protected_headroom);
    put_bool(&mut output, ledger.reconciliation_required);
    put_bool(&mut output, ledger.clean_shutdown);
    let count: u32 = ledger
        .reservations
        .len()
        .try_into()
        .map_err(|_| LedgerError::SnapshotTooLarge)?;
    put_u32(&mut output, count);
    for reservation in ledger.reservations.values() {
        put_u64(&mut output, reservation.id.0);
        put_string(&mut output, &reservation.idempotency_key)?;
        put_string(&mut output, &reservation.owner)?;
        put_u8(&mut output, encode_class(&reservation.class));
        put_u64(&mut output, reservation.window.start);
        put_u64(&mut output, reservation.window.end);
        put_vector(&mut output, reservation.resources);
        put_u8(
            &mut output,
            match reservation.status {
                ReservationStatus::Active => 0,
                ReservationStatus::Released => 1,
                ReservationStatus::Delegated => 2,
            },
        );
        put_bool(&mut output, reservation.delegation_id.is_some());
        if let Some(delegation_id) = reservation.delegation_id {
            output.extend_from_slice(delegation_id.as_bytes());
        }
        put_bool(
            &mut output,
            reservation.delegation_claim_generation.is_some(),
        );
        if let Some(generation) = reservation.delegation_claim_generation {
            put_u64(&mut output, generation);
        }
        put_u64(&mut output, reservation.created_generation);
        put_bool(&mut output, reservation.terminal_generation.is_some());
        if let Some(generation) = reservation.terminal_generation {
            put_u64(&mut output, generation);
        }
    }
    Ok(output)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<InstallationResourceLedger, LedgerError> {
    let mut decoder = Decoder { bytes, position: 0 };
    let version = decoder.u16()?;
    if !matches!(version, 2 | CODEC_VERSION) {
        return Err(LedgerError::UnsupportedSnapshotVersion(version));
    }
    let generation = decoder.u64()?;
    let next_reservation_id = decoder.u64()?;
    let capacity = decoder.vector()?;
    let protected_headroom = decoder.vector()?;
    let reconciliation_required = decoder.bool()?;
    let clean_shutdown = decoder.bool()?;
    let count = decoder.u32()? as usize;
    if count > MAX_RETAINED_RESERVATIONS {
        return Err(LedgerError::CorruptJournal(
            "reservation count exceeds decoder limit".into(),
        ));
    }

    let mut reservations = BTreeMap::new();
    for _ in 0..count {
        let id = ReservationId(decoder.u64()?);
        let idempotency_key = decoder.string()?;
        let owner = decoder.string()?;
        let class = decode_class(decoder.u8()?)?;
        let window = TimeWindow {
            start: decoder.u64()?,
            end: decoder.u64()?,
        };
        let resources = decoder.vector()?;
        let status = match decoder.u8()? {
            0 => ReservationStatus::Active,
            1 => ReservationStatus::Released,
            2 if version >= 3 => ReservationStatus::Delegated,
            value => {
                return Err(LedgerError::CorruptJournal(format!(
                    "invalid reservation status {value}"
                )));
            }
        };
        let delegation_id =
            if version >= 3 && decoder.bool()? {
                let bytes: [u8; 32] = decoder.take(32)?.try_into().expect("fixed length");
                Some(crate::model::DelegationId::new(bytes).ok_or_else(|| {
                    LedgerError::CorruptJournal("zero delegation commitment".into())
                })?)
            } else {
                None
            };
        let delegation_claim_generation = if version >= 3 && decoder.bool()? {
            Some(decoder.u64()?)
        } else {
            None
        };
        let created_generation = decoder.u64()?;
        let terminal_generation = if decoder.bool()? {
            Some(decoder.u64()?)
        } else {
            None
        };
        let reservation = Reservation {
            id,
            idempotency_key,
            owner,
            class,
            window,
            resources,
            status,
            delegation_id,
            delegation_claim_generation,
            created_generation,
            terminal_generation,
        };
        if reservations.insert(id, reservation).is_some() {
            return Err(LedgerError::CorruptJournal(
                "duplicate reservation ID".into(),
            ));
        }
    }
    if decoder.position != bytes.len() {
        return Err(LedgerError::CorruptJournal(
            "snapshot contains trailing bytes".into(),
        ));
    }

    let ledger = InstallationResourceLedger {
        generation,
        next_reservation_id,
        limits: InstallationLimits {
            capacity,
            protected_headroom,
        },
        reconciliation_required,
        clean_shutdown,
        reservations,
    };
    ledger.validate_loaded()?;
    Ok(ledger)
}

fn put_vector(output: &mut Vec<u8>, vector: ResourceVector) {
    for value in [
        vector.storage.0,
        vector.ingress.0,
        vector.egress.0,
        vector.packet_rate.0,
        vector.cpu.0,
        vector.gpu.0,
        vector.ram.0,
        vector.vram.0,
        vector.iops.0,
        vector.power.0,
        vector.processes.0,
        vector.connections.0,
        vector.concurrency.0,
    ] {
        put_u64(output, value);
    }
}

fn put_string(output: &mut Vec<u8>, value: &str) -> Result<(), LedgerError> {
    if value.len() > MAX_STRING_BYTES {
        return Err(LedgerError::SnapshotTooLarge);
    }
    let length: u16 = value
        .len()
        .try_into()
        .map_err(|_| LedgerError::SnapshotTooLarge)?;
    put_u16(output, length);
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn encode_class(class: &ReservationClass) -> u8 {
    match class {
        ReservationClass::Storage => 0,
        ReservationClass::Bandwidth => 1,
        ReservationClass::RepairAudit => 2,
        ReservationClass::Media => 3,
        ReservationClass::CpuCompute => 4,
        ReservationClass::GpuCompute => 5,
        ReservationClass::Verification => 6,
        ReservationClass::StagingCheckpoint => 7,
        ReservationClass::HardCapacity => 8,
        ReservationClass::Recovered => 9,
    }
}

fn decode_class(value: u8) -> Result<ReservationClass, LedgerError> {
    match value {
        0 => Ok(ReservationClass::Storage),
        1 => Ok(ReservationClass::Bandwidth),
        2 => Ok(ReservationClass::RepairAudit),
        3 => Ok(ReservationClass::Media),
        4 => Ok(ReservationClass::CpuCompute),
        5 => Ok(ReservationClass::GpuCompute),
        6 => Ok(ReservationClass::Verification),
        7 => Ok(ReservationClass::StagingCheckpoint),
        8 => Ok(ReservationClass::HardCapacity),
        9 => Ok(ReservationClass::Recovered),
        _ => Err(LedgerError::CorruptJournal(format!(
            "invalid reservation class {value}"
        ))),
    }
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

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Decoder<'_> {
    fn take(&mut self, length: usize) -> Result<&[u8], LedgerError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| LedgerError::CorruptJournal("decoder offset overflow".into()))?;
        if end > self.bytes.len() {
            return Err(LedgerError::CorruptJournal(
                "truncated snapshot payload".into(),
            ));
        }
        let result = &self.bytes[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, LedgerError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, LedgerError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(LedgerError::CorruptJournal(format!(
                "invalid boolean {value}"
            ))),
        }
    }

    fn u16(&mut self) -> Result<u16, LedgerError> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("fixed length");
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, LedgerError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("fixed length");
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, LedgerError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("fixed length");
        Ok(u64::from_le_bytes(bytes))
    }

    fn string(&mut self) -> Result<String, LedgerError> {
        let length = self.u16()? as usize;
        if length > MAX_STRING_BYTES {
            return Err(LedgerError::CorruptJournal(
                "string exceeds decoder limit".into(),
            ));
        }
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| LedgerError::CorruptJournal("invalid UTF-8 label".into()))
    }

    fn vector(&mut self) -> Result<ResourceVector, LedgerError> {
        Ok(ResourceVector {
            storage: StorageBytes(self.u64()?),
            ingress: BandwidthBps(self.u64()?),
            egress: BandwidthBps(self.u64()?),
            packet_rate: PacketsPerSecond(self.u64()?),
            cpu: CpuMillicores(self.u64()?),
            gpu: GpuMilliDevices(self.u64()?),
            ram: RamBytes(self.u64()?),
            vram: VramBytes(self.u64()?),
            iops: Iops(self.u64()?),
            power: MilliWatts(self.u64()?),
            processes: Processes(self.u64()?),
            connections: Connections(self.u64()?),
            concurrency: ConcurrencySlots(self.u64()?),
        })
    }
}
