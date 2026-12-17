//! Private process-fixture records, NOT registered product wire formats.
//! Public bootstrap is supplied by the owned fixture's out-of-band courier.
//! Only the sealed carrier bytes in `Envelope` are actual messaging wire bytes.

use super::*;
use crate::integration_evidence::{
    MAX_CONTACT_INVITE_BYTES_V1, MAX_OLM_ONE_TIME_PREKEY_BYTES_V1,
    decode_canonical_contact_invite_v1, decode_canonical_olm_one_time_prekey_v1,
    encode_canonical_contact_invite_v1, encode_canonical_olm_one_time_prekey_v1,
    verify_olm_one_time_prekey_v1,
};
use wobbegong_carrier_api::{ExactCiphertext, Expiry};
use wobbegong_secure_identity::{
    ExpiringContactInviteV1, InviteDirectionV1, verify_expiring_contact_v1,
};
use wobbegong_secure_identity_wire::device_bound::{
    DeviceBoundDecodeLimits, MAX_IDENTITY_HISTORY_BYTES_V2, decode_canonical_identity_history_v2,
};

pub(super) const PUBLIC_MAGIC: &[u8; 8] = b"WBGPUB02";
pub(super) const SEALED_MAGIC: &[u8; 8] = b"WBGSEA01";
pub(super) const MAX_PUBLIC: usize = MAX_IDENTITY_HISTORY_BYTES_V2 + 1104;
pub(super) const MAX_SEALED: usize = wobbegong_secure_wire::HARD_MAX_ENVELOPE_BYTES + 44;

pub(super) struct PublicPeer {
    pub history: CanonicalIdentityHistoryV2,
    pub device: DeviceId,
    pub contact: VerifiedContact,
    pub invite: ExpiringContactInviteV1,
    pub bundle: OlmOneTimePrekeyBundleV1,
}

impl PublicPeer {
    pub fn route(&self, id: u16) -> RecipientRoute {
        checked(RecipientRoute::from_parts(
            self.device,
            self.history
                .current_manifest()
                .manifest()
                .device(self.device)
                .unwrap()
                .credential()
                .keys()
                .route_prekey_x25519(),
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes(incoming_route_bytes(id)),
            Lane::Standard,
            checked(ExpiryBucket::new(900)),
        ))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(PUBLIC_MAGIC);
        bytes.extend_from_slice(&self.contact.identity_root().to_bytes());
        bytes.extend_from_slice(&self.device.to_bytes());
        bytes.extend_from_slice(
            &checked(u32::try_from(self.history.as_bytes().len())).to_be_bytes(),
        );
        bytes.extend_from_slice(self.history.as_bytes());
        let invite = encode_canonical_contact_invite_v1(&self.invite);
        let bundle = checked(encode_canonical_olm_one_time_prekey_v1(&self.bundle));
        for object in [invite.as_bytes(), bundle.as_bytes()] {
            bytes.extend_from_slice(&checked(u16::try_from(object.len())).to_be_bytes());
            bytes.extend_from_slice(object);
        }
        assert!(bytes.len() <= MAX_PUBLIC);
        bytes
    }

    pub fn decode(bytes: &[u8], expected_root: [u8; 32]) -> Result<Self, ()> {
        if bytes.len() > MAX_PUBLIC {
            return Err(());
        }
        let mut reader = Reader::new(bytes);
        if &reader.array::<8>()? != PUBLIC_MAGIC || reader.array::<32>()? != expected_root {
            return Err(());
        }
        let root =
            wobbegong_secure_identity::IdentityRoot::from_bytes(expected_root).map_err(|_| ())?;
        let device = DeviceId::from_bytes(reader.array()?);
        let length = usize::try_from(u32::from_be_bytes(reader.array()?)).map_err(|_| ())?;
        if length > MAX_IDENTITY_HISTORY_BYTES_V2 {
            return Err(());
        }
        let history = decode_canonical_identity_history_v2(
            reader.take(length)?,
            DeviceBoundDecodeLimits::default(),
        )
        .map_err(|_| ())?;
        let invite_length = usize::from(u16::from_be_bytes(reader.array()?));
        if invite_length > MAX_CONTACT_INVITE_BYTES_V1 {
            return Err(());
        }
        let invite_bytes = reader.take(invite_length)?;
        let prekey_length = usize::from(u16::from_be_bytes(reader.array()?));
        if prekey_length > MAX_OLM_ONE_TIME_PREKEY_BYTES_V1 {
            return Err(());
        }
        let prekey_bytes = reader.take(prekey_length)?;
        reader.finish()?;
        let invite = decode_canonical_contact_invite_v1(invite_bytes, MAX_CONTACT_INVITE_BYTES_V1)
            .map_err(|_| ())?
            .to_invite();
        let bundle =
            decode_canonical_olm_one_time_prekey_v1(prekey_bytes, MAX_OLM_ONE_TIME_PREKEY_BYTES_V1)
                .map_err(|_| ())?
                .to_bundle();
        // The expected root is pinned by the PRIVATE owned-fixture courier.
        // This is not a user safety-code comparison or a public invite API.
        let contact = verify_expiring_contact_v1(
            root,
            root.safety_code(),
            &invite,
            InviteDirectionV1::Offer,
            500,
        )
        .map_err(|_| ())?;
        let manifest = history.current_manifest().manifest();
        let record = manifest.device(device).ok_or(())?;
        if manifest.identity_root() != root
            || manifest.generation() != 1
            || manifest.devices().count() != 1
            || record.is_revoked()
            || bundle.expiry().get() != 900
            || bundle.recipient_device() != device
        {
            return Err(());
        }
        verify_olm_one_time_prekey_v1(contact, &history, &bundle, checked(ExpiryBucket::new(500)))
            .map_err(|_| ())?;
        Ok(Self {
            history,
            device,
            contact,
            invite,
            bundle,
        })
    }
}

pub(super) struct Envelope {
    pub operation: DurableOperationId,
    pub bytes: Vec<u8>,
}

impl Envelope {
    pub fn from_submission(value: &SealedSubmission) -> Self {
        Self {
            operation: value.durable_operation_id(),
            bytes: value.ciphertext().as_bytes().to_vec(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SEALED_MAGIC);
        bytes.extend_from_slice(&self.operation.as_bytes());
        bytes.extend_from_slice(&checked(u32::try_from(self.bytes.len())).to_be_bytes());
        bytes.extend_from_slice(&self.bytes);
        assert!(bytes.len() <= MAX_SEALED);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() > MAX_SEALED {
            return Err(());
        }
        let mut reader = Reader::new(bytes);
        if &reader.array::<8>()? != SEALED_MAGIC {
            return Err(());
        }
        let operation = DurableOperationId::from_opaque_bytes(reader.array()?).map_err(|_| ())?;
        let length = usize::try_from(u32::from_be_bytes(reader.array()?)).map_err(|_| ())?;
        let wire = reader.take(length)?;
        ExactCiphertext::from_canonical_bytes(wire).map_err(|_| ())?;
        reader.finish()?;
        Ok(Self {
            operation,
            bytes: wire.to_vec(),
        })
    }

    pub fn submission(&self) -> SealedSubmission {
        let canonical = checked(decode_canonical_v1(
            &self.bytes,
            CarrierDecodeLimits::default(),
        ));
        checked(SealedSubmission::new(
            self.operation,
            checked(wobbegong_carrier_api::OpaqueRouteHandle::from_opaque_bytes(
                *canonical.envelope().opaque_route_handle(),
            )),
            wobbegong_carrier_api::Lane::Standard,
            checked(Expiry::from_unix_ms_bucket(
                canonical.envelope().expiry_bucket(),
            )),
            checked(ExactCiphertext::from_canonical_bytes(&self.bytes)),
        ))
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn take(&mut self, count: usize) -> Result<&'a [u8], ()> {
        let end = self.offset.checked_add(count).ok_or(())?;
        let bytes = self.bytes.get(self.offset..end).ok_or(())?;
        self.offset = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], ()> {
        self.take(N)?.try_into().map_err(|_| ())
    }
    fn finish(&self) -> Result<(), ()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(())
        }
    }
}

pub(super) fn read_record(root: &Path, name: &str, max: usize) -> Vec<u8> {
    assert!(
        Path::new(name).file_name() == Some(OsStr::new(name)),
        "peer fixture name refused"
    );
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(root.join(name)),
    );
    let meta = checked(file.metadata());
    let limit = checked(u64::try_from(max));
    assert!(
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == checked(fs::metadata(root)).uid()
            && meta.mode() & 0o7777 == 0o600
            && meta.len() > 0
            && meta.len() <= limit,
        "peer fixture record refused"
    );
    let mut bytes = Vec::new();
    checked(
        Read::by_ref(&mut file)
            .take(checked(limit.checked_add(1).ok_or(())))
            .read_to_end(&mut bytes),
    );
    assert!(
        bytes.len() == checked(usize::try_from(meta.len())) && bytes.len() <= max,
        "peer fixture record changed"
    );
    bytes
}

pub(super) fn write_record(root: &Path, name: &str, bytes: &[u8], max: usize) {
    assert!(
        Path::new(name).file_name() == Some(OsStr::new(name)),
        "peer fixture name refused"
    );
    assert!(
        !bytes.is_empty() && bytes.len() <= max,
        "peer fixture output bound"
    );
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name)),
    );
    checked(file.write_all(bytes));
    checked(file.sync_all());
}

#[path = "native_peer_fixture_record_tests.rs"]
mod tests;
