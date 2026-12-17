//! Encrypted, device-scoped revocation notices and application receipts.

use super::{DeviceId, EndpointError, RouteAead, RouteKdf, RouteKem, route_bundle::OneDraw};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable, kem::Kem as KemTrait};
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::{DeviceManifest, TransitionAction, verify_device_authorization};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, MAX_IDENTITY_HISTORY_BYTES_V2, decode_canonical_identity_history_v2,
};
use zeroize::Zeroizing;

const KEY_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const DEVICE_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const OVERHEAD: usize = 8 + KEY_BYTES + TAG_BYTES;
const RECEIPT_STATEMENT: &[u8] = b"wobbegong/secure-v1/contact-revocation-applied/v1\0";

/// Complete encrypted notice ceiling, including every supported signed history.
pub const MAX_CONTACT_REVOCATION_NOTICE_BYTES_V1: usize =
    OVERHEAD + DEVICE_BYTES + MAX_IDENTITY_HISTORY_BYTES_V2;
/// Complete encrypted notice ceiling when the reply device is included.
pub const MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2: usize =
    MAX_CONTACT_REVOCATION_NOTICE_BYTES_V1 + DEVICE_BYTES;
/// Exact size of an encrypted revocation application receipt.
pub const CONTACT_REVOCATION_RECEIPT_BYTES_V1: usize = OVERHEAD + SIGNATURE_BYTES;

#[derive(Clone, Copy)]
struct PacketFormat {
    magic: &'static [u8; 8],
    info: &'static [u8],
}

const NOTICE_V1: PacketFormat = PacketFormat {
    magic: b"WBGREV01",
    info: b"wobbegong/secure-v1/contact-revocation/v1\0",
};
const NOTICE_V2: PacketFormat = PacketFormat {
    magic: b"WBGREV02",
    info: b"wobbegong/secure-v1/contact-revocation/v2\0",
};
const RECEIPT_V1: PacketFormat = PacketFormat {
    magic: b"WBGRAK01",
    info: b"wobbegong/secure-v1/contact-revocation-receipt/v1\0",
};

#[derive(Clone, Copy)]
pub(super) struct Participant<'a> {
    manifest: &'a DeviceManifest,
    device: DeviceId,
}

impl<'a> Participant<'a> {
    pub(super) fn new(history: &'a CanonicalIdentityHistoryV2, device: DeviceId) -> Self {
        Self {
            manifest: history.current_manifest().manifest(),
            device,
        }
    }

    pub(super) fn route_key(self) -> Result<[u8; KEY_BYTES], EndpointError> {
        self.manifest
            .device(self.device)
            .filter(|record| !record.is_revoked())
            .map(|record| record.credential().keys().route_prekey_x25519())
            .ok_or(EndpointError::AuthorizationRejected)
    }

    fn context(self, format: PacketFormat) -> Vec<u8> {
        [
            format.info,
            &self.manifest.identity_root().to_bytes(),
            &self.device.to_bytes(),
        ]
        .concat()
    }
}

pub(super) fn is_reply_capable(notice: &[u8]) -> bool {
    notice.starts_with(NOTICE_V2.magic)
        && notice.len() > OVERHEAD + 2 * DEVICE_BYTES
        && notice.len() <= MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2
}

fn has_revocation(history: &CanonicalIdentityHistoryV2, lost: DeviceId) -> bool {
    history
        .current_manifest()
        .manifest()
        .device(lost)
        .is_some_and(|record| record.is_revoked())
        && history
            .transitions()
            .iter()
            .any(|transition| transition.action() == &TransitionAction::Revoke(lost))
}

pub(super) fn seal(
    history: &CanonicalIdentityHistoryV2,
    lost: DeviceId,
    target: Participant<'_>,
    reply_to: Option<DeviceId>,
) -> Result<Vec<u8>, EndpointError> {
    if !has_revocation(history, lost) {
        return Err(EndpointError::AuthorizationRejected);
    }
    let format = if let Some(device) = reply_to {
        Participant::new(history, device).route_key()?;
        NOTICE_V2
    } else {
        NOTICE_V1
    };
    let mut plaintext = Zeroizing::new(Vec::with_capacity(
        (1 + usize::from(reply_to.is_some())) * DEVICE_BYTES + history.as_bytes().len(),
    ));
    plaintext.extend_from_slice(&lost.to_bytes());
    if let Some(device) = reply_to {
        plaintext.extend_from_slice(&device.to_bytes());
    }
    plaintext.extend_from_slice(history.as_bytes());
    seal_packet(format, target, &plaintext)
}

pub(super) struct OpenedNotice {
    pub(super) lost: DeviceId,
    pub(super) history: CanonicalIdentityHistoryV2,
    pub(super) reply_to: Option<DeviceId>,
}

pub(super) fn open(
    notice: &[u8],
    local: Participant<'_>,
    private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<OpenedNotice, EndpointError> {
    let rejected = EndpointError::AuthorizationRejected;
    let (format, prefix_bytes, max) = if notice.starts_with(NOTICE_V2.magic) {
        (
            NOTICE_V2,
            2 * DEVICE_BYTES,
            MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2,
        )
    } else {
        (
            NOTICE_V1,
            DEVICE_BYTES,
            MAX_CONTACT_REVOCATION_NOTICE_BYTES_V1,
        )
    };
    if notice.len() <= OVERHEAD + prefix_bytes || notice.len() > max {
        return Err(EndpointError::EnvelopeBounds);
    }
    let plaintext = open_packet(format, notice, local, private)?;
    let (devices, bytes) = plaintext.split_at(prefix_bytes);
    let (lost, reply_to) = devices.split_at(DEVICE_BYTES);
    let lost = DeviceId::from_bytes(lost.try_into().map_err(|_| rejected)?);
    let history =
        decode_canonical_identity_history_v2(bytes, Default::default()).map_err(|_| rejected)?;
    if !has_revocation(&history, lost) {
        return Err(rejected);
    }
    let reply_to = if reply_to.is_empty() {
        None
    } else {
        let device = DeviceId::from_bytes(reply_to.try_into().map_err(|_| rejected)?);
        Participant::new(&history, device).route_key()?;
        Some(device)
    };
    Ok(OpenedNotice {
        lost,
        history,
        reply_to,
    })
}

pub(super) fn seal_receipt(
    notice: &[u8],
    exporter: Participant<'_>,
    receiver: Participant<'_>,
    signing: &SigningKey,
) -> Result<Vec<u8>, EndpointError> {
    let statement = applied_statement(exporter, receiver, Sha256::digest(notice).into());
    let signature = signing.sign(&statement).to_bytes();
    seal_packet(RECEIPT_V1, exporter, &signature)
}

pub(super) fn verify_receipt(
    receipt: &[u8],
    notice_digest: [u8; 32],
    exporter: Participant<'_>,
    receiver: Participant<'_>,
    private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<(), EndpointError> {
    if receipt.len() != CONTACT_REVOCATION_RECEIPT_BYTES_V1 {
        return Err(EndpointError::EnvelopeBounds);
    }
    let plaintext = open_packet(RECEIPT_V1, receipt, exporter, private)?;
    let signature = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    verify_device_authorization(
        receiver.manifest,
        receiver.device,
        &applied_statement(exporter, receiver, notice_digest),
        signature,
    )
    .map_err(|_| EndpointError::AuthorizationRejected)?;
    Ok(())
}

fn applied_statement(
    exporter: Participant<'_>,
    receiver: Participant<'_>,
    notice_digest: [u8; 32],
) -> Vec<u8> {
    [
        RECEIPT_STATEMENT,
        &exporter.manifest.identity_root().to_bytes(),
        &exporter.device.to_bytes(),
        &receiver.manifest.identity_root().to_bytes(),
        &receiver.device.to_bytes(),
        &notice_digest,
    ]
    .concat()
}

fn seal_packet(
    format: PacketFormat,
    target: Participant<'_>,
    plaintext: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    let public = <RouteKem as KemTrait>::PublicKey::from_bytes(&target.route_key()?)
        .map_err(|_| EndpointError::InvalidRoute)?;
    let mut rng = OneDraw::from_system().map_err(|_| EndpointError::RouteWrapFailure)?;
    let (encapsulated, ciphertext) =
        hpke::single_shot_seal_with_rng::<RouteAead, RouteKdf, RouteKem>(
            &OpModeS::Base,
            &public,
            &target.context(format),
            plaintext,
            format.magic,
            &mut rng,
        )
        .map_err(|_| EndpointError::RouteWrapFailure)?;
    if !rng.consumed() {
        return Err(EndpointError::RouteWrapFailure);
    }
    let mut packet = Vec::with_capacity(format.magic.len() + KEY_BYTES + ciphertext.len());
    packet.extend_from_slice(format.magic);
    packet.extend_from_slice(&encapsulated.to_bytes());
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

fn open_packet(
    format: PacketFormat,
    packet: &[u8],
    local: Participant<'_>,
    private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let rejected = EndpointError::AuthorizationRejected;
    if packet.len() < OVERHEAD {
        return Err(EndpointError::EnvelopeBounds);
    }
    let payload = packet.strip_prefix(format.magic).ok_or(rejected)?;
    if RouteKem::sk_to_pk(private).to_bytes().as_slice() != local.route_key()? {
        return Err(rejected);
    }
    let (encapsulated, ciphertext) = payload.split_at(KEY_BYTES);
    let encapsulated =
        <RouteKem as KemTrait>::EncappedKey::from_bytes(encapsulated).map_err(|_| rejected)?;
    let mut receiver = hpke::setup_receiver::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        private,
        &encapsulated,
        &local.context(format),
    )
    .map_err(|_| rejected)?;
    let (ciphertext, tag) = ciphertext.split_at(ciphertext.len() - TAG_BYTES);
    let tag = hpke::aead::AeadTag::<RouteAead>::from_bytes(tag).map_err(|_| rejected)?;
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    receiver
        .open_inout_detached(plaintext.as_mut_slice().into(), format.magic, &tag)
        .map_err(|_| rejected)?;
    Ok(plaintext)
}
