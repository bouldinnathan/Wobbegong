//! Bounded native revocation exchange using independently wrapped path envelopes.

use super::{
    CarrierOperationId, DeviceId, EndpointError, EvidenceStorageKeys, ExpiryBucket, IdentityRoot,
    RecipientRoute, RepositoryContractModel, RouteDirection, SealedSubmission, StoreAnchor,
    WireProfileId, contact_revocation,
    device_bound_history::read_pinned_root_history,
    owned_contact::{
        ContactOperationResult, ContactOwner, PreparedContactOperation, PreparedRevocation,
        prepare_revocation,
    },
    owned_receive::open_wrapped_route,
    owned_revocation_outbox::{MAX_RETRY_ATTEMPTS, Outbox, RetrySelection},
    prepare_submission, random_nonzero,
};
use sha2::{Digest, Sha256};
use wobbegong_carrier_api::{MAX_WHOLE_WIRE_BYTES_V1, OpaqueRouteHandle};
use wobbegong_secure_wire::{DecodeLimits, decode_canonical_v1};
use zeroize::Zeroizing;

const CHUNK_BYTES: usize = 60 * 1024;
const HEADER_BYTES: usize = 8 + 4 + 1 + 32;
const EXPIRY_ROUND_MS: u64 = 30_000;
const EXPIRY_MS: u64 = 4 * EXPIRY_ROUND_MS;
/// Number of Standard-lane frames in one private revocation attempt.
pub const REVOCATION_PATH_NOTICE_FRAMES: usize = 3;
/// Maximum configured alternatives reachable within one notice's automatic attempt budget.
pub const MAX_REVOCATION_PATHS_PER_DEVICE: usize = MAX_RETRY_ATTEMPTS as usize;
/// Maximum locally configured paths accepted by one retry worker.
pub const MAX_REVOCATION_RETRY_PATHS: usize = 64;
const _: () = assert!(
    CHUNK_BYTES * REVOCATION_PATH_NOTICE_FRAMES
        >= contact_revocation::MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2
);

/// Already configured private route handles and the intended verified contact device.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContactRevocationPathV1 {
    contact: IdentityRoot,
    device: DeviceId,
    inbound: OpaqueRouteHandle,
    outbound: OpaqueRouteHandle,
}

impl ContactRevocationPathV1 {
    /// Sets exact local route scope. Native custody still checks the current contact pin.
    /// # Errors
    /// Refuses a zero device or identical route handles for the two directions.
    pub fn new(
        contact: IdentityRoot,
        device: DeviceId,
        inbound: OpaqueRouteHandle,
        outbound: OpaqueRouteHandle,
    ) -> Result<Self, EndpointError> {
        if device.to_bytes() == [0; 32] || inbound == outbound {
            return Err(EndpointError::InvalidRoute);
        }
        Ok(Self {
            contact,
            device,
            inbound,
            outbound,
        })
    }

    /// Exact contact and device associated with this locally configured path.
    #[must_use]
    pub const fn target(self) -> (IdentityRoot, DeviceId) {
        (self.contact, self.device)
    }
}

/// A typed operation performed inside one unlocked native profile.
#[derive(Clone, Copy)]
pub enum ContactRevocationPathRequestV1<'a> {
    /// Keep the exact notice in the outbox and make fresh envelopes for this attempt.
    Stage {
        /// Configured verified-contact route scope for this attempt.
        path: ContactRevocationPathV1,
        /// Local device already revoked in the authenticated history.
        lost: DeviceId,
        /// Current Unix time in milliseconds.
        now_ms: u64,
    },
    /// Reserve one due attempt for an existing notice reachable through this set.
    ScheduleRetry {
        /// Ordered, distinct alternatives for one or more verified contact devices.
        paths: &'a [ContactRevocationPathV1],
        /// Current Unix time in milliseconds.
        now_ms: u64,
    },
    /// Open a complete batch, apply the signed revocation, and prepare its encrypted receipt.
    Apply {
        /// The expected sender account and device and both route handles.
        path: ContactRevocationPathV1,
        /// Exact carrier submissions in order.
        frames: &'a [SealedSubmission],
        /// Current Unix time in milliseconds.
        now_ms: u64,
    },
    /// Verify the returned application receipt for the exact staged notice.
    Confirm {
        /// The same configured route scope as staging.
        path: ContactRevocationPathV1,
        /// Digest derived from the exact staged inner notice.
        notice_digest: [u8; 32],
        /// The returned canonical carrier submission.
        receipt: &'a SealedSubmission,
        /// Current Unix time in milliseconds.
        now_ms: u64,
    },
}

/// Bounded native revocation outputs published after any required commit.
pub enum ContactRevocationPathResultV1 {
    /// Notice survives restart. The returned envelopes are for this attempt only.
    Staged {
        /// Fresh sealed carrier submissions in order.
        frames: Vec<SealedSubmission>,
        /// Digest checked on the final application receipt.
        notice_digest: [u8; 32],
    },
    /// A retry reservation committed before any network operation.
    RetryReserved {
        /// Fresh sealed carrier submissions for this attempt.
        frames: Vec<SealedSubmission>,
        /// Digest of the unchanged pending notice.
        notice_digest: [u8; 32],
        /// Index of the selected path for this attempt.
        path_index: usize,
    },
    /// The configured paths have no eligible pending notice right now.
    RetryWaiting {
        /// Earliest due time among eligible pending notices, if any.
        next_due_ms: Option<u64>,
        /// Whether any notices remain pending for recipients with an eligible path.
        pending: bool,
        /// Whether the outbox also holds notices without an eligible path from this set.
        unroutable: bool,
    },
    /// The existing contact pin contains the revocation.
    Applied {
        /// True when this attempt committed a newer signed history.
        changed: bool,
        /// A sealed application receipt for the original device.
        receipt: SealedSubmission,
    },
    /// An invalid inbound attempt was refused before any commit or receipt.
    Refused,
    /// The selected device attested that it applied the exact notice.
    Confirmed,
}

impl ContactRevocationPathResultV1 {
    pub(super) fn backing(&self) -> usize {
        match self {
            Self::Staged { frames, .. } | Self::RetryReserved { frames, .. } => {
                64 + frames.capacity() * std::mem::size_of::<SealedSubmission>()
                    + frames
                        .iter()
                        .map(|frame| 64 + frame.ciphertext().len())
                        .sum::<usize>()
            }
            Self::Applied { receipt, .. } => 64 + receipt.ciphertext().len(),
            Self::Confirmed | Self::Refused | Self::RetryWaiting { .. } => 0,
        }
    }
}

#[derive(Clone, Copy)]
enum Packet {
    Notice,
    Receipt,
}

impl Packet {
    fn frame_count(self) -> usize {
        match self {
            Self::Notice => REVOCATION_PATH_NOTICE_FRAMES,
            Self::Receipt => 1,
        }
    }

    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Notice => b"WBGNRV01",
            Self::Receipt => b"WBGNRA01",
        }
    }

    fn accepts_length(self, length: usize) -> bool {
        match self {
            Self::Notice => {
                (1..=contact_revocation::MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2).contains(&length)
            }
            Self::Receipt => length == contact_revocation::CONTACT_REVOCATION_RECEIPT_BYTES_V1,
        }
    }
}

pub(super) fn prepare(
    repository: &RepositoryContractModel,
    anchor: StoreAnchor,
    request: ContactRevocationPathRequestV1<'_>,
    author: ContactOwner<'_>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedContactOperation, EndpointError> {
    let path = match request {
        ContactRevocationPathRequestV1::Stage { path, .. }
        | ContactRevocationPathRequestV1::Apply { path, .. }
        | ContactRevocationPathRequestV1::Confirm { path, .. } => path,
        ContactRevocationPathRequestV1::ScheduleRetry { paths, now_ms } => {
            return prepare_retry(repository, anchor, author.device, paths, now_ms, keys);
        }
    };
    let peer = read_pinned_root_history(repository, anchor, path.contact, keys)?;
    let peer_target = contact_revocation::Participant::new(&peer, path.device);
    let owner = contact_revocation::Participant::new(author.history, author.device);
    let outbox = Outbox::new(repository, anchor, author.device, keys)?;
    let (result, transaction) = match request {
        ContactRevocationPathRequestV1::Stage { lost, now_ms, .. } => {
            let (notice, transaction) = outbox.export(author.history, &peer, path.device, lost)?;
            let route = sending_route(path, peer_target, now_ms)?;
            let frames = wrap(Packet::Notice, &notice, &route)?;
            let notice_digest = Sha256::digest(&notice).into();
            (
                ContactRevocationPathResultV1::Staged {
                    frames,
                    notice_digest,
                },
                transaction,
            )
        }
        ContactRevocationPathRequestV1::ScheduleRetry { .. } => {
            return Err(EndpointError::InvalidRoute);
        }
        ContactRevocationPathRequestV1::Apply { frames, now_ms, .. } => {
            // A missing local route credential is a custody failure, not peer input.
            owner.route_key()?;
            // Invalid remote input has no transaction. Keep it as an owned,
            // content-free outcome so native custody can restore its original
            // roles before the lifecycle publishes the refusal. Local storage
            // and commit preparation still propagate through the hard fence.
            let opened = (|| {
                let notice = unwrap(Packet::Notice, frames, &author, path.inbound, now_ms)?;
                let opened = contact_revocation::open(&notice, owner, author.route_key)?;
                if opened.history.current_manifest().manifest().identity_root() != path.contact
                    || opened.reply_to != Some(path.device)
                {
                    return Err(EndpointError::AuthorizationRejected);
                }
                Ok((notice, opened))
            })();
            let (notice, opened) = match opened {
                Ok(opened) => opened,
                Err(error) if inbound_notice_refusal(error) => {
                    return Ok(refused());
                }
                Err(error) => return Err(error),
            };
            let mut pin = match prepare_revocation(
                repository,
                anchor,
                &opened.history,
                opened.lost,
                true,
                keys,
            ) {
                Ok(pin) => pin,
                Err(EndpointError::AuthorizationRollback) => return Ok(refused()),
                Err(error) => return Err(error),
            };
            let transaction = pin.take_transaction();
            let receipt = contact_revocation::seal_receipt(
                &notice,
                peer_target,
                owner,
                author.authorization,
            )?;
            let route = sending_route(path, peer_target, now_ms)?;
            let receipt = wrap(Packet::Receipt, &receipt, &route)?
                .pop()
                .ok_or(EndpointError::EnvelopeBounds)?;
            (
                ContactRevocationPathResultV1::Applied {
                    changed: transaction.is_some(),
                    receipt,
                },
                transaction,
            )
        }
        ContactRevocationPathRequestV1::Confirm {
            notice_digest,
            receipt,
            now_ms,
            ..
        } => {
            let receipt = unwrap(
                Packet::Receipt,
                std::slice::from_ref(receipt),
                &author,
                path.inbound,
                now_ms,
            )?;
            contact_revocation::verify_receipt(
                &receipt,
                notice_digest,
                owner,
                peer_target,
                author.route_key,
            )?;
            let transaction = outbox.confirm(path.contact, path.device, notice_digest)?;
            (ContactRevocationPathResultV1::Confirmed, transaction)
        }
    };
    Ok(PreparedRevocation::prepare(
        ContactOperationResult::PrivateRevocationPath(Box::new(result)),
        transaction,
    ))
}

fn inbound_notice_refusal(error: EndpointError) -> bool {
    matches!(
        error,
        EndpointError::AuthorizationRejected
            | EndpointError::AuthorizationRollback
            | EndpointError::EnvelopeBounds
            | EndpointError::InvalidExpiry
    )
}

fn refused() -> PreparedContactOperation {
    PreparedRevocation::prepare(
        ContactOperationResult::PrivateRevocationPath(Box::new(
            ContactRevocationPathResultV1::Refused,
        )),
        None,
    )
}

fn prepare_retry(
    repository: &RepositoryContractModel,
    anchor: StoreAnchor,
    local_device: DeviceId,
    paths: &[ContactRevocationPathV1],
    now_ms: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedContactOperation, EndpointError> {
    if paths.is_empty()
        || paths.len() > MAX_REVOCATION_RETRY_PATHS
        || paths.iter().enumerate().any(|(index, path)| {
            paths[..index].contains(path)
                || paths[..index]
                    .iter()
                    .filter(|prior| prior.target() == path.target())
                    .count()
                    >= MAX_REVOCATION_PATHS_PER_DEVICE
        })
    {
        return Err(EndpointError::InvalidRoute);
    }
    // Each contact history is opened at most once per device. Missing pins and
    // retired devices leave only their own notices parked.
    let mut checked = Vec::new();
    for path in paths {
        let target = path.target();
        if checked
            .iter()
            .any(|(checked_target, _)| *checked_target == target)
        {
            continue;
        }
        let prekey = match read_pinned_root_history(repository, anchor, path.contact, keys) {
            Ok(peer) => contact_revocation::Participant::new(&peer, path.device)
                .route_key()
                .ok(),
            Err(EndpointError::RecoveryUnavailable) => None,
            Err(error) => return Err(error),
        };
        checked.push((target, prekey));
    }
    let eligible: Vec<_> = checked
        .iter()
        .filter_map(|(target, prekey)| prekey.map(|_| *target))
        .collect();
    let outbox = Outbox::new(repository, anchor, local_device, keys)?;
    let (result, transaction) = match outbox.reserve_due(&eligible, now_ms)? {
        RetrySelection::Reserved {
            notice,
            target,
            previous_attempts,
            transaction,
        } => {
            let recipient = (target.contact, target.recipient);
            let prekey = checked
                .iter()
                .find(|(target, _)| target == &recipient)
                .and_then(|(_, key)| *key)
                .ok_or(EndpointError::InvalidRoute)?;
            let alternatives = || {
                paths
                    .iter()
                    .enumerate()
                    .filter(|(_, path)| path.target() == recipient)
            };
            let count = alternatives().count();
            if count == 0 {
                return Err(EndpointError::InvalidRoute);
            }
            let (path_index, path) = alternatives()
                .nth(usize::from(previous_attempts) % count)
                .ok_or(EndpointError::InvalidRoute)?;
            let route = sending_route_with_key(*path, prekey, now_ms)?;
            let frames = wrap(Packet::Notice, &notice, &route)?;
            (
                ContactRevocationPathResultV1::RetryReserved {
                    frames,
                    notice_digest: target.notice_digest,
                    path_index,
                },
                Some(transaction),
            )
        }
        RetrySelection::Waiting {
            next_due_ms,
            pending,
            unroutable,
        } => (
            ContactRevocationPathResultV1::RetryWaiting {
                next_due_ms,
                pending,
                unroutable,
            },
            None,
        ),
    };
    Ok(PreparedRevocation::prepare(
        ContactOperationResult::PrivateRevocationPath(Box::new(result)),
        transaction,
    ))
}

fn sending_route(
    path: ContactRevocationPathV1,
    target: contact_revocation::Participant<'_>,
    now_ms: u64,
) -> Result<RecipientRoute, EndpointError> {
    sending_route_with_key(path, target.route_key()?, now_ms)
}

fn sending_route_with_key(
    path: ContactRevocationPathV1,
    prekey: [u8; 32],
    now_ms: u64,
) -> Result<RecipientRoute, EndpointError> {
    let expiry = (now_ms / EXPIRY_ROUND_MS * EXPIRY_ROUND_MS)
        .checked_add(EXPIRY_MS)
        .ok_or(EndpointError::InvalidExpiry)?;
    route(path.device, prekey, path.outbound, expiry)
}

fn route(
    device: DeviceId,
    prekey: [u8; 32],
    handle: OpaqueRouteHandle,
    expiry: u64,
) -> Result<RecipientRoute, EndpointError> {
    RecipientRoute::from_parts(
        device,
        prekey,
        1,
        RouteDirection::Outbound,
        crate::OpaqueRouteHandle::from_bytes(handle.as_bytes()),
        crate::Lane::Standard,
        ExpiryBucket::new(expiry)?,
    )
}

fn wrap(
    kind: Packet,
    packet: &[u8],
    route: &RecipientRoute,
) -> Result<Vec<SealedSubmission>, EndpointError> {
    if !kind.accepts_length(packet.len()) {
        return Err(EndpointError::EnvelopeBounds);
    }
    let total = u32::try_from(packet.len()).map_err(|_| EndpointError::EnvelopeBounds)?;
    let digest = Sha256::digest(packet);
    let mut fragments = packet.chunks(CHUNK_BYTES);
    (0..kind.frame_count())
        .map(|index| {
            let chunk = fragments.next().unwrap_or_default();
            let mut inner = Zeroizing::new(Vec::with_capacity(HEADER_BYTES + chunk.len()));
            inner.extend_from_slice(kind.magic());
            inner.extend_from_slice(&total.to_be_bytes());
            inner.push(u8::try_from(index).map_err(|_| EndpointError::EnvelopeBounds)?);
            inner.extend_from_slice(&digest);
            inner.extend_from_slice(chunk);
            let operation = CarrierOperationId::from_opaque_bytes(random_nonzero::<32>()?)
                .map_err(|_| EndpointError::EntropyUnavailable)?;
            prepare_submission(operation, route, &inner)
        })
        .collect()
}

#[cfg(test)]
pub(super) fn wrap_notice_for_test(
    notice: &[u8],
    device: DeviceId,
    prekey: [u8; 32],
    handle: OpaqueRouteHandle,
    expiry_ms: u64,
) -> Result<Vec<SealedSubmission>, EndpointError> {
    wrap(
        Packet::Notice,
        notice,
        &route(device, prekey, handle, expiry_ms)?,
    )
}

fn unwrap(
    kind: Packet,
    frames: &[SealedSubmission],
    owner: &ContactOwner<'_>,
    inbound: OpaqueRouteHandle,
    now_ms: u64,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let rejected = EndpointError::AuthorizationRejected;
    if frames.len() != kind.frame_count() {
        return Err(EndpointError::EnvelopeBounds);
    }
    let first = frames.first().ok_or(rejected)?;
    let expiry = first.expiry().unix_ms_bucket();
    if expiry <= now_ms || expiry > now_ms.saturating_add(EXPIRY_MS + EXPIRY_ROUND_MS) {
        return Err(EndpointError::InvalidExpiry);
    }
    let local = contact_revocation::Participant::new(owner.history, owner.device);
    let route = route(owner.device, local.route_key()?, inbound, expiry)?;
    let mut packet = Zeroizing::new(Vec::new());
    let mut declared = None;
    for (index, frame) in frames.iter().enumerate() {
        if frame.opaque_route_handle() != inbound || frame.expiry() != first.expiry() {
            return Err(rejected);
        }
        let canonical = decode_canonical_v1(frame.ciphertext().as_bytes(), DecodeLimits::default())
            .map_err(|_| rejected)?;
        let envelope = canonical.envelope();
        if envelope.profile() != WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM {
            return Err(rejected);
        }
        let inner = open_wrapped_route(
            frame.durable_operation_id(),
            &route,
            envelope.exact_canonical_ciphertext_bytes(),
            owner.route_key,
        )?;
        let (header, chunk) = inner.split_at_checked(HEADER_BYTES).ok_or(rejected)?;
        if !header.starts_with(kind.magic()) || index != usize::from(header[12]) {
            return Err(rejected);
        }
        let length = u32::from_be_bytes(header[8..12].try_into().map_err(|_| rejected)?) as usize;
        let digest: [u8; 32] = header[13..].try_into().map_err(|_| rejected)?;
        if !kind.accepts_length(length)
            || chunk.len() != length.saturating_sub(index * CHUNK_BYTES).min(CHUNK_BYTES)
        {
            return Err(EndpointError::EnvelopeBounds);
        }
        if declared.is_none() {
            declared = Some((length, digest));
            packet.reserve_exact(length);
        }
        if declared != Some((length, digest)) {
            return Err(rejected);
        }
        packet.extend_from_slice(chunk);
    }
    let (length, digest) = declared.ok_or(rejected)?;
    if packet.len() != length || <[u8; 32]>::from(Sha256::digest(&packet)) != digest {
        return Err(rejected);
    }
    Ok(packet)
}

// Keep the prepared-output accounting beside the exact frame bounds.
pub(super) const WORKING_FRAME_BYTES: usize =
    (REVOCATION_PATH_NOTICE_FRAMES + 2) * MAX_WHOLE_WIRE_BYTES_V1;
