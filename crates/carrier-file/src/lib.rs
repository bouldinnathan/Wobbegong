//! Bounded authenticated physical file bundles containing only sealed bytes.
//!
//! The bundle authentication key is transferred separately and used by the
//! endpoint-side codec only; it is never accepted by [`FileBundleAdapter`].
//! This crate never handles endpoint plaintext or content keys. Its in-memory
//! staging queues are not a production durable repository.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use wobbegong_carrier_api::{
    AckDeleteRequest, CancelOutcome, CancelSemantics, CarrierAcknowledgementLevel,
    CarrierAdapterV1, CarrierCapabilities, CarrierError, CarrierEvidence, CarrierHealth,
    CarrierOperation, CarrierReceipt, Directionality, DurableOperationId, ExactCiphertext, Expiry,
    FragmentSupport, Lane, LatencyClass, MAX_RECEIVE_BATCH_V1, MAX_WHOLE_WIRE_BYTES_V1,
    OpaqueReceiptId, OpaqueRouteHandle, Ordering, Reconciliation, Reliability, SealedSubmission,
    StoreForwardDurability,
};

type HmacSha256 = Hmac<Sha256>;

const MAGIC: [u8; 4] = *b"WBGF";
const VERSION: u16 = 1;
const AUTH_TAG_BYTES: usize = 32;
const HEADER_BYTES: usize = 8;
const FIXED_ENTRY_BYTES: usize = 32 + 32 + 1 + 8 + 4;

/// Maximum sealed submissions in one physical bundle.
pub const MAX_BUNDLE_ENTRIES: usize = 128;
/// Maximum encoded bundle bytes, including authentication tag.
pub const MAX_FILE_BUNDLE_BYTES: usize = HEADER_BYTES
    + MAX_BUNDLE_ENTRIES * (FIXED_ENTRY_BYTES + MAX_WHOLE_WIRE_BYTES_V1)
    + AUTH_TAG_BYTES;
/// Maximum operation ids retained for idempotent import in this contract adapter.
pub const MAX_TRACKED_IMPORTS: usize = 4_096;

/// Separately transferred high-entropy manifest authentication key.
pub struct BundleAuthenticationKey([u8; 32]);

impl BundleAuthenticationKey {
    /// Constructs a key, rejecting the all-zero sentinel.
    ///
    /// # Errors
    ///
    /// An all-zero key fails closed.
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Result<Self, FileCarrierError> {
        if bytes == [0; 32] {
            return Err(FileCarrierError::InvalidAuthenticationKey);
        }
        Ok(Self(bytes))
    }

    fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Debug for BundleAuthenticationKey {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BundleAuthenticationKey([REDACTED])")
    }
}

/// Authenticated immutable bytes suitable for writing to a physical file.
#[derive(Clone, Eq, PartialEq)]
pub struct SealedFileBundle(Vec<u8>);

impl SealedFileBundle {
    /// Borrows the complete authenticated file bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Copies externally read bytes after a coarse size check.
    ///
    /// Authentication and canonical decoding are performed by [`decode_bundle`].
    ///
    /// # Errors
    ///
    /// Empty or oversized files are rejected before authentication work.
    pub fn from_untrusted_bytes(bytes: &[u8]) -> Result<Self, FileCarrierError> {
        if bytes.is_empty() || bytes.len() > MAX_FILE_BUNDLE_BYTES {
            return Err(FileCarrierError::BundleSize);
        }
        Ok(Self(bytes.to_vec()))
    }
}

impl Debug for SealedFileBundle {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedFileBundle")
            .field("bytes", &"[REDACTED]")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Entries proven to come from one successfully authenticated canonical bundle.
///
/// Private fields prevent safe callers from manufacturing this adapter import
/// permit without running [`decode_bundle`]. This type contains sealed carrier
/// requests only, never plaintext or authentication keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedBundleEntries {
    submissions: Vec<SealedSubmission>,
}

impl AuthenticatedBundleEntries {
    /// Borrows authenticated, canonical-order sealed submissions.
    #[must_use]
    pub fn submissions(&self) -> &[SealedSubmission] {
        &self.submissions
    }
}

/// Encodes submissions in canonical operation-id order and authenticates all bytes.
///
/// # Errors
///
/// Empty/oversized input, duplicate operation ids, expired entries, or a MAC
/// initialization invariant fail closed.
pub fn encode_bundle(
    submissions: &[SealedSubmission],
    authentication_key: &BundleAuthenticationKey,
    now_ms: u64,
) -> Result<SealedFileBundle, FileCarrierError> {
    if submissions.is_empty() || submissions.len() > MAX_BUNDLE_ENTRIES {
        return Err(FileCarrierError::EntryCount);
    }
    let mut ordered: Vec<&SealedSubmission> = submissions.iter().collect();
    ordered.sort_by_key(|submission| submission.durable_operation_id());
    if ordered
        .windows(2)
        .any(|pair| pair[0].durable_operation_id() == pair[1].durable_operation_id())
    {
        return Err(FileCarrierError::DuplicateOperation);
    }
    if ordered
        .iter()
        .any(|submission| submission.expiry().is_expired_at(now_ms))
    {
        return Err(FileCarrierError::Expired);
    }

    let capacity = HEADER_BYTES
        + AUTH_TAG_BYTES
        + ordered
            .iter()
            .map(|submission| FIXED_ENTRY_BYTES + submission.ciphertext().len())
            .sum::<usize>();
    if capacity > MAX_FILE_BUNDLE_BYTES {
        return Err(FileCarrierError::BundleSize);
    }
    let count = u16::try_from(ordered.len()).map_err(|_| FileCarrierError::EntryCount)?;
    let mut encoded = Vec::with_capacity(capacity);
    encoded.extend_from_slice(&MAGIC);
    encoded.extend_from_slice(&VERSION.to_be_bytes());
    encoded.extend_from_slice(&count.to_be_bytes());
    for submission in ordered {
        encoded.extend_from_slice(&submission.durable_operation_id().as_bytes());
        encoded.extend_from_slice(&submission.opaque_route_handle().as_bytes());
        encoded.push(submission.lane() as u8);
        encoded.extend_from_slice(&submission.expiry().unix_ms_bucket().to_be_bytes());
        let ciphertext_len = u32::try_from(submission.ciphertext().len())
            .map_err(|_| FileCarrierError::BundleSize)?;
        encoded.extend_from_slice(&ciphertext_len.to_be_bytes());
        encoded.extend_from_slice(submission.ciphertext().as_bytes());
    }
    let mut mac = HmacSha256::new_from_slice(authentication_key.bytes())
        .map_err(|_| FileCarrierError::Authentication)?;
    mac.update(&encoded);
    encoded.extend_from_slice(&mac.finalize().into_bytes());
    Ok(SealedFileBundle(encoded))
}

/// Authenticates before parsing and strictly decodes one canonical bundle.
///
/// # Errors
///
/// Authentication, header, ordering, duplicate, bounds, expiry, unknown-lane,
/// and trailing-byte failures expose only bounded error codes.
pub fn decode_bundle(
    untrusted: &SealedFileBundle,
    authentication_key: &BundleAuthenticationKey,
    now_ms: u64,
) -> Result<AuthenticatedBundleEntries, FileCarrierError> {
    let bytes = untrusted.as_bytes();
    if bytes.len() < HEADER_BYTES + AUTH_TAG_BYTES || bytes.len() > MAX_FILE_BUNDLE_BYTES {
        return Err(FileCarrierError::BundleSize);
    }
    let (authenticated, tag) = bytes.split_at(bytes.len() - AUTH_TAG_BYTES);
    let mut mac = HmacSha256::new_from_slice(authentication_key.bytes())
        .map_err(|_| FileCarrierError::Authentication)?;
    mac.update(authenticated);
    mac.verify_slice(tag)
        .map_err(|_| FileCarrierError::Authentication)?;

    let mut cursor = Cursor::new(authenticated);
    if cursor.take_array::<4>()? != MAGIC || cursor.take_u16()? != VERSION {
        return Err(FileCarrierError::Malformed);
    }
    let count = usize::from(cursor.take_u16()?);
    if count == 0 || count > MAX_BUNDLE_ENTRIES {
        return Err(FileCarrierError::EntryCount);
    }
    let mut decoded = Vec::with_capacity(count);
    let mut previous_id = None;
    for _ in 0..count {
        let operation_id = DurableOperationId::from_opaque_bytes(cursor.take_array::<32>()?)
            .map_err(FileCarrierError::Carrier)?;
        if previous_id.is_some_and(|previous| previous >= operation_id) {
            return Err(FileCarrierError::NonCanonicalOrder);
        }
        previous_id = Some(operation_id);
        let route = OpaqueRouteHandle::from_opaque_bytes(cursor.take_array::<32>()?)
            .map_err(FileCarrierError::Carrier)?;
        let lane = match cursor.take_u8()? {
            0 => Lane::Standard,
            _ => return Err(FileCarrierError::Carrier(CarrierError::InvalidLane)),
        };
        let expiry =
            Expiry::from_unix_ms_bucket(cursor.take_u64()?).map_err(FileCarrierError::Carrier)?;
        if expiry.is_expired_at(now_ms) {
            return Err(FileCarrierError::Expired);
        }
        let ciphertext_len =
            usize::try_from(cursor.take_u32()?).map_err(|_| FileCarrierError::BundleSize)?;
        if ciphertext_len == 0 || ciphertext_len > MAX_WHOLE_WIRE_BYTES_V1 {
            return Err(FileCarrierError::BundleSize);
        }
        let ciphertext = ExactCiphertext::from_canonical_bytes(cursor.take(ciphertext_len)?)
            .map_err(FileCarrierError::Carrier)?;
        decoded.push(
            SealedSubmission::new(operation_id, route, lane, expiry, ciphertext)
                .map_err(FileCarrierError::Carrier)?,
        );
    }
    if !cursor.is_exhausted() {
        return Err(FileCarrierError::TrailingBytes);
    }
    Ok(AuthenticatedBundleEntries {
        submissions: decoded,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], FileCarrierError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(FileCarrierError::Malformed)?;
        let result = self
            .bytes
            .get(self.offset..end)
            .ok_or(FileCarrierError::Malformed)?;
        self.offset = end;
        Ok(result)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], FileCarrierError> {
        self.take(N)?
            .try_into()
            .map_err(|_| FileCarrierError::Malformed)
    }

    fn take_u8(&mut self) -> Result<u8, FileCarrierError> {
        Ok(self.take_array::<1>()?[0])
    }

    fn take_u16(&mut self) -> Result<u16, FileCarrierError> {
        Ok(u16::from_be_bytes(self.take_array::<2>()?))
    }

    fn take_u32(&mut self) -> Result<u32, FileCarrierError> {
        Ok(u32::from_be_bytes(self.take_array::<4>()?))
    }

    fn take_u64(&mut self) -> Result<u64, FileCarrierError> {
        Ok(u64::from_be_bytes(self.take_array::<8>()?))
    }

    const fn is_exhausted(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

/// Idempotency result for one authenticated import entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportDisposition {
    /// This exact operation was first observed.
    Imported,
    /// This exact operation and exact bytes were already observed.
    ExactDuplicate,
}

/// Bounded exact-byte import deduplication model.
#[derive(Default)]
pub struct ImportTracker {
    observed: BTreeMap<DurableOperationId, SealedSubmission>,
}

impl ImportTracker {
    /// Records one authenticated submission idempotently.
    ///
    /// # Errors
    ///
    /// Reusing an operation id with any changed field fails closed; new ids are
    /// rejected once the bounded tracker is full.
    pub fn observe(
        &mut self,
        submission: &SealedSubmission,
    ) -> Result<ImportDisposition, FileCarrierError> {
        if let Some(existing) = self.observed.get(&submission.durable_operation_id()) {
            return if existing == submission {
                Ok(ImportDisposition::ExactDuplicate)
            } else {
                Err(FileCarrierError::OperationCollision)
            };
        }
        if self.observed.len() >= MAX_TRACKED_IMPORTS {
            return Err(FileCarrierError::CapacityExceeded);
        }
        self.observed
            .insert(submission.durable_operation_id(), submission.clone());
        Ok(ImportDisposition::Imported)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutboundState {
    Accepted,
    Exported,
    HandedOff,
    Cancelled,
}

#[derive(Clone)]
struct OutboundRecord {
    submission: SealedSubmission,
    receipt_id: OpaqueReceiptId,
    state: OutboundState,
}

/// Contract file adapter with bounded volatile staging and explicit handoff.
///
/// Production callers must keep the authoritative outbox in the encrypted
/// repository. This staging object never reports endpoint durability.
pub struct FileBundleAdapter {
    capabilities: CarrierCapabilities,
    open: bool,
    outbound: BTreeMap<DurableOperationId, OutboundRecord>,
    inbound: BTreeMap<DurableOperationId, SealedSubmission>,
    import_tracker: ImportTracker,
}

impl FileBundleAdapter {
    /// Creates a closed file-bundle adapter.
    ///
    /// # Errors
    ///
    /// Fails only if the crate's static capability declaration is inconsistent.
    pub fn new() -> Result<Self, FileCarrierError> {
        let capabilities = CarrierCapabilities::new(
            BTreeSet::from([
                CarrierOperation::Probe,
                CarrierOperation::Open,
                CarrierOperation::Submit,
                CarrierOperation::Receive,
                CarrierOperation::QueryReconcile,
                CarrierOperation::Cancel,
                CarrierOperation::Health,
                CarrierOperation::Close,
            ]),
            BTreeSet::from([Lane::Standard]),
            Directionality::HalfDuplex,
            Ordering::PerRoute,
            Reliability::IdempotentSubmit,
            StoreForwardDurability::Physical,
            MAX_WHOLE_WIRE_BYTES_V1,
            FragmentSupport::None,
            LatencyClass::Physical,
            CarrierAcknowledgementLevel::Stored,
            CancelSemantics::BestEffortBeforeHandoff,
            true,
        )
        .map_err(FileCarrierError::Carrier)?;
        Ok(Self {
            capabilities,
            open: false,
            outbound: BTreeMap::new(),
            inbound: BTreeMap::new(),
            import_tracker: ImportTracker::default(),
        })
    }

    /// Returns bounded sealed candidates for endpoint-side authenticated encoding.
    ///
    /// # Errors
    ///
    /// Closed or empty/expired-only staging fails closed. No authentication key
    /// crosses into this adapter.
    pub fn export_candidates(
        &self,
        now_ms: u64,
    ) -> Result<Vec<SealedSubmission>, FileCarrierError> {
        if !self.open {
            return Err(FileCarrierError::Carrier(CarrierError::Closed));
        }
        let selected: Vec<SealedSubmission> = self
            .outbound
            .values()
            .filter(|record| {
                matches!(
                    record.state,
                    OutboundState::Accepted | OutboundState::Exported
                ) && !record.submission.expiry().is_expired_at(now_ms)
            })
            .take(MAX_BUNDLE_ENTRIES)
            .map(|record| record.submission.clone())
            .collect();
        if selected.is_empty() {
            return Err(FileCarrierError::EntryCount);
        }
        Ok(selected)
    }

    /// Reads an explicit canonical selection without changing handoff evidence.
    ///
    /// No file was written or delivered by this operation. The caller must
    /// compare the returned exact submissions with its authoritative outbox.
    /// # Errors
    /// Rejects closed, empty, oversized, unordered, missing, cancelled,
    /// handed-off or expired selections before returning any candidates.
    pub fn export_selected(
        &self,
        operation_ids: &[DurableOperationId],
        now_ms: u64,
    ) -> Result<Vec<SealedSubmission>, FileCarrierError> {
        if !self.open {
            return Err(FileCarrierError::Carrier(CarrierError::Closed));
        }
        if operation_ids.is_empty() || operation_ids.len() > MAX_BUNDLE_ENTRIES {
            return Err(FileCarrierError::EntryCount);
        }
        if operation_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(FileCarrierError::NonCanonicalOrder);
        }
        let mut selected = Vec::with_capacity(operation_ids.len());
        for id in operation_ids {
            let record = self
                .outbound
                .get(id)
                .ok_or(FileCarrierError::InvalidExport)?;
            if !matches!(
                record.state,
                OutboundState::Accepted | OutboundState::Exported
            ) {
                return Err(FileCarrierError::InvalidExport);
            }
            if record.submission.expiry().is_expired_at(now_ms) {
                return Err(FileCarrierError::Expired);
            }
            selected.push(record.submission.clone());
        }
        Ok(selected)
    }

    /// Stages explicitly UNTRUSTED sealed inbound candidates, never a bundle
    /// authentication permit. Intended for a keyless worker behind private IPC.
    /// Endpoint bundle authentication belongs outside that worker; endpoint
    /// message authentication is still required after receiving these bytes.
    /// # Errors
    /// Rejects closed, empty, over-bound, unordered/duplicate, expired or
    /// colliding batches atomically. Exact retries have no additional effect.
    pub fn stage_untrusted_inbound(
        &mut self,
        candidates: &[SealedSubmission],
        now_ms: u64,
    ) -> Result<Vec<ImportDisposition>, FileCarrierError> {
        if candidates.is_empty() || candidates.len() > MAX_BUNDLE_ENTRIES {
            return Err(FileCarrierError::EntryCount);
        }
        if candidates
            .windows(2)
            .any(|pair| pair[0].durable_operation_id() >= pair[1].durable_operation_id())
        {
            return Err(FileCarrierError::NonCanonicalOrder);
        }
        if candidates
            .iter()
            .any(|item| item.expiry().is_expired_at(now_ms))
        {
            return Err(FileCarrierError::Expired);
        }
        self.stage_inbound(candidates)
    }

    /// Reads exactly the selected untrusted inbound envelopes, without consuming
    /// them or granting message authentication, ACK or deletion authority. This
    /// avoids repeatedly returning only the ordinary receive queue's first batch.
    /// # Errors
    /// Requires an open adapter and one to 128 strictly ordered unique existing
    /// operations. Any absent or expired entry refuses the complete selection.
    pub fn receive_selected(
        &self,
        operation_ids: &[DurableOperationId],
        now_ms: u64,
    ) -> Result<Vec<SealedSubmission>, FileCarrierError> {
        if !self.open {
            return Err(FileCarrierError::Carrier(CarrierError::Closed));
        }
        if operation_ids.is_empty() || operation_ids.len() > MAX_BUNDLE_ENTRIES {
            return Err(FileCarrierError::EntryCount);
        }
        if operation_ids.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(FileCarrierError::NonCanonicalOrder);
        }
        let mut selected = Vec::with_capacity(operation_ids.len());
        for id in operation_ids {
            let submission = self
                .inbound
                .get(id)
                .ok_or(FileCarrierError::InvalidImportSelection)?;
            if submission.expiry().is_expired_at(now_ms) {
                return Err(FileCarrierError::Expired);
            }
            selected.push(submission.clone());
        }
        Ok(selected)
    }

    /// Marks operations after endpoint-side authenticated encoding succeeded.
    ///
    /// # Errors
    ///
    /// Empty, duplicate, unknown, or non-accepted operations fail atomically.
    pub fn mark_exported(
        &mut self,
        operation_ids: &[DurableOperationId],
    ) -> Result<(), FileCarrierError> {
        let unique: BTreeSet<_> = operation_ids.iter().copied().collect();
        if unique.len() != operation_ids.len()
            || operation_ids.is_empty()
            || operation_ids.iter().any(|operation_id| {
                self.outbound.get(operation_id).map(|record| record.state)
                    != Some(OutboundState::Accepted)
            })
        {
            return Err(FileCarrierError::InvalidExport);
        }
        for operation_id in operation_ids {
            self.outbound
                .get_mut(operation_id)
                .ok_or(FileCarrierError::InvariantViolation)?
                .state = OutboundState::Exported;
        }
        Ok(())
    }

    /// Marks exported operations after the file leaves endpoint control.
    ///
    /// # Errors
    ///
    /// Unknown or non-exported operations fail closed atomically.
    pub fn mark_handed_off(
        &mut self,
        operation_ids: &[DurableOperationId],
    ) -> Result<(), FileCarrierError> {
        if operation_ids.is_empty()
            || operation_ids.iter().any(|operation_id| {
                self.outbound.get(operation_id).map(|record| record.state)
                    != Some(OutboundState::Exported)
            })
        {
            return Err(FileCarrierError::InvalidHandoff);
        }
        for operation_id in operation_ids {
            self.outbound
                .get_mut(operation_id)
                .ok_or(FileCarrierError::InvariantViolation)?
                .state = OutboundState::HandedOff;
        }
        Ok(())
    }

    /// Idempotently stages a bundle already authenticated by the endpoint codec.
    ///
    /// # Errors
    ///
    /// Any collision or capacity failure rejects the whole decoded list before
    /// new receive projections are added.
    pub fn import_authenticated_bundle(
        &mut self,
        authenticated: &AuthenticatedBundleEntries,
    ) -> Result<Vec<ImportDisposition>, FileCarrierError> {
        self.stage_inbound(authenticated.submissions())
    }

    fn stage_inbound(
        &mut self,
        decoded: &[SealedSubmission],
    ) -> Result<Vec<ImportDisposition>, FileCarrierError> {
        if !self.open {
            return Err(FileCarrierError::Carrier(CarrierError::Closed));
        }
        // Validate on a clone so a late collision cannot partially change state.
        let mut staged_tracker = ImportTracker {
            observed: self.import_tracker.observed.clone(),
        };
        let mut dispositions = Vec::with_capacity(decoded.len());
        for submission in decoded {
            dispositions.push(staged_tracker.observe(submission)?);
        }
        self.import_tracker = staged_tracker;
        for (submission, disposition) in decoded.iter().cloned().zip(&dispositions) {
            if *disposition == ImportDisposition::Imported {
                self.inbound
                    .insert(submission.durable_operation_id(), submission);
            }
        }
        Ok(dispositions)
    }

    fn receipt_for(record: &OutboundRecord) -> CarrierReceipt {
        let evidence = match record.state {
            OutboundState::Accepted | OutboundState::Cancelled => CarrierEvidence::Accepted,
            OutboundState::Exported => CarrierEvidence::Stored,
            OutboundState::HandedOff => CarrierEvidence::Irreversible,
        };
        CarrierReceipt::new(
            record.submission.durable_operation_id(),
            record.receipt_id,
            evidence,
        )
    }
}

impl CarrierAdapterV1 for FileBundleAdapter {
    fn capabilities(&self) -> &CarrierCapabilities {
        &self.capabilities
    }

    fn probe(&self, _route: OpaqueRouteHandle, _now_ms: u64) -> Result<bool, CarrierError> {
        if !self.open {
            return Err(CarrierError::Closed);
        }
        Ok(true)
    }

    fn open(&mut self) -> Result<(), CarrierError> {
        self.open = true;
        Ok(())
    }

    fn submit(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> Result<CarrierReceipt, CarrierError> {
        if !self.open {
            return Err(CarrierError::Closed);
        }
        self.capabilities.validate_submission(submission, now_ms)?;
        if let Some(existing) = self.outbound.get(&submission.durable_operation_id()) {
            if existing.submission != *submission {
                return Err(CarrierError::OperationCollision);
            }
            return match existing.state {
                OutboundState::Cancelled => Err(CarrierError::OperationCollision),
                _ => Ok(Self::receipt_for(existing)),
            };
        }
        if self.outbound.len() >= MAX_TRACKED_IMPORTS {
            return Err(CarrierError::CapacityExceeded);
        }
        // A receipt is an opaque correlator, not an independent trust claim.
        let receipt_id =
            OpaqueReceiptId::from_opaque_bytes(submission.durable_operation_id().as_bytes())?;
        let record = OutboundRecord {
            submission: submission.clone(),
            receipt_id,
            state: OutboundState::Accepted,
        };
        let receipt = Self::receipt_for(&record);
        self.outbound
            .insert(submission.durable_operation_id(), record);
        Ok(receipt)
    }

    fn receive(
        &mut self,
        max_items: usize,
        now_ms: u64,
    ) -> Result<Vec<SealedSubmission>, CarrierError> {
        if !self.open {
            return Err(CarrierError::Closed);
        }
        if max_items == 0 || max_items > MAX_RECEIVE_BATCH_V1 {
            return Err(CarrierError::LimitExceeded);
        }
        Ok(self
            .inbound
            .values()
            .filter(|submission| !submission.expiry().is_expired_at(now_ms))
            .take(max_items)
            .cloned()
            .collect())
    }

    fn query_reconcile(
        &mut self,
        operation_id: DurableOperationId,
        now_ms: u64,
    ) -> Result<Reconciliation, CarrierError> {
        if !self.open {
            return Err(CarrierError::Closed);
        }
        let Some(record) = self.outbound.get(&operation_id) else {
            return Ok(Reconciliation::Unknown);
        };
        if record.submission.expiry().is_expired_at(now_ms)
            && record.state != OutboundState::HandedOff
        {
            return Ok(Reconciliation::Expired);
        }
        Ok(match record.state {
            OutboundState::Accepted => Reconciliation::Accepted(Self::receipt_for(record)),
            OutboundState::Exported => Reconciliation::Stored(Self::receipt_for(record)),
            OutboundState::HandedOff => Reconciliation::Irreversible(Self::receipt_for(record)),
            OutboundState::Cancelled => Reconciliation::Cancelled,
        })
    }

    fn ack_delete(&mut self, _request: AckDeleteRequest) -> Result<bool, CarrierError> {
        Err(CarrierError::UnsupportedOperation)
    }

    fn cancel(&mut self, operation_id: DurableOperationId) -> Result<CancelOutcome, CarrierError> {
        if !self.open {
            return Err(CarrierError::Closed);
        }
        let Some(record) = self.outbound.get_mut(&operation_id) else {
            return Ok(CancelOutcome::Unknown);
        };
        Ok(match record.state {
            OutboundState::Accepted | OutboundState::Exported => {
                record.state = OutboundState::Cancelled;
                CancelOutcome::Cancelled
            }
            OutboundState::Cancelled => CancelOutcome::AlreadyCancelled,
            OutboundState::HandedOff => CancelOutcome::TooLateIrreversible,
        })
    }

    fn health(&self) -> CarrierHealth {
        if self.open {
            CarrierHealth::Ready
        } else {
            CarrierHealth::Closed
        }
    }

    fn close(&mut self) -> Result<(), CarrierError> {
        self.open = false;
        Ok(())
    }
}

/// Stable file-carrier error codes with no paths or content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileCarrierError {
    /// Authentication key was the reserved all-zero value.
    InvalidAuthenticationKey,
    /// Bundle size is outside the hard bound.
    BundleSize,
    /// Entry count is outside the hard bound.
    EntryCount,
    /// HMAC authentication failed.
    Authentication,
    /// Input is malformed.
    Malformed,
    /// Entries were not in canonical operation-id order.
    NonCanonicalOrder,
    /// Input has authenticated trailing bytes.
    TrailingBytes,
    /// An operation id occurred twice.
    DuplicateOperation,
    /// An entry is expired.
    Expired,
    /// An operation id was reused with different exact data.
    OperationCollision,
    /// Import tracking reached its fixed bound.
    CapacityExceeded,
    /// Handoff request was empty, unknown, or not exported.
    InvalidHandoff,
    /// Export confirmation was empty, duplicate, unknown, or out of order.
    InvalidExport,
    /// An exact inbound selection requested an operation that was not staged.
    InvalidImportSelection,
    /// A local state invariant failed closed.
    InvariantViolation,
    /// Bounded underlying carrier error.
    Carrier(CarrierError),
}

impl FileCarrierError {
    /// Stable non-sensitive diagnostic code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidAuthenticationKey => "carrier_file.invalid_authentication_key",
            Self::BundleSize => "carrier_file.bundle_size",
            Self::EntryCount => "carrier_file.entry_count",
            Self::Authentication => "carrier_file.authentication",
            Self::Malformed => "carrier_file.malformed",
            Self::NonCanonicalOrder => "carrier_file.noncanonical_order",
            Self::TrailingBytes => "carrier_file.trailing_bytes",
            Self::DuplicateOperation => "carrier_file.duplicate_operation",
            Self::Expired => "carrier_file.expired",
            Self::OperationCollision => "carrier_file.operation_collision",
            Self::CapacityExceeded => "carrier_file.capacity_exceeded",
            Self::InvalidHandoff => "carrier_file.invalid_handoff",
            Self::InvalidExport => "carrier_file.invalid_export",
            Self::InvalidImportSelection => "carrier_file.invalid_import_selection",
            Self::InvariantViolation => "carrier_file.invariant_violation",
            Self::Carrier(error) => error.code(),
        }
    }
}

impl Display for FileCarrierError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for FileCarrierError {}

#[cfg(test)]
mod tests {
    use super::*;
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    fn key(byte: u8) -> BundleAuthenticationKey {
        BundleAuthenticationKey::from_secret_bytes([byte; 32]).expect("nonzero key")
    }

    fn submission(id: u8, ciphertext: &[u8], expiry: u64) -> SealedSubmission {
        let route = [id.wrapping_add(1); 32];
        let canonical = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                expiry,
                route,
                ciphertext.to_vec(),
            )
            .expect("wire envelope"),
        )
        .expect("canonical encoding")
        .into_bytes();
        SealedSubmission::new(
            DurableOperationId::from_opaque_bytes([id; 32]).expect("id"),
            OpaqueRouteHandle::from_opaque_bytes(route).expect("route"),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(expiry).expect("expiry"),
            ExactCiphertext::from_canonical_bytes(&canonical).expect("canonical ciphertext"),
        )
        .expect("matching visible fields")
    }

    #[test]
    fn round_trip_is_canonical_and_exact() {
        let later = submission(2, &[4, 5], 10_000);
        let earlier = submission(1, &[1, 2, 3], 10_000);
        let first = encode_bundle(&[later.clone(), earlier.clone()], &key(9), 1).expect("encode");
        let second = encode_bundle(&[earlier.clone(), later.clone()], &key(9), 1).expect("encode");
        assert_eq!(first, second);
        assert_eq!(
            decode_bundle(&first, &key(9), 1)
                .expect("decode")
                .submissions,
            vec![earlier, later]
        );
    }

    #[test]
    fn tamper_and_wrong_key_fail_without_parsing_detail() {
        let bundle = encode_bundle(&[submission(1, &[7; 32], 10_000)], &key(3), 1).expect("encode");
        assert_eq!(
            decode_bundle(&bundle, &key(4), 1),
            Err(FileCarrierError::Authentication)
        );
        let mut changed = bundle.as_bytes().to_vec();
        changed[HEADER_BYTES + 3] ^= 1;
        let changed = SealedFileBundle::from_untrusted_bytes(&changed).expect("bounded");
        assert_eq!(
            decode_bundle(&changed, &key(3), 1),
            Err(FileCarrierError::Authentication)
        );
    }

    #[test]
    fn authenticated_noncanonical_order_is_rejected() {
        let first = submission(1, &[1], 10_000);
        let second = submission(2, &[2], 10_000);
        let second_offset = HEADER_BYTES + FIXED_ENTRY_BYTES + first.ciphertext().len();
        let mut bytes = encode_bundle(&[first, second], &key(5), 1)
            .expect("encode")
            .as_bytes()
            .to_vec();
        bytes[HEADER_BYTES..HEADER_BYTES + 32].fill(3);
        bytes[second_offset..second_offset + 32].fill(2);
        bytes.truncate(bytes.len() - AUTH_TAG_BYTES);
        let mut mac = HmacSha256::new_from_slice(key(5).bytes()).expect("key size");
        mac.update(&bytes);
        bytes.extend_from_slice(&mac.finalize().into_bytes());
        let bundle = SealedFileBundle::from_untrusted_bytes(&bytes).expect("bounded");
        assert_eq!(
            decode_bundle(&bundle, &key(5), 1),
            Err(FileCarrierError::NonCanonicalOrder)
        );
    }

    #[test]
    fn import_is_idempotent_and_collisions_fail_closed() {
        let mut tracker = ImportTracker::default();
        let original = submission(8, &[1, 2], 10_000);
        assert_eq!(tracker.observe(&original), Ok(ImportDisposition::Imported));
        assert_eq!(
            tracker.observe(&original),
            Ok(ImportDisposition::ExactDuplicate)
        );
        let collision = submission(8, &[9, 9], 10_000);
        assert_eq!(
            tracker.observe(&collision),
            Err(FileCarrierError::OperationCollision)
        );
    }

    #[test]
    fn physical_handoff_becomes_irreversible() {
        let mut adapter = FileBundleAdapter::new().expect("capabilities");
        adapter.open().expect("open");
        let item = submission(7, &[1, 2, 3], 10_000);
        let receipt = adapter.submit(&item, 1).expect("submit");
        assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
        let candidates = adapter.export_candidates(1).expect("candidates");
        let bundle = encode_bundle(&candidates, &key(2), 1).expect("export");
        assert_ne!(bundle.as_bytes().len(), 0);
        adapter
            .mark_exported(&[item.durable_operation_id()])
            .expect("exported");
        adapter
            .mark_handed_off(&[item.durable_operation_id()])
            .expect("handoff");
        assert_eq!(
            adapter
                .cancel(item.durable_operation_id())
                .expect("cancel outcome"),
            CancelOutcome::TooLateIrreversible
        );
        assert!(matches!(
            adapter
                .query_reconcile(item.durable_operation_id(), 2)
                .expect("query"),
            Reconciliation::Irreversible(_)
        ));
    }

    #[test]
    fn adapter_import_is_atomic_across_late_collision() {
        let mut adapter = FileBundleAdapter::new().expect("capabilities");
        adapter.open().expect("open");
        let original = encode_bundle(&[submission(2, &[2], 10_000)], &key(2), 1).expect("first");
        let original = decode_bundle(&original, &key(2), 1).expect("authenticated");
        adapter
            .import_authenticated_bundle(&original)
            .expect("import");

        let colliding = encode_bundle(
            &[submission(1, &[1], 10_000), submission(2, &[9], 10_000)],
            &key(2),
            1,
        )
        .expect("second");
        assert_eq!(
            adapter.import_authenticated_bundle(
                &decode_bundle(&colliding, &key(2), 1).expect("authenticated")
            ),
            Err(FileCarrierError::OperationCollision)
        );
        assert_eq!(adapter.inbound.len(), 1);
    }

    #[test]
    fn expired_entries_are_never_exported_or_imported() {
        assert_eq!(
            encode_bundle(&[submission(1, &[1], 5)], &key(1), 5),
            Err(FileCarrierError::Expired)
        );
        let bundle = encode_bundle(&[submission(1, &[1], 6)], &key(1), 5).expect("not expired yet");
        assert_eq!(
            decode_bundle(&bundle, &key(1), 6),
            Err(FileCarrierError::Expired)
        );
    }

    #[test]
    fn secret_and_content_debug_are_redacted() {
        assert_eq!(
            format!("{:?}", key(0x42)),
            "BundleAuthenticationKey([REDACTED])"
        );
        let bundle =
            encode_bundle(&[submission(1, &[0x42; 32], 10_000)], &key(1), 1).expect("bundle");
        let debug = format!("{bundle:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("66, 66"));
    }
}
