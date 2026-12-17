//! Explicit issuance of an encrypted recovery-authority grant.

use super::{
    CanonicalIdentityHistoryV2, DeviceBoundManifestV1, DeviceId, EvidenceStorageKeys,
    FirstDeviceError, FirstDeviceUnlockStateV1, FirstDeviceUnlockV1, RecoveryAuthoritySigner,
    RepositoryContractModel, RepositoryTransaction, RouteKem, SourceRecoveryViewV2, StoreAnchor,
    encode_identity_history_v2, restore_recovery_source, restore_roles,
    revocation::prepare_local_history_advance,
};
use crate::integration_evidence::{RouteAead, RouteKdf};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, kem::Kem as KemTrait, single_shot_open,
    single_shot_seal,
};
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::{TransitionAction, verify_device_authorization};
use wobbegong_secure_identity_wire::device_bound::{
    MAX_IDENTITY_HISTORY_BYTES_V2, decode_canonical_identity_history_v2,
};
use wobbegong_secure_recovery_wire::{
    DecodeLimits,
    authority::{
        CanonicalRecoveryAuthorityOfferV1, decode_canonical_recovery_authority_offer_v1,
        verify_recovery_authority_successor_v1,
    },
};
use zeroize::Zeroizing;

const FILE_MAGIC: &[u8; 8] = b"WBGRA001";
const SOURCE_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-authority-grant-signature\0";
const HPKE_INFO: &[u8] = b"wobbegong.secure-v1.recovery-authority-grant-hpke\0";
const HEADER_BYTES: usize = 8 + 32 + 32;
const PAYLOAD_OVERHEAD: usize = 4 + 64 + 32;
/// Maximum size of the sealed recovery authority grant file.
pub const MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1: usize =
    HEADER_BYTES + MAX_IDENTITY_HISTORY_BYTES_V2 + PAYLOAD_OVERHEAD + 16;

impl FirstDeviceUnlockV1 {
    /// Approves one already enrolled device and returns its encrypted grant.
    /// The caller must separately confirm the exact device ID after review.
    /// A repeat for the same still-authorized device can regenerate its sealed
    /// file without advancing the signed history again.
    ///
    /// # Errors
    /// Refuses stale or locked state, unsigned or mismatched requests, expiry,
    /// or a failed repository advance. Failed operations require a fresh reopen.
    pub fn approve_recovery_authority_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        offer_bytes: &[u8],
        approved_device: DeviceId,
        current_bucket: u64,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<Vec<u8>, FirstDeviceError> {
        let known = self.begin_recovery_export()?;
        let mut prepared = prepare_grant(
            repository,
            expected,
            offer_bytes,
            approved_device,
            current_bucket,
            keys,
            &known,
        )?;
        if let Some(transaction) = prepared.transaction.take() {
            repository
                .transact(transaction)
                .map_err(|_| FirstDeviceError::CommitRejected)?;
        }
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        prepared.verify_reopen(&restored.history)?;
        self.unlocked = Some(restored);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
        Ok(prepared.file)
    }
}

pub(in crate::integration_evidence) struct PreparedAuthorityGrant {
    pub(in crate::integration_evidence) file: Vec<u8>,
    pub(in crate::integration_evidence) transaction: Option<RepositoryTransaction>,
    expected_history_sha256: [u8; 32],
}

impl PreparedAuthorityGrant {
    pub(in crate::integration_evidence) fn verify_reopen(
        &self,
        history: &CanonicalIdentityHistoryV2,
    ) -> Result<(), FirstDeviceError> {
        if <[u8; 32]>::from(Sha256::digest(history.as_bytes())) == self.expected_history_sha256 {
            Ok(())
        } else {
            Err(FirstDeviceError::Fenced)
        }
    }
}

pub(super) fn prepare_grant(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    offer_bytes: &[u8],
    approved_device: DeviceId,
    current_bucket: u64,
    keys: &EvidenceStorageKeys<'_>,
    known: &SourceRecoveryViewV2,
) -> Result<PreparedAuthorityGrant, FirstDeviceError> {
    let current = restore_recovery_source(repository, expected, keys, known)?;
    prepare_grant_for_signer(
        repository,
        expected,
        &current.history,
        current.roles.recovery_signer(),
        offer_bytes,
        approved_device,
        current_bucket,
        keys,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::integration_evidence) fn prepare_grant_for_signer(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    history: &CanonicalIdentityHistoryV2,
    signer: RecoveryAuthoritySigner<'_>,
    offer_bytes: &[u8],
    approved_device: DeviceId,
    current_bucket: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedAuthorityGrant, FirstDeviceError> {
    let manifest = history.current_manifest().manifest();
    if approved_device == signer.device
        || !manifest
            .device(signer.device)
            .is_some_and(|record| record.is_recovery_capable())
    {
        return Err(FirstDeviceError::InvalidState);
    }
    let recipient = manifest
        .device(approved_device)
        .filter(|record| !record.is_revoked())
        .ok_or(FirstDeviceError::InvalidState)?;
    let action = TransitionAction::SetRecoveryCapable {
        device_id: approved_device,
        capable: true,
    };

    let previous;
    let successor;
    let advances = !recipient.is_recovery_capable();
    let predecessor = if advances {
        history
    } else {
        let index = history
            .transitions()
            .iter()
            .rposition(|transition| transition.action() == &action)
            .ok_or(FirstDeviceError::InvalidState)?;
        let genesis = DeviceBoundManifestV1::from_genesis(history.genesis_manifest())
            .map_err(|_| FirstDeviceError::InvalidState)?;
        previous = encode_identity_history_v2(&genesis, &history.transitions()[..index])
            .map_err(|_| FirstDeviceError::InvalidState)?;
        &previous
    };
    let offer = decode_canonical_recovery_authority_offer_v1(
        offer_bytes,
        predecessor,
        current_bucket,
        DecodeLimits::default(),
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
    if offer.device() != approved_device {
        return Err(FirstDeviceError::InvalidState);
    }
    successor = if advances {
        signer.sign_device_history_change(history, action)?
    } else {
        let genesis = DeviceBoundManifestV1::from_genesis(history.genesis_manifest())
            .map_err(|_| FirstDeviceError::InvalidState)?;
        let count = predecessor.transitions().len() + 1;
        encode_identity_history_v2(&genesis, &history.transitions()[..count])
            .map_err(|_| FirstDeviceError::InvalidState)?
    };
    let file = seal_grant(
        &offer,
        predecessor,
        &successor,
        current_bucket,
        signer.authorization,
        signer.recovery,
    )?;
    let transaction = if advances {
        Some(prepare_local_history_advance(
            repository,
            expected,
            manifest,
            &successor,
            signer.device,
            keys,
        )?)
    } else {
        None
    };
    let expected_history = if advances { &successor } else { history };
    Ok(PreparedAuthorityGrant {
        file,
        transaction,
        expected_history_sha256: Sha256::digest(expected_history.as_bytes()).into(),
    })
}

fn signature_statement(offer_digest: &[u8; 32], successor: &CanonicalIdentityHistoryV2) -> Vec<u8> {
    let mut statement = Vec::with_capacity(SOURCE_DOMAIN.len() + 64);
    statement.extend_from_slice(SOURCE_DOMAIN);
    statement.extend_from_slice(offer_digest);
    statement.extend_from_slice(&Sha256::digest(successor.as_bytes()));
    statement
}

fn seal_grant(
    offer: &CanonicalRecoveryAuthorityOfferV1,
    predecessor: &CanonicalIdentityHistoryV2,
    successor: &CanonicalIdentityHistoryV2,
    current_bucket: u64,
    source: &SigningKey,
    authority: &SigningKey,
) -> Result<Vec<u8>, FirstDeviceError> {
    let refused = |_| FirstDeviceError::InvalidState;
    let author =
        verify_recovery_authority_successor_v1(offer, predecessor, successor, current_bucket)
            .map_err(refused)?;
    let manifest = predecessor.current_manifest().manifest();
    if manifest.recovery_authority().to_bytes() != authority.verifying_key().to_bytes() {
        return Err(FirstDeviceError::InvalidState);
    }
    let offer_digest = Sha256::digest(offer.as_bytes()).into();
    let statement = signature_statement(&offer_digest, successor);
    let signature = source.sign(&statement).to_bytes();
    verify_device_authorization(manifest, author, &statement, signature)
        .map_err(|_| FirstDeviceError::InvalidState)?;

    let history = successor.as_bytes();
    let length = u32::try_from(history.len()).map_err(|_| FirstDeviceError::InvalidState)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(history.len() + PAYLOAD_OVERHEAD));
    plaintext.extend_from_slice(&length.to_be_bytes());
    plaintext.extend_from_slice(history);
    plaintext.extend_from_slice(&signature);
    plaintext.extend_from_slice(Zeroizing::new(authority.to_bytes()).as_slice());
    let recipient = <RouteKem as KemTrait>::PublicKey::from_bytes(&offer.recipient_x25519())
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let (encapsulation, ciphertext) = single_shot_seal::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &recipient,
        HPKE_INFO,
        &plaintext,
        &offer_digest,
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut file = Vec::with_capacity(HEADER_BYTES + ciphertext.len());
    file.extend_from_slice(FILE_MAGIC);
    file.extend_from_slice(&offer_digest);
    file.extend_from_slice(encapsulation.to_bytes().as_slice());
    file.extend_from_slice(&ciphertext);
    if file.len() > MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1 {
        return Err(FirstDeviceError::InvalidState);
    }
    Ok(file)
}

pub(in crate::integration_evidence) struct OpenedRecoveryAuthorityGrant {
    pub(in crate::integration_evidence) history: CanonicalIdentityHistoryV2,
    pub(in crate::integration_evidence) authority: SigningKey,
}

pub(in crate::integration_evidence) fn open_grant(
    offer: &CanonicalRecoveryAuthorityOfferV1,
    predecessor: &CanonicalIdentityHistoryV2,
    recipient: &<RouteKem as KemTrait>::PrivateKey,
    file: &[u8],
    current_bucket: u64,
) -> Result<OpenedRecoveryAuthorityGrant, FirstDeviceError> {
    if file.len() > MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1
        || RouteKem::sk_to_pk(recipient).to_bytes().as_slice() != offer.recipient_x25519()
    {
        return Err(FirstDeviceError::InvalidState);
    }
    let (header, ciphertext) = file
        .split_at_checked(HEADER_BYTES)
        .ok_or(FirstDeviceError::InvalidState)?;
    let binding: [u8; 32] = Sha256::digest(offer.as_bytes()).into();
    if &header[..FILE_MAGIC.len()] != FILE_MAGIC || header[8..40] != binding {
        return Err(FirstDeviceError::InvalidState);
    }
    let encapsulation = <RouteKem as KemTrait>::EncappedKey::from_bytes(&header[40..])
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let plain = Zeroizing::new(
        single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            recipient,
            &encapsulation,
            HPKE_INFO,
            ciphertext,
            &binding,
        )
        .map_err(|_| FirstDeviceError::InvalidState)?,
    );
    let (length, body) = plain
        .split_at_checked(4)
        .ok_or(FirstDeviceError::InvalidState)?;
    let length = usize::try_from(u32::from_be_bytes(
        length
            .try_into()
            .map_err(|_| FirstDeviceError::InvalidState)?,
    ))
    .map_err(|_| FirstDeviceError::InvalidState)?;
    let (history, proof_and_key) = body
        .split_at_checked(length)
        .ok_or(FirstDeviceError::InvalidState)?;
    if proof_and_key.len() != 96 || length > MAX_IDENTITY_HISTORY_BYTES_V2 {
        return Err(FirstDeviceError::InvalidState);
    }
    let history = decode_canonical_identity_history_v2(history, Default::default())
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let author =
        verify_recovery_authority_successor_v1(offer, predecessor, &history, current_bucket)
            .map_err(|_| FirstDeviceError::InvalidState)?;
    let signature = proof_and_key[..64]
        .try_into()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let manifest = predecessor.current_manifest().manifest();
    verify_device_authorization(
        manifest,
        author,
        &signature_statement(&binding, &history),
        signature,
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
    let seed = Zeroizing::new(
        proof_and_key[64..]
            .try_into()
            .map_err(|_| FirstDeviceError::InvalidState)?,
    );
    if *seed == [0; 32] {
        return Err(FirstDeviceError::InvalidState);
    }
    let authority = SigningKey::from_bytes(&seed);
    if manifest.recovery_authority().to_bytes() != authority.verifying_key().to_bytes() {
        return Err(FirstDeviceError::InvalidState);
    }
    Ok(OpenedRecoveryAuthorityGrant { history, authority })
}
