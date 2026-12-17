//! Authenticated malformed pending bundles in the pure repository model.
//! No native keyring, durability, production permission, or legacy import proof.

use super::*;
use crate::integration_evidence::tests::{repository, storage_keys};
use crate::integration_evidence::{aead_seal, register_recovery_offer_v1, sealed_state};
use wobbegong_secure_repository::{
    CanonicalRepositorySnapshot, OpaqueStateHandle, PendingRecoveryOfferRecord, RepositoryError,
    RepositoryMutation, RepositoryTransaction, SealedState, StateAeadNonce, decode_snapshot_v1,
    encode_snapshot_v1, recovery_target_store_commitment,
};

const PICKLE_START: usize = 172;
const PICKLE_LENGTH_START: usize = 168;

#[derive(Clone)]
struct PendingParts {
    claim: OpaqueStateHandle,
    recipient: [u8; 32],
    challenge: [u8; 32],
    commitment: OpaqueStateHandle,
    expiry: u64,
    secrets: SealedState,
    wrapped: SealedState,
    secrets_nonce: StateAeadNonce,
    wrapped_nonce: StateAeadNonce,
}

impl PendingParts {
    fn from_record(record: &PendingRecoveryOfferRecord) -> Self {
        Self {
            claim: record.claim(),
            recipient: record.recipient_key(),
            challenge: record.challenge(),
            commitment: record.target_store_commitment(),
            expiry: record.expiry_bucket(),
            secrets: record.sealed_target_secrets().clone(),
            wrapped: record.wrapped_target_secret_key().clone(),
            secrets_nonce: record.target_secrets_nonce(),
            wrapped_nonce: record.wrapped_key_nonce(),
        }
    }

    fn record(&self) -> Result<PendingRecoveryOfferRecord, RepositoryError> {
        PendingRecoveryOfferRecord::new(
            self.claim,
            self.recipient,
            self.challenge,
            self.commitment,
            self.expiry,
            self.secrets.clone(),
            self.wrapped.clone(),
            self.secrets_nonce,
            self.wrapped_nonce,
        )
    }

    fn aad(&self, domain: &[u8]) -> Vec<u8> {
        registered_pending_aad(domain, self.claim, self.commitment, self.expiry)
    }

    fn mutations(&self) -> Vec<RepositoryMutation> {
        vec![
            RepositoryMutation::ClaimStateAeadNonce(self.secrets_nonce),
            RepositoryMutation::ClaimStateAeadNonce(self.wrapped_nonce),
            RepositoryMutation::RegisterPendingRecoveryOffer(self.record().unwrap()),
        ]
    }
}

struct Fixture {
    parts: PendingParts,
    offer: CanonicalRecoveryOfferV1,
    plaintext: Zeroizing<Vec<u8>>,
    content_key: Zeroizing<[u8; 32]>,
    keys: EvidenceStorageKeys<'static>,
}

impl Fixture {
    fn new() -> Self {
        let keys = storage_keys();
        let mut model = repository();
        let anchor = model.anchor();
        let registration = register_recovery_offer_v1(&mut model, anchor, 500, 1_000, &keys)
            .expect("authentic fixture registration");
        let before = snapshot(&model);
        assert_eq!(
            restore_pending_offer(&model, model.anchor(), &keys).unwrap(),
            *registration.offer()
        );
        assert_eq!(snapshot(&model), before);
        let parts = PendingParts::from_record(model.pending_recovery_offer().unwrap());
        let unwrapped = Zeroizing::new(
            aead_open(
                keys.ratchet,
                parts.wrapped.as_bytes(),
                &parts.aad(REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN),
            )
            .unwrap(),
        );
        let content_key = Zeroizing::new(unwrapped.as_slice().try_into().unwrap());
        let plaintext = Zeroizing::new(
            aead_open(
                &content_key,
                parts.secrets.as_bytes(),
                &parts.aad(REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN),
            )
            .unwrap(),
        );
        assert!(plaintext.starts_with(b"WBGRSK01"));
        let fixture = Self {
            parts,
            offer: registration.offer().clone(),
            plaintext,
            content_key,
            keys,
        };
        // Prove the reconstruction path itself before using it for refusals.
        let rebuilt = model_from(&fixture.parts);
        assert_eq!(snapshot(&rebuilt), before);
        let resealed = fixture.seal_plaintext(&fixture.plaintext);
        assert_eq!(resealed.record().unwrap(), fixture.parts.record().unwrap());
        fixture.assert_accepted(&resealed);
        fixture
    }

    fn pickle_end(&self) -> usize {
        let length = u32::from_be_bytes(
            self.plaintext[PICKLE_LENGTH_START..PICKLE_START]
                .try_into()
                .unwrap(),
        );
        let end = PICKLE_START + usize::try_from(length).unwrap();
        assert_eq!(end + 64, self.plaintext.len());
        end
    }

    fn seal_plaintext(&self, plaintext: &[u8]) -> PendingParts {
        let mut parts = self.parts.clone();
        self.reseal(&mut parts, plaintext);
        parts
    }

    fn reseal(&self, parts: &mut PendingParts, plaintext: &[u8]) {
        parts.secrets = sealed_state(
            &aead_seal(
                &self.content_key,
                parts.secrets_nonce.as_bytes(),
                plaintext,
                &parts.aad(REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN),
            )
            .unwrap(),
        )
        .unwrap();
        parts.wrapped = sealed_state(
            &aead_seal(
                self.keys.ratchet,
                parts.wrapped_nonce.as_bytes(),
                self.content_key.as_slice(),
                &parts.aad(REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN),
            )
            .unwrap(),
        )
        .unwrap();
        // Every malformed-plaintext caller has an independently authenticated
        // positive envelope control, not merely a changed ciphertext/tag.
        let opened = Zeroizing::new(
            aead_open(
                &self.content_key,
                parts.secrets.as_bytes(),
                &parts.aad(REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN),
            )
            .unwrap(),
        );
        assert!(opened.as_slice().eq(plaintext));
    }

    fn assert_accepted(&self, parts: &PendingParts) {
        let model = model_from(parts);
        let before = snapshot(&model);
        for _ in 0..2 {
            assert_eq!(
                restore_pending_offer(&model, model.anchor(), &self.keys).unwrap(),
                self.offer
            );
            assert_eq!(snapshot(&model), before);
        }
    }

    fn assert_refused(&self, parts: &PendingParts, error: EndpointError) {
        let model = model_from(parts);
        assert_read_only_error(&model, model.anchor(), &self.keys, error);
    }

    fn assert_plaintext_refused(&self, plaintext: &[u8]) {
        self.assert_refused(
            &self.seal_plaintext(plaintext),
            EndpointError::RecoveryTransferRejected,
        );
    }
}

fn snapshot(model: &RepositoryContractModel) -> CanonicalRepositorySnapshot {
    encode_snapshot_v1(model).unwrap()
}

fn model_from(parts: &PendingParts) -> RepositoryContractModel {
    let mut model = repository();
    let transaction =
        RepositoryTransaction::new_canonical(model.profile(), model.anchor(), parts.mutations())
            .unwrap();
    model
        .transact(transaction)
        .expect("fixture must reach the endpoint decoder through accepted repository state");
    let encoded = snapshot(&model);
    let reopened = decode_snapshot_v1(encoded.as_bytes(), model.profile())
        .expect("malformed private payload must remain valid opaque repository state");
    assert_eq!(snapshot(&reopened), encoded);
    assert!(reopened.has_state_aead_nonce(parts.secrets_nonce));
    assert!(reopened.has_state_aead_nonce(parts.wrapped_nonce));
    reopened
}

fn assert_read_only_error(
    model: &RepositoryContractModel,
    anchor: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    error: EndpointError,
) {
    let before = snapshot(model);
    for _ in 0..2 {
        assert_eq!(restore_pending_offer(model, anchor, keys), Err(error));
        assert_eq!(snapshot(model), before);
    }
}

#[test]
fn authentic_pending_bundle_reopens_exactly_without_new_claims_or_transactions() {
    let fixture = Fixture::new();
    fixture.assert_accepted(&fixture.parts);
    let model = model_from(&fixture.parts);
    let different_content = [0xa1; 32];
    let unused_content_key = EvidenceStorageKeys::new(
        fixture.keys.pickle,
        fixture.keys.ratchet,
        &different_content,
    )
    .unwrap();
    let before = snapshot(&model);
    // Pending secrets use ratchet wrapping and the pickle key, not content-wrap.
    assert_eq!(
        restore_pending_offer(&model, model.anchor(), &unused_content_key).unwrap(),
        fixture.offer
    );
    assert_eq!(snapshot(&model), before);
}

#[test]
fn authentic_envelopes_reject_wrong_magic_and_legacy_magic_substitution() {
    let fixture = Fixture::new();
    // These are magic-fence tests, not claims that the replacement body is a
    // valid legacy installed-device object or that a legacy import was checked.
    for magic in [
        b"WBGRSK02",
        b"WBGKEY01",
        b"WBGKEY02",
        b"WBGKEY03",
        b"WBGFDV01",
    ] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[..8].copy_from_slice(magic);
        fixture.assert_plaintext_refused(&plaintext);
    }
}

#[test]
fn every_authenticated_plaintext_prefix_and_trailing_byte_is_rejected() {
    let fixture = Fixture::new();
    for end in 0..fixture.plaintext.len() {
        fixture.assert_plaintext_refused(&fixture.plaintext[..end]);
    }
    for suffix in [&[0_u8][..], &[0, 1][..], &fixture.plaintext[..8]] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext.extend_from_slice(suffix);
        fixture.assert_plaintext_refused(&plaintext);
    }
}

#[test]
fn authenticated_device_and_every_private_public_role_substitution_is_rejected() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    let end = fixture.pickle_end();
    let other_end = other.pickle_end();
    for (start, replacement) in [
        (8, &other.plaintext[8..40]),
        (40, &other.plaintext[40..72]),
        (72, &other.plaintext[72..104]),
        (104, &other.plaintext[104..136]),
        (136, &other.plaintext[136..168]),
        (end, &other.plaintext[other_end..other_end + 32]),
        (end + 32, &other.plaintext[other_end + 32..]),
    ] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        assert!(plaintext[start..start + 32].ne(replacement));
        plaintext[start..start + 32].copy_from_slice(replacement);
        fixture.assert_plaintext_refused(&plaintext);
    }
    let mut zero_device = Zeroizing::new(fixture.plaintext.to_vec());
    zero_device[8..40].fill(0);
    fixture.assert_plaintext_refused(&zero_device);
    // Even a genuine matching recipient private/public pair belongs to a
    // different pending offer; this is not just a malformed X25519 key test.
    let mut matching_pair = Zeroizing::new(fixture.plaintext.to_vec());
    matching_pair[40..104].copy_from_slice(&other.plaintext[40..104]);
    fixture.assert_plaintext_refused(&matching_pair);
}

#[test]
fn authenticated_pickle_length_utf8_and_valid_foreign_account_are_rejected() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    let end = fixture.pickle_end();
    let length = u32::try_from(end - PICKLE_START).unwrap();
    for invalid in [0, 1, length - 1, length + 1, u32::MAX] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[PICKLE_LENGTH_START..PICKLE_START].copy_from_slice(&invalid.to_be_bytes());
        fixture.assert_plaintext_refused(&plaintext);
    }
    for invalid in [0xff, b'!'] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[PICKLE_START] = invalid;
        fixture.assert_plaintext_refused(&plaintext);
    }
    let foreign_pickle = &other.plaintext[PICKLE_START..other.pickle_end()];
    assert!(foreign_pickle.ne(&fixture.plaintext[PICKLE_START..end]));
    let mut plaintext = Zeroizing::new(Vec::with_capacity(236 + foreign_pickle.len()));
    plaintext.extend_from_slice(&fixture.plaintext[..PICKLE_LENGTH_START]);
    plaintext.extend_from_slice(&u32::try_from(foreign_pickle.len()).unwrap().to_be_bytes());
    plaintext.extend_from_slice(foreign_pickle);
    plaintext.extend_from_slice(&fixture.plaintext[end..]);
    // The donor fixture authenticates this pickle under the same test-owned
    // pickle key. Only the retained offer's role/claim binding should fail.
    fixture.assert_plaintext_refused(&plaintext);
}

#[test]
fn both_aead_layers_bind_exact_domain_claim_commitment_and_expiry() {
    let fixture = Fixture::new();
    for key_layer in [false, true] {
        let domain = if key_layer {
            REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN
        } else {
            REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN
        };
        let original_aad = fixture.parts.aad(domain);
        for field in [0, domain.len(), domain.len() + 32, domain.len() + 64] {
            let mut aad = original_aad.clone();
            aad[field] ^= 1;
            let mut parts = fixture.parts.clone();
            let (key, nonce, plaintext) = if key_layer {
                (
                    fixture.keys.ratchet,
                    parts.wrapped_nonce,
                    fixture.content_key.as_slice(),
                )
            } else {
                (
                    &*fixture.content_key,
                    parts.secrets_nonce,
                    fixture.plaintext.as_slice(),
                )
            };
            let sealed = aead_seal(key, nonce.as_bytes(), plaintext, &aad).unwrap();
            let opened = Zeroizing::new(aead_open(key, &sealed, &aad).unwrap());
            assert!(opened.as_slice().eq(plaintext));
            if key_layer {
                parts.wrapped = sealed_state(&sealed).unwrap();
            } else {
                parts.secrets = sealed_state(&sealed).unwrap();
            }
            fixture.assert_refused(&parts, EndpointError::InvalidSessionState);
        }
    }
}

#[test]
fn claimed_metadata_changes_refuse_even_when_both_layers_are_reauthenticated() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    for field in 0..4 {
        let mut parts = fixture.parts.clone();
        match field {
            0 => parts.claim = other.parts.claim,
            1 => parts.expiry += 1,
            2 => parts.recipient = other.parts.recipient,
            3 => parts.challenge = other.parts.challenge,
            _ => unreachable!(),
        }
        parts.commitment = recovery_target_store_commitment(
            repository().anchor(),
            parts.recipient,
            parts.challenge,
        )
        .unwrap();
        // Changed metadata is accepted as opaque repository state, but the
        // original envelopes no longer authenticate against its bound AAD.
        fixture.assert_refused(&parts, EndpointError::InvalidSessionState);
        fixture.reseal(&mut parts, &fixture.plaintext);
        // Freshly valid AEAD must not make an altered claim/expiry or recipient
        // projection reproduce the exact originally registered signed offer.
        fixture.assert_refused(&parts, EndpointError::RecoveryTransferRejected);
    }
}

#[test]
fn exact_nonce_claims_and_envelope_nonce_headers_must_match() {
    let fixture = Fixture::new();
    for key_layer in [false, true] {
        let mut parts = fixture.parts.clone();
        let replacement =
            StateAeadNonce::from_opaque_bytes([if key_layer { 0xa2 } else { 0xa3 }; 12]).unwrap();
        assert_ne!(replacement, parts.secrets_nonce);
        assert_ne!(replacement, parts.wrapped_nonce);
        if key_layer {
            parts.wrapped_nonce = replacement;
        } else {
            parts.secrets_nonce = replacement;
        }
        fixture.assert_refused(&parts, EndpointError::RecoveryTransferRejected);
        // Matching fresh claims and freshly authenticated headers still restore
        // the same offer; a changed nonce is not itself an identity change.
        fixture.reseal(&mut parts, &fixture.plaintext);
        fixture.assert_accepted(&parts);
    }
}

#[test]
fn version_short_ciphertext_tag_corruption_and_wrapped_key_sizes_are_rejected() {
    let fixture = Fixture::new();
    for key_layer in [false, true] {
        for malformed in 0..3 {
            let mut parts = fixture.parts.clone();
            let bytes = if key_layer {
                &parts.wrapped
            } else {
                &parts.secrets
            };
            let mut changed = bytes.as_bytes().to_vec();
            match malformed {
                0 => changed[0] = 2,
                1 => changed.truncate(28),
                2 => *changed.last_mut().unwrap() ^= 1,
                _ => unreachable!(),
            }
            if key_layer {
                parts.wrapped = sealed_state(&changed).unwrap();
            } else {
                parts.secrets = sealed_state(&changed).unwrap();
            }
            fixture.assert_refused(&parts, EndpointError::InvalidSessionState);
        }
    }
    for length in [0, 31, 33] {
        let mut parts = fixture.parts.clone();
        let key_material = Zeroizing::new(vec![0xa4; length]);
        let aad = parts.aad(REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN);
        let sealed = aead_seal(
            fixture.keys.ratchet,
            parts.wrapped_nonce.as_bytes(),
            &key_material,
            &aad,
        )
        .unwrap();
        let opened = Zeroizing::new(aead_open(fixture.keys.ratchet, &sealed, &aad).unwrap());
        assert!(opened.as_slice().eq(key_material.as_slice()));
        parts.wrapped = sealed_state(&sealed).unwrap();
        fixture.assert_refused(&parts, EndpointError::RecoveryTransferRejected);
    }
}

#[test]
fn exact_sealed_size_limit_precedes_authentication_and_never_accepts_padding() {
    let fixture = Fixture::new();
    for sealed_len in [16_384, 16_385] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext.resize(sealed_len - 29, 0);
        let parts = fixture.seal_plaintext(&plaintext);
        assert_eq!(parts.secrets.as_bytes().len(), sealed_len);
        fixture.assert_refused(&parts, EndpointError::RecoveryTransferRejected);
        let mut corrupted = parts;
        let mut bytes = corrupted.secrets.as_bytes().to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        corrupted.secrets = sealed_state(&bytes).unwrap();
        fixture.assert_refused(
            &corrupted,
            if sealed_len == 16_384 {
                EndpointError::InvalidSessionState
            } else {
                EndpointError::RecoveryTransferRejected
            },
        );
    }
}

#[test]
fn wrong_pickle_ratchet_and_unwrapped_content_keys_refuse_without_mutation() {
    let fixture = Fixture::new();
    let model = model_from(&fixture.parts);
    let wrong = [0xa5; 32];
    let wrong_pickle =
        EvidenceStorageKeys::new(&wrong, fixture.keys.ratchet, fixture.keys.content_wrap).unwrap();
    assert_read_only_error(
        &model,
        model.anchor(),
        &wrong_pickle,
        EndpointError::RecoveryTransferRejected,
    );
    let wrong_ratchet =
        EvidenceStorageKeys::new(fixture.keys.pickle, &wrong, fixture.keys.content_wrap).unwrap();
    assert_read_only_error(
        &model,
        model.anchor(),
        &wrong_ratchet,
        EndpointError::InvalidSessionState,
    );
    let mut parts = fixture.parts.clone();
    parts.wrapped = sealed_state(
        &aead_seal(
            fixture.keys.ratchet,
            parts.wrapped_nonce.as_bytes(),
            &wrong,
            &parts.aad(REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN),
        )
        .unwrap(),
    )
    .unwrap();
    fixture.assert_refused(&parts, EndpointError::InvalidSessionState);
}

#[test]
fn stale_anchor_absent_pending_and_retired_pending_are_distinct_read_only_refusals() {
    let fixture = Fixture::new();
    let empty = repository();
    assert_read_only_error(
        &empty,
        empty.anchor(),
        &fixture.keys,
        EndpointError::RecoveryUnavailable,
    );
    let mut model = model_from(&fixture.parts);
    assert_read_only_error(
        &model,
        empty.anchor(),
        &fixture.keys,
        EndpointError::RepositoryCommitFailure,
    );
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::RetirePendingRecoveryOffer {
            claim: fixture.parts.claim,
        }],
    )
    .unwrap();
    model.transact(transaction).unwrap();
    assert!(model.pending_recovery_offer().is_none());
    assert!(model.has_retired_recovery_offer(fixture.parts.claim));
    assert_read_only_error(
        &model,
        model.anchor(),
        &fixture.keys,
        EndpointError::RecoveryUnavailable,
    );
}

#[test]
fn impossible_record_and_nonce_states_are_rejected_before_the_endpoint_decoder() {
    let fixture = Fixture::new();
    for invalid in 0..4 {
        let mut parts = fixture.parts.clone();
        match invalid {
            0 => parts.recipient = [0; 32],
            1 => parts.challenge = [0; 32],
            2 => parts.expiry = 0,
            3 => parts.wrapped_nonce = parts.secrets_nonce,
            _ => unreachable!(),
        }
        assert_eq!(parts.record(), Err(RepositoryError::InvalidRecoveryOffer));
    }
    for omitted in 0..2 {
        let mut empty = repository();
        let before = snapshot(&empty);
        let mut mutations = fixture.parts.mutations();
        mutations.remove(omitted);
        let transaction =
            RepositoryTransaction::new_canonical(empty.profile(), empty.anchor(), mutations)
                .unwrap();
        assert_eq!(
            empty.transact(transaction),
            Err(RepositoryError::InvalidRecoveryOffer)
        );
        assert_eq!(snapshot(&empty), before);
    }
    let mut wrong_commitment = fixture.parts.clone();
    wrong_commitment.commitment = OpaqueStateHandle::from_opaque_bytes([0xa6; 32]).unwrap();
    assert_ne!(wrong_commitment.commitment, fixture.parts.commitment);
    let mut empty = repository();
    let before = snapshot(&empty);
    let transaction = RepositoryTransaction::new_canonical(
        empty.profile(),
        empty.anchor(),
        wrong_commitment.mutations(),
    )
    .unwrap();
    assert_eq!(
        empty.transact(transaction),
        Err(RepositoryError::InvalidRecoveryOffer)
    );
    assert_eq!(snapshot(&empty), before);
}
