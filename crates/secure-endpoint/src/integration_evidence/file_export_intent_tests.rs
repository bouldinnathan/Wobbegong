//! Synthetic authorization and retention checks. These fixtures provide no
//! native custody, carrier, filesystem, publication, or source-authority proof.

use super::*;
use wobbegong_carrier_api::{
    CarrierEvidence, CarrierReceipt, ExactCiphertext, Expiry, Lane, OpaqueReceiptId,
    OpaqueRouteHandle, Reconciliation,
};
use wobbegong_secure_repository::{
    AttemptNonce, AuthenticatedStoreTip, CarrierCallBegin, CarrierCallCompletion, CarrierCallKind,
    CarrierCallOutcome, DeliveryAttempt, EncryptedContentRecord, EventCommitIntent,
    FileExportIntentV1, OutboxIntent, RepositoryContractModel, RepositoryMutation,
    RepositoryProfile, RepositoryTransaction, SealedState, StoreGeneration, WriterEpoch,
    decode_snapshot_v1, encode_snapshot_v1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

const NOW: u64 = 500;
const EXPIRY: u64 = 10_000;

fn operation(byte: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
}

fn handle(byte: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
}

fn device(byte: u8) -> DeviceId {
    DeviceId::from_bytes([byte; 32])
}

fn submission(id: DurableOperationId) -> SealedSubmission {
    let route = [81; 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            EXPIRY,
            route,
            vec![82; 32],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        id,
        OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(EXPIRY).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn route() -> RecipientRoute {
    RecipientRoute::from_parts(
        device(7),
        [0x72; 32],
        3,
        super::super::RouteDirection::Outbound,
        crate::OpaqueRouteHandle::from_bytes([81; 32]),
        Lane::Standard,
        ExpiryBucket::new(EXPIRY).unwrap(),
    )
    .unwrap()
}

fn transaction(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations).unwrap()
}

fn apply(
    model: &mut RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> ContractCommit {
    model.transact(transaction(model, mutations)).unwrap()
}

fn ready() -> RepositoryContractModel {
    let mut model = RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([2; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([3; 32]).unwrap(),
    );
    let id = operation(1);
    let outer = submission(id);
    apply(
        &mut model,
        vec![
            RepositoryMutation::ClaimReplay(handle(30)),
            RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
                handle(31),
                SealedState::from_sealed_bytes(&[32; 32]).unwrap(),
                SealedState::from_sealed_bytes(&[33; 32]).unwrap(),
            )),
            RepositoryMutation::PutOutboxIntent(OutboxIntent::new(outer.clone(), 1)),
            RepositoryMutation::PutDeliveryAttempt(
                DeliveryAttempt::new(
                    id,
                    1,
                    AttemptNonce::from_opaque_bytes([1; 12]).unwrap(),
                    outer,
                )
                .unwrap(),
            ),
            RepositoryMutation::RecordEventCommit(
                EventCommitIntent::new(handle(30), handle(31), [34; 32], vec![id]).unwrap(),
            ),
        ],
    );
    apply(
        &mut model,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(id, 1, 0, CarrierCallKind::Submit).unwrap(),
        )],
    );
    let claim = model.carrier_call(id, 1).unwrap().claim().unwrap();
    let receipt = CarrierReceipt::new(
        id,
        OpaqueReceiptId::from_opaque_bytes([91; 32]).unwrap(),
        CarrierEvidence::Accepted,
    );
    apply(
        &mut model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(
                claim,
                CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt)),
            )
            .unwrap(),
        )],
    );
    model
}

fn prepare(model: &RepositoryContractModel, key: &SigningKey, owner: DeviceId) -> Plan {
    prepare_authenticated(
        model,
        model.anchor(),
        FileExportSourceV1::Dm(handle(30)),
        owner,
        key,
        &route(),
        model.exact_attempt(operation(1), 1).unwrap(),
        NOW,
    )
    .unwrap()
}

#[test]
fn fresh_commit_retry_and_snapshot_reopen_keep_exact_signed_package() {
    let key = SigningKey::from_bytes(&[11; 32]);
    let owner = device(6);
    let mut model = ready();
    let mut plan = prepare(&model, &key, owner);
    let commit = model.transact(plan.take_transaction().unwrap()).unwrap();
    let first = plan
        .finish(Some(commit), &model, owner, &key.verifying_key())
        .unwrap();

    let encoded = encode_snapshot_v1(&model).unwrap();
    let reopened = decode_snapshot_v1(encoded.as_bytes(), model.profile()).unwrap();
    let inspected = inspect(
        &reopened,
        reopened.anchor(),
        operation(1),
        owner,
        &key.verifying_key(),
    )
    .unwrap();
    assert_eq!(first.commit(), inspected.commit());
    assert!(
        first
            .package()
            .as_bytes()
            .eq(inspected.package().as_bytes()),
        "snapshot reopen changed authenticated package bytes"
    );

    let mut retry = prepare(&reopened, &key, owner);
    assert!(retry.take_transaction().is_none());
    let repeated = retry
        .finish(None, &reopened, owner, &key.verifying_key())
        .unwrap();
    assert_eq!(first.commit(), repeated.commit());
    assert!(
        first.package().as_bytes().eq(repeated.package().as_bytes()),
        "exact retry regenerated authenticated package bytes"
    );
}

#[test]
fn dropped_and_stale_fresh_plans_never_install_a_record() {
    let key = SigningKey::from_bytes(&[12; 32]);
    let owner = device(6);
    let mut model = ready();
    let before = encode_snapshot_v1(&model).unwrap();
    drop(prepare(&model, &key, owner));
    assert!(model.file_export_intent(operation(1)).is_none());
    assert!(
        before
            .as_bytes()
            .eq(encode_snapshot_v1(&model).unwrap().as_bytes()),
        "dropping a plan changed synthetic state"
    );

    let mut stale = prepare(&model, &key, owner);
    apply(
        &mut model,
        vec![RepositoryMutation::ClaimReplay(handle(90))],
    );
    assert!(model.transact(stale.take_transaction().unwrap()).is_err());
    assert!(model.file_export_intent(operation(1)).is_none());
    assert!(
        stale
            .finish(None, &model, owner, &key.verifying_key())
            .is_err()
    );
}

#[test]
#[allow(clippy::too_many_lines)] // One fixed signed-field rejection matrix.
fn signature_refuses_wrong_key_device_and_each_statement_component() {
    let key = SigningKey::from_bytes(&[13; 32]);
    let owner = device(6);
    let model = ready();
    let original = model.exact_attempt(operation(1), 1).unwrap();
    let bound_context = context(
        FileExportSourceV1::Dm(handle(30)),
        owner,
        &route(),
        original,
    )
    .unwrap();
    let package = SealedState::from_sealed_bytes(&[41; 32]).unwrap();
    let unsigned = FileExportIntentV1::new(
        operation(1),
        FileExportSourceV1::Dm(handle(30)),
        bound_context,
        package.clone(),
        [1; 64],
    )
    .unwrap();
    let generation = model.anchor().generation().get() + 1;
    let signature = key.sign(&statement(&model, generation, owner, &unsigned));
    key.verifying_key()
        .verify_strict(&statement(&model, generation, owner, &unsigned), &signature)
        .unwrap();
    for index in 0..64 {
        let mut altered = signature.to_bytes();
        altered[index] ^= 1;
        assert!(
            key.verifying_key()
                .verify_strict(
                    &statement(&model, generation, owner, &unsigned),
                    &Signature::from_bytes(&altered)
                )
                .is_err()
        );
    }
    assert!(
        SigningKey::from_bytes(&[14; 32])
            .verifying_key()
            .verify_strict(&statement(&model, generation, owner, &unsigned), &signature)
            .is_err()
    );

    let different_profile = RepositoryContractModel::new(
        RepositoryProfile::new(2, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        model.anchor().writer_epoch(),
        AuthenticatedStoreTip::from_opaque_bytes([4; 32]).unwrap(),
    );
    let different_epoch = RepositoryContractModel::new(
        model.profile(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([5; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([4; 32]).unwrap(),
    );
    let changed_intents = [
        FileExportIntentV1::new(
            operation(2),
            unsigned.source(),
            unsigned.context(),
            package.clone(),
            [1; 64],
        )
        .unwrap(),
        FileExportIntentV1::new(
            operation(1),
            FileExportSourceV1::Dm(handle(35)),
            unsigned.context(),
            package.clone(),
            [1; 64],
        )
        .unwrap(),
        FileExportIntentV1::new(
            operation(1),
            unsigned.source(),
            handle(36),
            package.clone(),
            [1; 64],
        )
        .unwrap(),
        FileExportIntentV1::new(
            operation(1),
            unsigned.source(),
            unsigned.context(),
            SealedState::from_sealed_bytes(&[42; 32]).unwrap(),
            [1; 64],
        )
        .unwrap(),
        FileExportIntentV1::new(
            operation(1),
            unsigned.source(),
            unsigned.context(),
            SealedState::from_sealed_bytes(&[41; 33]).unwrap(),
            [1; 64],
        )
        .unwrap(),
    ];
    let changed = [
        statement(&different_profile, generation, owner, &unsigned),
        statement(&different_epoch, generation, owner, &unsigned),
        statement(&model, generation + 1, owner, &unsigned),
        statement(&model, generation, device(8), &unsigned),
    ];
    for value in changed.into_iter().chain(
        changed_intents
            .iter()
            .map(|intent| statement(&model, generation, owner, intent)),
    ) {
        assert!(
            key.verifying_key()
                .verify_strict(&value, &signature)
                .is_err(),
            "changed authorization statement verified"
        );
    }
}

#[test]
fn substituted_signature_and_package_refuse_inspection_and_retry() {
    let key = SigningKey::from_bytes(&[15; 32]);
    let owner = device(6);
    let mut model = ready();
    let original = model.exact_attempt(operation(1), 1).unwrap().clone();
    let bound_context = context(
        FileExportSourceV1::Dm(handle(30)),
        owner,
        &route(),
        &original,
    )
    .unwrap();
    let unrelated = file_package::seal_encrypted_file_package_for_evidence_v1(
        std::slice::from_ref(&submission(operation(2))),
        &route(),
        ExpiryBucket::new(NOW).unwrap(),
    )
    .unwrap();
    let forged = FileExportIntentV1::new(
        operation(1),
        FileExportSourceV1::Dm(handle(30)),
        bound_context,
        SealedState::from_sealed_bytes(unrelated.as_bytes()).unwrap(),
        [61; 64],
    )
    .unwrap();
    apply(
        &mut model,
        vec![RepositoryMutation::RecordFileExportIntent(Box::new(forged))],
    );
    assert!(
        inspect(
            &model,
            model.anchor(),
            operation(1),
            owner,
            &key.verifying_key(),
        )
        .is_err()
    );
    assert!(
        prepare_authenticated(
            &model,
            model.anchor(),
            FileExportSourceV1::Dm(handle(30)),
            owner,
            &key,
            &route(),
            &original,
            NOW,
        )
        .is_err()
    );
}

#[test]
fn expired_or_changed_context_cannot_prepare_but_original_inspection_is_unchanged() {
    let key = SigningKey::from_bytes(&[16; 32]);
    let owner = device(6);
    let mut model = ready();
    let mut plan = prepare(&model, &key, owner);
    let commit = model.transact(plan.take_transaction().unwrap()).unwrap();
    let expected = plan
        .finish(Some(commit), &model, owner, &key.verifying_key())
        .unwrap();
    let source = FileExportSourceV1::Dm(handle(30));
    let original = model.exact_attempt(operation(1), 1).unwrap();
    for now in [0, EXPIRY, EXPIRY + 1] {
        assert!(
            prepare_authenticated(
                &model,
                model.anchor(),
                source,
                owner,
                &key,
                &route(),
                original,
                now
            )
            .is_err()
        );
    }
    // Standard is the only constructible v1 lane; unknown lanes are wire refusals.
    for index in 0..6 {
        let mut changed = route();
        match index {
            0 => changed.recipient_device = device(9),
            1 => changed.recipient_prekey[0] ^= 1,
            2 => changed.route_epoch += 1,
            3 => changed.direction = super::super::RouteDirection::Inbound,
            4 => changed.route_handle = crate::OpaqueRouteHandle::from_bytes([83; 32]),
            _ => changed.expiry = ExpiryBucket::new(EXPIRY + 1).unwrap(),
        }
        assert!(
            prepare_authenticated(
                &model,
                model.anchor(),
                source,
                owner,
                &key,
                &changed,
                original,
                NOW
            )
            .is_err()
        );
    }
    let before = encode_snapshot_v1(&model).unwrap();
    let inspected = inspect(
        &model,
        model.anchor(),
        operation(1),
        owner,
        &key.verifying_key(),
    )
    .unwrap();
    assert_eq!(inspected.commit(), expected.commit());
    assert!(
        inspected
            .package()
            .as_bytes()
            .eq(expected.package().as_bytes()),
        "inspection regenerated bytes"
    );
    assert!(
        before
            .as_bytes()
            .eq(encode_snapshot_v1(&model).unwrap().as_bytes()),
        "refused retry changed state"
    );
}
