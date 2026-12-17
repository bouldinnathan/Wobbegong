//! Maximum authenticated history through actual prompt, controlled model/native I/O.
use super::*;
use crate::integration_evidence::{
    NativeFirstDeviceSessionV1, NativeRecoveredDeviceSessionV1, contact_capacity_fixture,
    initialize_first_device_v1, tests::repository,
};
use wobbegong_secure_client_contract::command::MAX_HISTORY_CHUNK_BYTES_V1;

fn chunked_work(
    f: &mut Fixture,
    invite: &[u8],
    bytes: &[u8],
) -> (
    CoreContactComparisonHandoffV1,
    CoreContactComparisonWorkV1,
    u64,
) {
    f.core
        .install_history_candidate_ingress(&f.handoff)
        .unwrap();
    let mut intake = f
        .core
        .install_contact_comparison_handoff(&f.handoff)
        .unwrap();
    let name = progress(
        f,
        4,
        UntrustedCommandV1::BeginHistoryImport {
            total_bytes: bytes.len().try_into().unwrap(),
        },
        CommandKindV1::BeginHistoryImport,
    );
    let mut number = 5;
    for (index, chunk) in bytes.chunks(MAX_HISTORY_CHUNK_BYTES_V1).enumerate() {
        let same = progress(
            f,
            number,
            UntrustedCommandV1::AppendHistoryImport {
                candidate: history(&name),
                offset: (index * MAX_HISTORY_CHUNK_BYTES_V1).try_into().unwrap(),
                bytes: chunk,
            },
            CommandKindV1::AppendHistoryImport,
        );
        assert_eq!(same, name);
        number += 1;
    }
    assert_eq!(
        progress(
            f,
            number,
            UntrustedCommandV1::FinishHistoryImport {
                candidate: history(&name),
            },
            CommandKindV1::FinishHistoryImport
        ),
        name
    );
    number += 1;
    queue(
        &mut f.core,
        &mut f.client,
        number,
        UntrustedCommandV1::VerifyContact {
            invite,
            history: history(&name),
        },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        number,
        CommandKindV1::VerifyContact,
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = intake.take_request().unwrap();
        work.is_some()
    });
    (intake, work.unwrap(), number)
}

fn prepare_long_prompt(
    f: &mut Fixture,
    intake: &CoreContactComparisonHandoffV1,
    result: &mut NativeProfileContactComparisonV1,
    number: u64,
) -> (
    CoreContactConfirmationHandoffV1,
    NativeProfileContactPromptV1,
) {
    let mut confirmation = f.core.install_contact_confirmation_handoff(intake).unwrap();
    let safety = result
        .with_native_comparison(&f.native, &f.intent, |data| {
            data.candidate().safety_code().to_bytes()
        })
        .unwrap();
    result
        .record_core_completion(&mut f.core, &f.native, &f.intent)
        .unwrap();
    completed(
        &mut f.core,
        &mut f.client,
        number,
        CommandKindV1::VerifyContact,
        ViewKindV1::ContactComparison,
    );
    assert_eq!(
        f.client.consume_view(number),
        Ok(ViewControlResultV1::Queued)
    );
    assert!(
        matches!(event(&mut f.core, &mut f.client), PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number, kind: ViewKindV1::ContactComparison,
    }) if request_number == number)
    );
    let name = f
        .client
        .with_peer_view(number, |view| {
            let UntrustedViewV1::ContactComparison {
                intent,
                safety_code,
            } = view
            else {
                panic!("wrong comparison");
            };
            assert_eq!(*safety_code, &safety);
            *intent.opaque()
        })
        .unwrap()
        .unwrap();
    queue(
        &mut f.core,
        &mut f.client,
        number + 1,
        UntrustedCommandV1::ConfirmContact {
            intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap(),
        },
    );
    accepted(
        &mut f.core,
        &mut f.client,
        number + 1,
        CommandKindV1::ConfirmContact,
    );
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = confirmation.take_request().unwrap();
        work.is_some()
    });
    let ceremony = result
        .prepare_confirmation(&f.native, &f.intent, work.unwrap())
        .unwrap();
    let owner =
        NativeProfileContactPromptV1::prepare_native(ceremony, &f.native, &f.intent).unwrap();
    (confirmation, owner)
}

fn check_native_future_sizes(confirmed: &ConfirmedContact) {
    // Exact compiled future sizes only. These locked sessions are not polled,
    // unlocked or represented as native-custody acceptance.
    let mut first = NativeFirstDeviceSessionV1::locked();
    let future = first.pin_confirmed_contact(confirmed);
    let first_size = std::mem::size_of_val(&future);
    assert!(confirmed.check_operation_backing(first_size).is_ok());
    assert!(
        confirmed.concrete_adapter_bytes(first_size) <= 64 * 1024,
        "first adapters {}",
        confirmed.concrete_adapter_bytes(first_size)
    );
    drop(future);
    let mut recovered = NativeRecoveredDeviceSessionV1::locked();
    let future = recovered.pin_confirmed_contact(confirmed);
    let recovered_size = std::mem::size_of_val(&future);
    assert!(confirmed.check_operation_backing(recovered_size).is_ok());
    assert!(
        confirmed.concrete_adapter_bytes(recovered_size) <= 64 * 1024,
        "recovered adapters {}",
        confirmed.concrete_adapter_bytes(recovered_size)
    );
}

fn prepared_model(
    previous: bool,
    prior: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
) -> RepositoryContractModel {
    let mut model = repository();
    let anchor = model.anchor();
    initialize_first_device_v1(&mut model, anchor, &storage_keys()).unwrap();
    if previous {
        let record = crate::integration_evidence::device_bound_history::seal_pinned_history_record_v2_for_import(prior, &storage_keys()).unwrap();
        let tx = wobbegong_secure_repository::RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            vec![
                wobbegong_secure_repository::RepositoryMutation::ClaimStateAeadNonce(
                    record.history_nonce(),
                ),
                wobbegong_secure_repository::RepositoryMutation::PutPinnedContactHistory {
                    expected_history_digest: None,
                    record,
                },
            ],
        )
        .unwrap();
        model.transact(tx).unwrap();
    }
    model
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/model/renderer only"]
async fn actual_prompt_full_contact_history_fits_original_charges_for_initial_and_update() {
    let _serial = PROFILE_TEST.lock().unwrap();
    // Expensive signed history construction precedes original live deadlines.
    let (prior, candidate) = contact_capacity_fixture::histories();
    for previous in [false, true] {
        let mut model = prepared_model(previous, &prior);
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut time =
            crate::integration_evidence::native_contact_prompt::invite_time::ContactTime::new(
                RealInstant::now() + RealDuration::from_secs(5),
            )
            .unwrap();
        let expiry = time
            .invitation(InviteDirectionV1::Offer)
            .unwrap()
            .expiry_bucket()
            .get();
        let invite = contact_capacity_fixture::invite(&candidate, expiry);
        let (intake, work, number) = chunked_work(&mut f, &invite, candidate.as_bytes());
        let ceiling = Instant::now() + work.remaining().unwrap();
        let mut read = NativeProfileContactReadV1::prepare(
            &f.native,
            &f.intent,
            work,
            InviteDirectionV1::Offer,
            800,
        )
        .unwrap();
        assert!(poll(&mut read, &f).is_pending());
        f.replies.respond_contact_model_before(ceiling, &model);
        let Poll::Ready(Ok(data)) = poll(&mut read, &f) else {
            panic!("missing long comparison")
        };
        assert_eq!(data.previous_history().is_some(), previous);
        let mut result = read.finish(data).unwrap();
        let (confirmation, mut owner) = prepare_long_prompt(&mut f, &intake, &mut result, number);
        owner
            .start_component(&f.native, &f.intent, &desktop(), peer())
            .unwrap();
        finish(&mut f, &mut owner);
        owner
            .begin_commit_component(&f.native, &f.intent, renderer())
            .unwrap();
        assert!(poll_commit(&mut owner, &f).is_pending());
        let request = f.replies.take_confirmed_contact();
        assert!(request.deadline <= ceiling);
        let Command::ConfirmContact(confirmed) = request.command else {
            unreachable!()
        };
        check_native_future_sizes(&confirmed);
        let outcome = model_pin(&confirmed, &mut model);
        assert!(outcome.contract_commit().is_some());
        assert!(
            model_pin(&confirmed, &mut model)
                .contract_commit()
                .is_none()
        );
        assert!(
            request
                .reply
                .send(Ok(Response::PinnedContact(outcome)))
                .is_ok()
        );
        assert!(matches!(poll_commit(&mut owner, &f), Poll::Ready(Ok(()))));
        f.replies.assert_empty();
        owner.cancel();
        assert!(
            matches!(event(&mut f.core, &mut f.client), PeerRequestEventV1::Terminal {
            request_number, command: CommandKindV1::ConfirmContact, completion: CompletionV1::Refused,
            effect: EffectDispositionV1::Indeterminate, refusal: Some(RefusalV1::Indeterminate), ..
        } if request_number == number+1)
        );
        assert_eq!(
            f.client.consume_view(number + 1),
            Ok(ViewControlResultV1::NoView)
        );
        ack(&mut f.core, &mut f.client, number);
        ack(&mut f.core, &mut f.client, number + 1);
        bounded(|| {
            f.core.poll_once().unwrap();
            !owner.is_core_current().unwrap()
        });
        assert!(confirmed.check().is_err());
        assert_eq!(owner.shutdown(), None);
        f.core.close();
        drop((result, confirmation, read, intake, owner));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        drop(confirmed);
        assert!(StoragePoolV1::new().is_ok());
    }
}
