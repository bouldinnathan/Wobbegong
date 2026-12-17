//! Genuine model projections and actual reservations; native restoration is separate.
use super::*;
use crate::integration_evidence::{
    ClientConversationListRequestV1, ClientMessageDraftRequestV1, MessagePageRequestV1,
    MessagePageV1, client_conversation, client_message_draft, message_page,
    native_carrier_admission::tests::{available, isolated},
    native_projection_admission::{ReadOutput, Working},
    native_role_admission,
};

#[test]
fn both_roles_copy_maximum_public_snapshots_under_original_native_work() {
    if isolated(
        "WOBBEGONG_PUBLIC_SNAPSHOT_MAXIMUM_CHILD",
        concat!(
            module_path!(),
            "::both_roles_copy_maximum_public_snapshots_under_original_native_work"
        ),
        "public snapshot maximum copies passed",
    ) {
        return;
    }
    let mut source = local_history_source();
    let contact = verified(&source.owner);
    let (mut target, offer, selection) = target();
    let export = source.export(&offer, &selection);
    let anchor = target.anchor();
    checked(import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        contact,
        &offer,
        &exact_chunks(&export),
        &target_keys(),
    ));
    for (kind, model) in [
        (Kind::First, source.repository),
        (Kind::Recovered, reopened(&target)),
    ] {
        let before = snapshot(&model);
        let mut owner = Owner::restored(kind, &model);
        let work = Working::begin().unwrap();
        restore_maximum_local_owner(&model, &mut owner, &kind.keys(), &work);
        let manifest = publish(
            work.copy_manifest(owner.history().current_manifest().manifest())
                .unwrap(),
        );
        assert_eq!(manifest, *owner.history().current_manifest().manifest());
        assert_eq!(manifest.devices().count(), 64);
        let work = Working::begin().unwrap();
        let history = publish(work.copy_history(owner.history()).unwrap());
        assert_eq!(history.as_bytes(), owner.history().as_bytes());
        assert_eq!(history.transitions().len(), 255);
        assert_eq!(history.current_manifest().manifest(), &manifest);
        assert_eq!(snapshot(&model), before);
        drop(owner);
        assert_eq!(history.transitions().len(), 255);
        assert_eq!(manifest.devices().count(), 64);
        available();
    }
    println!("public snapshot maximum copies passed");
}

#[tokio::test(flavor = "current_thread")]
async fn locked_public_snapshots_preserve_unavailability_with_work_pool_occupied() {
    use crate::integration_evidence::{
        NativeFirstDeviceError, NativeFirstDeviceSessionV1, NativeRecoveredDeviceError,
        NativeRecoveredDeviceSessionV1,
    };
    if isolated(
        "WOBBEGONG_PUBLIC_SNAPSHOT_LOCKED_CHILD",
        concat!(
            module_path!(),
            "::locked_public_snapshots_preserve_unavailability_with_work_pool_occupied"
        ),
        "public snapshot locked precedence passed",
    ) {
        return;
    }
    let work = Working::begin().unwrap();
    let mut first = NativeFirstDeviceSessionV1::locked();
    assert!(matches!(
        first.manifest().await,
        Err(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::Unavailable
        ))
    ));
    assert!(matches!(
        first.identity_history().await,
        Err(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::Unavailable
        ))
    ));
    let mut recovered = NativeRecoveredDeviceSessionV1::locked();
    assert!(matches!(
        recovered.manifest().await,
        Err(NativeRecoveredDeviceError::Endpoint(
            RecoveredDeviceError::Unavailable
        ))
    ));
    assert!(matches!(
        recovered.identity_history().await,
        Err(NativeRecoveredDeviceError::Endpoint(
            RecoveredDeviceError::Unavailable
        ))
    ));
    assert!(native_role_admission::working().is_err());
    drop(work);
    available();
    println!("public snapshot locked precedence passed");
}

#[test]
fn both_roles_rebind_drafts_to_valid_updated_pin_without_changing_body() {
    use crate::integration_evidence::{
        contact_capacity_fixture, recovery_delete::identity_commitment,
    };
    if isolated(
        "WOBBEGONG_PROJECTION_PIN_UPDATE_CHILD",
        concat!(
            module_path!(),
            "::both_roles_rebind_drafts_to_valid_updated_pin_without_changing_body"
        ),
        "projection valid pin update passed",
    ) {
        return;
    }
    let (prior, updated) = contact_capacity_fixture::histories();
    let prior_manifest = prior.current_manifest().manifest().manifest_hash();
    let updated_manifest = updated.current_manifest().manifest().manifest_hash();
    assert_ne!(prior_manifest, updated_manifest);
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let anchor = case.model.anchor();
        checked(retain_pinned_contact_history_v2(
            &mut case.model,
            anchor,
            full_peer_contact(&prior),
            &prior,
            None,
            &kind.keys(),
        ));
        let work = Working::begin().unwrap();
        let conversation = checked(client_conversation::resolve(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            full_peer_contact(&prior),
            &kind.keys(),
        ));
        let conversation = publish(work.bind_conversation(conversation).unwrap());
        let body = "literal\0 é <b>unchanged</b>";
        let pending = checked(ClientMessageDraftRequestV1::new(&conversation, body));
        let work = Working::begin().unwrap();
        let old = checked(client_message_draft::prepare(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            checked(ClientMessageDraftRequestV1::new(&conversation, body)),
            &kind.keys(),
        ));
        let old = publish(work.bind_draft(old).unwrap());
        assert_eq!(old.peer_manifest_hash(), prior_manifest);
        let root = prior.current_manifest().manifest().identity_root();
        let digest = case
            .model
            .pinned_contact_history(checked(identity_commitment(root)))
            .unwrap()
            .history_digest();
        let anchor = case.model.anchor();
        checked(retain_pinned_contact_history_v2(
            &mut case.model,
            anchor,
            full_peer_contact(&updated),
            &updated,
            Some(digest),
            &kind.keys(),
        ));
        case.reopen();
        let before = snapshot(&case.model);
        let work = Working::begin().unwrap();
        let fresh = checked(client_message_draft::prepare(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            pending,
            &kind.keys(),
        ));
        let fresh = publish(work.bind_draft(fresh).unwrap());
        assert_eq!(fresh.peer_manifest_hash(), updated_manifest);
        assert_eq!(old.peer_manifest_hash(), prior_manifest);
        assert_eq!(fresh.author_manifest_hash(), old.author_manifest_hash());
        assert_eq!(fresh.body(), body);
        assert_eq!(old.body(), body);
        assert_eq!(
            fresh.conversation().conversation_id(),
            conversation.conversation_id()
        );
        assert_eq!(fresh.conversation().peer_identity(), root);
        same_snapshot(&case.model, &before);
        available();
    }
    println!("projection valid pin update passed");
}

fn publish<T>(output: ReadOutput<T>) -> T {
    assert!(native_role_admission::working().is_err());
    let value = output.publish().unwrap();
    available();
    value
}

fn assert_messages(messages: &MessagePageV1, case: &Case, packet: &Packet) {
    let count = match case.kind {
        Kind::First => 1,
        Kind::Recovered => 2,
    };
    assert_eq!(messages.messages().len(), count);
    let message = messages
        .messages()
        .iter()
        .find(|m| m.event_id() == packet.event)
        .unwrap();
    assert_eq!(message.body(), BODY);
    assert_eq!(
        message.author_identity(),
        verified(&case.sender.owner).identity_root()
    );
    if matches!(case.kind, Kind::Recovered) {
        let restored = messages
            .messages()
            .iter()
            .find(|m| m.event_id() == EventId::from_bytes([151; 32]))
            .unwrap();
        assert_eq!(restored.body(), "public recovered unlock fixture");
        assert_eq!(
            restored.author_identity(),
            case.owner
                .history()
                .current_manifest()
                .manifest()
                .identity_root()
        );
    }
}

#[test]
fn both_roles_publish_authenticated_typed_projections_under_original_work() {
    if isolated(
        "WOBBEGONG_PROJECTION_MODEL_CHILD",
        concat!(
            module_path!(),
            "::both_roles_publish_authenticated_typed_projections_under_original_work"
        ),
        "authenticated projection publication passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(184, BODY, true);
        checked(case.receive(&case.input(&packet)));
        case.reopen();
        let before = snapshot(&case.model);
        let keys = kind.keys();
        let work = Working::begin().unwrap();
        let catalogue = checked(client_conversation::list(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            &checked(ClientConversationListRequestV1::new(32, None)),
            &keys,
        ));
        let catalogue = publish(work.bind_catalogue(catalogue).unwrap());
        assert_eq!(catalogue.conversations().len(), 1);
        assert_eq!(
            catalogue.conversations()[0].peer_identity(),
            verified(&case.sender.owner).identity_root()
        );

        let work = Working::begin().unwrap();
        let conversation = checked(client_conversation::resolve(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            verified(&case.sender.owner),
            &keys,
        ));
        let conversation = publish(work.bind_conversation(conversation).unwrap());
        assert_eq!(
            conversation.conversation_id(),
            catalogue.conversations()[0].conversation_id()
        );
        let literal = "é".repeat(crate::MAX_TEXT_BODY_BYTES / 2);
        assert_eq!(literal.len(), crate::MAX_TEXT_BODY_BYTES);
        let work = Working::begin().unwrap();
        let draft = checked(client_message_draft::prepare(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            checked(ClientMessageDraftRequestV1::new(&conversation, &literal)),
            &keys,
        ));
        let draft = publish(work.bind_draft(draft).unwrap());
        assert_eq!(draft.body(), literal);
        assert_eq!(
            draft.author_manifest_hash(),
            case.owner
                .history()
                .current_manifest()
                .manifest()
                .manifest_hash()
        );
        assert_eq!(
            draft.peer_manifest_hash(),
            case.sender.owner.manifest().unwrap().manifest_hash()
        );

        let work = Working::begin().unwrap();
        let messages = checked(message_page::read(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            &checked(MessagePageRequestV1::new(
                ConversationId::from_bytes([41; 32]),
                64,
                None,
            )),
            &keys,
        ));
        let messages = publish(work.bind_messages(messages).unwrap());
        assert_messages(&messages, &case, &packet);
        same_snapshot(&case.model, &before);
    }
    println!("authenticated projection publication passed");
}

fn drift_keys(kind: Kind, wrong: bool) -> EvidenceStorageKeys<'static> {
    match (kind, wrong) {
        (Kind::First, true) => target_keys(),
        (Kind::Recovered, true) => storage_keys(),
        (_, false) => kind.keys(),
    }
}

fn assert_bound_refusal(
    case: &Case,
    anchor: StoreAnchor,
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
    conversation: &crate::integration_evidence::ClientConversationV1,
) {
    assert!(
        client_message_draft::prepare(
            &case.model,
            anchor,
            history,
            device,
            checked(ClientMessageDraftRequestV1::new(
                conversation,
                "literal refusal fixture"
            )),
            keys,
        )
        .is_err()
    );
    assert!(
        message_page::read(
            &case.model,
            anchor,
            history,
            device,
            &checked(MessagePageRequestV1::for_conversation(
                conversation,
                64,
                None
            )),
            keys,
        )
        .is_err()
    );
    assert!(native_role_admission::working().is_err());
}

#[test]
fn both_roles_refuse_projection_authentication_drift_without_mutation_or_leaks() {
    if isolated(
        "WOBBEGONG_PROJECTION_REFUSAL_CHILD",
        concat!(
            module_path!(),
            "::both_roles_refuse_projection_authentication_drift_without_mutation_or_leaks"
        ),
        "authenticated projection refusal passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let case = Case::new(kind);
        let before = snapshot(&case.model);
        let unrelated = Source::new();
        let conversation = checked(client_conversation::resolve(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            verified(&case.sender.owner),
            &kind.keys(),
        ));
        for fault in 0..3 {
            let anchor = if fault == 0 {
                unrelated.repository.anchor()
            } else {
                case.model.anchor()
            };
            let keys = drift_keys(kind, fault == 1);
            let history = if fault == 2 {
                case.sender.owner.identity_history().unwrap()
            } else {
                case.owner.history()
            };
            let device = case.owner.device();
            let work = Working::begin().unwrap();
            assert!(
                client_conversation::list(
                    &case.model,
                    anchor,
                    history,
                    device,
                    &checked(ClientConversationListRequestV1::new(32, None)),
                    &keys,
                )
                .is_err()
            );
            assert!(
                client_conversation::resolve(
                    &case.model,
                    anchor,
                    history,
                    device,
                    verified(&case.sender.owner),
                    &keys,
                )
                .is_err()
            );
            assert_bound_refusal(&case, anchor, history, device, &keys, &conversation);
            drop(work);
            available();
            same_snapshot(&case.model, &before);
        }
        // List/resolve take the actual restored native device as a precondition.
        // Existing descriptors must reject a different device at bound reads.
        let work = Working::begin().unwrap();
        assert_bound_refusal(
            &case,
            case.model.anchor(),
            case.owner.history(),
            case.sender.owner.local_device().unwrap(),
            &kind.keys(),
            &conversation,
        );
        drop(work);
        available();
        same_snapshot(&case.model, &before);
    }
    println!("authenticated projection refusal passed");
}

fn projection_case(kind: Kind) -> Case {
    let mut case = Case::new(kind);
    let packet = case.send(185, BODY, true);
    checked(case.receive(&case.input(&packet)));
    case.reopen();
    case
}

fn projection_catalogue(
    case: &Case,
) -> Result<crate::integration_evidence::ClientConversationListV1, EndpointError> {
    client_conversation::list(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        &ClientConversationListRequestV1::new(32, None)?,
        &case.kind.keys(),
    )
}

fn projection_conversation(
    case: &Case,
) -> Result<crate::integration_evidence::ClientConversationV1, EndpointError> {
    client_conversation::resolve(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        verified(&case.sender.owner),
        &case.kind.keys(),
    )
}

fn projection_draft(
    case: &Case,
) -> Result<crate::integration_evidence::ClientMessageDraftV1, EndpointError> {
    let conversation = projection_conversation(case)?;
    client_message_draft::prepare(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        ClientMessageDraftRequestV1::new(
            &conversation,
            &"é".repeat(crate::MAX_TEXT_BODY_BYTES / 2),
        )?,
        &case.kind.keys(),
    )
}

fn projection_messages(case: &Case) -> Result<MessagePageV1, EndpointError> {
    message_page::read(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        &MessagePageRequestV1::new(ConversationId::from_bytes([41; 32]), 64, None)?,
        &case.kind.keys(),
    )
}

fn reject_catalogue_capacity(case: &Case, limit: usize) {
    let work = Working::begin().unwrap();
    let mut page = projection_catalogue(case).unwrap();
    let identities: Vec<_> = page
        .conversations()
        .iter()
        .map(crate::integration_evidence::ClientConversationV1::peer_identity)
        .collect();
    assert_eq!(identities.len(), 1);
    assert!(page.native_backing_bound().unwrap() < limit);
    page.native_grow_backing_for_test(
        limit / size_of::<crate::integration_evidence::ClientConversationV1>() + 1,
    );
    assert_eq!(
        page.conversations()
            .iter()
            .map(crate::integration_evidence::ClientConversationV1::peer_identity)
            .collect::<Vec<_>>(),
        identities
    );
    assert!(page.native_backing_bound().unwrap() > limit);
    assert!(work.bind_catalogue(page).is_err());
    available();
}

fn reject_draft_capacity(case: &Case, limit: usize) {
    let work = Working::begin().unwrap();
    let mut draft = projection_draft(case).unwrap();
    let body = draft.body().to_owned();
    assert_eq!(body.len(), crate::MAX_TEXT_BODY_BYTES);
    assert!(draft.native_backing_bound().unwrap() < limit);
    draft.native_grow_backing_for_test(limit + 1);
    assert_eq!(draft.body(), body);
    assert!(draft.native_backing_bound().unwrap() > limit);
    assert!(work.bind_draft(draft).is_err());
    available();
}

fn reject_message_capacity(case: &Case, limit: usize) {
    let messages = projection_messages(case).unwrap();
    let expected: Vec<_> = messages
        .messages()
        .iter()
        .map(|m| (m.event_id(), m.body().to_owned()))
        .collect();
    assert_eq!(
        expected.len(),
        if matches!(case.kind, Kind::First) {
            1
        } else {
            2
        }
    );
    drop(messages);
    // None targets vector allocation; each Some index targets that actual body.
    for index in std::iter::once(None).chain((0..expected.len()).map(Some)) {
        let work = Working::begin().unwrap();
        let mut page = projection_messages(case).unwrap();
        assert!(page.native_backing_bound().unwrap() < limit);
        if let Some(index) = index {
            page.native_grow_body_for_test(index, limit + 1);
        } else {
            page.native_grow_vector_for_test(
                limit / size_of::<crate::integration_evidence::StoredMessageV1>() + 1,
            );
        }
        assert_eq!(
            page.messages()
                .iter()
                .map(|m| (m.event_id(), m.body().to_owned()))
                .collect::<Vec<_>>(),
            expected
        );
        assert!(page.native_backing_bound().unwrap() > limit);
        assert!(work.bind_messages(page).is_err());
        available();
    }
}

#[test]
fn both_roles_count_spare_projection_capacity_without_payload_growth() {
    if isolated(
        "WOBBEGONG_PROJECTION_CAPACITY_CHILD",
        concat!(
            module_path!(),
            "::both_roles_count_spare_projection_capacity_without_payload_growth"
        ),
        "actual projection capacity passed",
    ) {
        return;
    }
    let limit = crate::integration_evidence::restored_roles::projection_output_limit().unwrap();
    for kind in [Kind::First, Kind::Recovered] {
        let case = projection_case(kind);
        let before = snapshot(&case.model);
        reject_catalogue_capacity(&case, limit);
        reject_draft_capacity(&case, limit);
        reject_message_capacity(&case, limit);
        same_snapshot(&case.model, &before);
    }
    println!("actual projection capacity passed");
}

#[test]
fn both_roles_cancel_real_projection_results_and_release_original_work() {
    use crate::integration_evidence::native_carrier_admission::tests::cancellation;
    if isolated(
        "WOBBEGONG_PROJECTION_TYPED_CANCELLATION_CHILD",
        concat!(
            module_path!(),
            "::both_roles_cancel_real_projection_results_and_release_original_work"
        ),
        "typed projection cancellation passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let case = projection_case(kind);
        let before = snapshot(&case.model);
        cancellation(|| {
            let work = Working::begin()?;
            work.bind_catalogue(projection_catalogue(&case)?)
        });
        cancellation(|| {
            let work = Working::begin()?;
            work.bind_conversation(projection_conversation(&case)?)
        });
        cancellation(|| {
            let work = Working::begin()?;
            work.bind_draft(projection_draft(&case)?)
        });
        cancellation(|| {
            let work = Working::begin()?;
            work.bind_messages(projection_messages(&case)?)
        });
        same_snapshot(&case.model, &before);
    }
    println!("typed projection cancellation passed");
}

fn restore_projection_owner(
    case: &mut Case,
    anchor: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    work: &Working,
) -> Result<(), EndpointError> {
    match &mut case.owner {
        Owner::First(owner) => {
            let current = crate::integration_evidence::first_device::native_custody::restore_projection_roles(
                &case.model, anchor, keys, work,
            ).map_err(|_| EndpointError::InvalidSessionState)?;
            owner.unlocked = Some(current);
        }
        Owner::Recovered(owner) => {
            crate::integration_evidence::device_bound_recovery::install_native_projection_for_test(
                owner,
                &case.model,
                anchor,
                keys,
                work,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
        }
    }
    Ok(())
}

#[test]
fn both_roles_restore_projection_roles_with_original_work_and_retained_capacity() {
    if isolated(
        "WOBBEGONG_PROJECTION_RESTORATION_CHILD",
        concat!(
            module_path!(),
            "::both_roles_restore_projection_roles_with_original_work_and_retained_capacity"
        ),
        "projection native restoration passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = projection_case(kind);
        let before = snapshot(&case.model);
        let history = case.owner.history().as_bytes().to_vec();
        let device = case.owner.device();
        let anchor = case.model.anchor();
        let keys = kind.keys();
        let work = Working::begin().unwrap();
        let mut held: Vec<_> = (0..8).map(|_| work.retained().unwrap()).collect();
        assert!(restore_projection_owner(&mut case, anchor, &keys, &work).is_err());
        assert_eq!(case.owner.history().as_bytes(), history);
        assert!(native_role_admission::working().is_err());
        drop(held.pop());
        let other = Source::new();
        assert!(
            restore_projection_owner(&mut case, other.repository.anchor(), &keys, &work).is_err()
        );
        assert!(
            restore_projection_owner(&mut case, anchor, &drift_keys(kind, true), &work).is_err()
        );
        // Refused restoration releases its temporary retained slot under the
        // still-held original work; seven external slots remain occupied.
        assert!(work.retained().is_ok());
        restore_projection_owner(&mut case, anchor, &keys, &work).unwrap();
        assert_eq!(case.owner.history().as_bytes(), history);
        assert_eq!(case.owner.device(), device);
        assert!(work.retained().is_err());
        // A replacement must reserve before decode, even with valid old roles.
        assert!(restore_projection_owner(&mut case, anchor, &keys, &work).is_err());
        drop(held);
        restore_projection_owner(&mut case, anchor, &keys, &work).unwrap();
        let output = work
            .bind_catalogue(projection_catalogue(&case).unwrap())
            .unwrap();
        assert!(native_role_admission::working().is_err());
        let catalogue = publish(output);
        assert_eq!(catalogue.conversations().len(), 1);
        let work = Working::begin().unwrap();
        let held: Vec<_> = (0..7).map(|_| work.retained().unwrap()).collect();
        assert!(work.retained().is_err());
        case.owner.lock();
        assert!(work.retained().is_ok());
        drop(held);
        drop(work);
        available();
        same_snapshot(&case.model, &before);
    }
    println!("projection native restoration passed");
}

fn reserved_source_page(source: &Source, query: &MessagePageRequestV1) -> MessagePageV1 {
    let work = Working::begin().unwrap();
    let page = checked(message_page::read(
        &source.repository,
        source.repository.anchor(),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
        query,
        &storage_keys(),
    ));
    assert!(native_role_admission::working().is_err());
    publish(work.bind_messages(page).unwrap())
}

#[test]
fn projection_count_and_scan_limits_preserve_exact_cursor_progress() {
    use crate::integration_evidence::{MAX_MESSAGE_PAGE_ITEMS_V1, MAX_MESSAGE_PAGE_SCAN_V1};
    if isolated(
        "WOBBEGONG_PROJECTION_PAGE_COUNT_CHILD",
        concat!(
            module_path!(),
            "::projection_count_and_scan_limits_preserve_exact_cursor_progress"
        ),
        "projection count and scan passed",
    ) {
        return;
    }
    assert_eq!(MAX_MESSAGE_PAGE_ITEMS_V1, 64);
    assert_eq!(MAX_MESSAGE_PAGE_SCAN_V1, 128);
    let mut source = Source::new();
    for id in 1..=130 {
        source.live(id, BODY, true);
    }
    let before = snapshot(&source.repository);
    let mut cursor = None;
    let mut ids = Vec::new();
    for count in [64, 64, 2] {
        let query = checked(MessagePageRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            64,
            cursor,
        ));
        let mut page = reserved_source_page(&source, &query);
        assert_eq!(page.messages().len(), count);
        assert!(page.messages().iter().all(|item| item.body() == BODY));
        ids.extend(
            page.messages()
                .iter()
                .map(|item| item.event_id().to_bytes()[0]),
        );
        cursor = page.take_next_cursor();
        assert!(page.take_next_cursor().is_none());
    }
    assert_eq!(ids, (1..=130).collect::<Vec<u8>>());
    assert!(cursor.is_none());
    let other = ConversationId::from_bytes([42; 32]);
    let mut first = reserved_source_page(
        &source,
        &checked(MessagePageRequestV1::new(other, 64, None)),
    );
    assert!(first.messages().is_empty());
    assert_eq!(first.plaintext_bytes(), 0);
    let next = first.take_next_cursor().unwrap();
    let mut second = reserved_source_page(
        &source,
        &checked(MessagePageRequestV1::new(other, 64, Some(next))),
    );
    assert!(second.messages().is_empty());
    assert_eq!(second.plaintext_bytes(), 0);
    assert!(second.take_next_cursor().is_none());
    same_snapshot(&source.repository, &before);
    println!("projection count and scan passed");
}

#[test]
fn projection_byte_limit_preserves_utf8_and_deferred_candidate() {
    use crate::integration_evidence::MAX_MESSAGE_PAGE_BYTES_V1;
    if isolated(
        "WOBBEGONG_PROJECTION_PAGE_BYTES_CHILD",
        concat!(
            module_path!(),
            "::projection_byte_limit_preserves_utf8_and_deferred_candidate"
        ),
        "projection byte limit passed",
    ) {
        return;
    }
    assert_eq!(MAX_MESSAGE_PAGE_BYTES_V1, 48 * 1024);
    let mut source = Source::new();
    let body = "界".repeat(2730);
    for id in 31..38 {
        source.live(id, &body, true);
    }
    let before = snapshot(&source.repository);
    let mut cursor = None;
    let mut ids = Vec::new();
    for count in [5, 2] {
        let query = checked(MessagePageRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            64,
            cursor,
        ));
        let mut page = reserved_source_page(&source, &query);
        assert_eq!(page.messages().len(), count);
        assert!(page.plaintext_bytes() <= MAX_MESSAGE_PAGE_BYTES_V1);
        assert!(page.messages().iter().all(|item| item.body() == body));
        ids.extend(
            page.messages()
                .iter()
                .map(|item| item.event_id().to_bytes()[0]),
        );
        cursor = page.take_next_cursor();
    }
    assert_eq!(ids, (31..38).collect::<Vec<u8>>());
    assert!(cursor.is_none());
    same_snapshot(&source.repository, &before);
    println!("projection byte limit passed");
}

#[test]
fn both_projection_catalogues_continue_at_item_limit_after_reopen() {
    use crate::integration_evidence::{
        ClientConversationV1, MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1,
        MAX_CLIENT_CONVERSATION_ITEMS_V1, recovery_delete::identity_commitment,
    };
    if isolated(
        "WOBBEGONG_PROJECTION_CATALOGUE_CHILD",
        concat!(
            module_path!(),
            "::both_projection_catalogues_continue_at_item_limit_after_reopen"
        ),
        "projection catalogue item limit passed",
    ) {
        return;
    }
    assert_eq!(MAX_CLIENT_CONVERSATION_ITEMS_V1, 32);
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let root = verified(&case.sender.owner).identity_root();
        let mut expected =
            std::collections::BTreeMap::from([(checked(identity_commitment(root)), root)]);
        for _ in 0..32 {
            let peer = Source::new();
            let contact = verified(&peer.owner);
            let root = contact.identity_root();
            let anchor = case.model.anchor();
            checked(retain_pinned_contact_history_v2(
                &mut case.model,
                anchor,
                contact,
                peer.owner.identity_history().unwrap(),
                None,
                &kind.keys(),
            ));
            assert!(
                expected
                    .insert(checked(identity_commitment(root)), root)
                    .is_none()
            );
        }
        assert_eq!(expected.len(), 33);
        case.reopen();
        let before = snapshot(&case.model);
        let work = Working::begin().unwrap();
        let mut first = publish(
            work.bind_catalogue(projection_catalogue(&case).unwrap())
                .unwrap(),
        );
        assert_eq!(first.conversations().len(), 32);
        assert!(first.history_bytes() <= MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1);
        let cursor = first.take_next_cursor().unwrap();
        assert!(first.take_next_cursor().is_none());
        case.reopen();
        let work = Working::begin().unwrap();
        let query = checked(ClientConversationListRequestV1::new(32, Some(cursor)));
        let second = checked(client_conversation::list(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            &query,
            &kind.keys(),
        ));
        let mut second = publish(work.bind_catalogue(second).unwrap());
        assert_eq!(second.conversations().len(), 1);
        assert!(second.take_next_cursor().is_none());
        let roots: Vec<_> = first
            .conversations()
            .iter()
            .chain(second.conversations())
            .map(ClientConversationV1::peer_identity)
            .collect();
        assert_eq!(roots, expected.into_values().collect::<Vec<_>>());
        same_snapshot(&case.model, &before);
    }
    println!("projection catalogue item limit passed");
}

fn full_peer_contact(history: &CanonicalIdentityHistoryV2) -> VerifiedContact {
    use crate::integration_evidence::{
        contact_capacity_fixture, decode_canonical_contact_invite_v1,
    };
    use wobbegong_secure_identity::{InviteDirectionV1, verify_expiring_contact_v1};
    let bytes = contact_capacity_fixture::invite(history, 900);
    let invite = decode_canonical_contact_invite_v1(
        &bytes,
        crate::integration_evidence::MAX_CONTACT_INVITE_BYTES_V1,
    )
    .unwrap()
    .to_invite();
    let root = history.current_manifest().manifest().identity_root();
    verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        800,
    )
    .unwrap()
}

fn project_full_peer(case: &Case, history: &CanonicalIdentityHistoryV2) {
    let peer = history.current_manifest().manifest();
    let work = Working::begin().unwrap();
    let catalogue = publish(
        work.bind_catalogue(projection_catalogue(case).unwrap())
            .unwrap(),
    );
    assert_eq!(catalogue.conversations().len(), 2);
    assert!(catalogue.history_bytes() > history.as_bytes().len());
    assert!(
        catalogue
            .conversations()
            .iter()
            .any(|c| c.peer_identity() == peer.identity_root())
    );
    let work = Working::begin().unwrap();
    let conversation = checked(client_conversation::resolve(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        full_peer_contact(history),
        &case.kind.keys(),
    ));
    let conversation = publish(work.bind_conversation(conversation).unwrap());
    assert_eq!(conversation.peer_identity(), peer.identity_root());
    let body = "é".repeat(crate::MAX_TEXT_BODY_BYTES / 2);
    let work = Working::begin().unwrap();
    let draft = checked(client_message_draft::prepare(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        checked(ClientMessageDraftRequestV1::new(&conversation, &body)),
        &case.kind.keys(),
    ));
    let draft = publish(work.bind_draft(draft).unwrap());
    assert_eq!(draft.body(), body);
    assert_eq!(draft.peer_manifest_hash(), peer.manifest_hash());
    let work = Working::begin().unwrap();
    let query = checked(MessagePageRequestV1::for_conversation(
        &conversation,
        64,
        None,
    ));
    let messages = checked(message_page::read(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        &query,
        &case.kind.keys(),
    ));
    let mut messages = publish(work.bind_messages(messages).unwrap());
    assert!(messages.messages().is_empty());
    assert!(messages.take_next_cursor().is_none());
}

#[test]
fn both_projection_roles_accept_maximum_authenticated_peer_history() {
    use crate::integration_evidence::contact_capacity_fixture;
    if isolated(
        "WOBBEGONG_PROJECTION_FULL_PEER_CHILD",
        concat!(
            module_path!(),
            "::both_projection_roles_accept_maximum_authenticated_peer_history"
        ),
        "projection full peer passed",
    ) {
        return;
    }
    let (_, history) = contact_capacity_fixture::histories();
    assert_eq!(history.transitions().len(), 255);
    assert_eq!(history.current_manifest().manifest().devices().count(), 64);
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let anchor = case.model.anchor();
        checked(retain_pinned_contact_history_v2(
            &mut case.model,
            anchor,
            full_peer_contact(&history),
            &history,
            None,
            &kind.keys(),
        ));
        case.reopen();
        let before = snapshot(&case.model);
        project_full_peer(&case, &history);
        same_snapshot(&case.model, &before);
    }
    println!("projection full peer passed");
}

fn reserved_case_page(case: &Case, query: &MessagePageRequestV1) -> MessagePageV1 {
    let work = Working::begin().unwrap();
    let page = checked(message_page::read(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        query,
        &case.kind.keys(),
    ));
    publish(work.bind_messages(page).unwrap())
}

fn check_recovered_page(
    case: &Case,
    page: &MessagePageV1,
    body: &str,
    ids: &mut std::collections::BTreeSet<[u8; 32]>,
) -> usize {
    let mut incoming = 0;
    for item in page.messages() {
        assert!(ids.insert(item.event_id().to_bytes()));
        if item.event_id() == EventId::from_bytes([151; 32]) {
            assert_eq!(item.body(), "public recovered unlock fixture");
            assert_eq!(
                item.author_identity(),
                case.owner
                    .history()
                    .current_manifest()
                    .manifest()
                    .identity_root()
            );
        } else {
            assert_eq!(item.body(), body);
            assert_eq!(
                item.author_identity(),
                verified(&case.sender.owner).identity_root()
            );
            assert_eq!(
                item.author_device(),
                case.sender.owner.local_device().unwrap()
            );
            incoming += 1;
        }
    }
    incoming
}

#[test]
fn recovered_projection_count_and_scan_preserve_incoming_and_recovered_events() {
    if isolated(
        "WOBBEGONG_PROJECTION_RECOVERED_COUNT_CHILD",
        concat!(
            module_path!(),
            "::recovered_projection_count_and_scan_preserve_incoming_and_recovered_events"
        ),
        "recovered projection count and scan passed",
    ) {
        return;
    }
    let mut case = Case::new(Kind::Recovered);
    for id in 1..=130 {
        let packet = case.send(id, BODY, id == 1);
        checked(case.receive(&case.input(&packet)));
    }
    case.reopen();
    let before = snapshot(&case.model);
    let mut cursor = None;
    let mut ids = std::collections::BTreeSet::new();
    for count in [64, 64, 3] {
        let query = checked(MessagePageRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            64,
            cursor,
        ));
        let mut page = reserved_case_page(&case, &query);
        assert_eq!(page.messages().len(), count);
        check_recovered_page(&case, &page, BODY, &mut ids);
        cursor = page.take_next_cursor();
        assert!(page.take_next_cursor().is_none());
    }
    assert!(cursor.is_none());
    let expected: std::collections::BTreeSet<_> =
        (1..=130).chain([151]).map(|id| [id; 32]).collect();
    assert_eq!(ids, expected);
    let other = ConversationId::from_bytes([42; 32]);
    let mut first = reserved_case_page(&case, &checked(MessagePageRequestV1::new(other, 64, None)));
    assert!(first.messages().is_empty());
    assert_eq!(first.plaintext_bytes(), 0);
    let next = first.take_next_cursor().unwrap();
    let mut second = reserved_case_page(
        &case,
        &checked(MessagePageRequestV1::new(other, 64, Some(next))),
    );
    assert!(second.messages().is_empty());
    assert_eq!(second.plaintext_bytes(), 0);
    assert!(second.take_next_cursor().is_none());
    same_snapshot(&case.model, &before);
    println!("recovered projection count and scan passed");
}

#[test]
fn recovered_projection_byte_limit_preserves_large_incoming_and_small_recovered_body() {
    use crate::integration_evidence::MAX_MESSAGE_PAGE_BYTES_V1;
    static LARGE_BODY: [u8; 8190] = [b'x'; 8190];
    if isolated(
        "WOBBEGONG_PROJECTION_RECOVERED_BYTES_CHILD",
        concat!(
            module_path!(),
            "::recovered_projection_byte_limit_preserves_large_incoming_and_small_recovered_body"
        ),
        "recovered projection byte limit passed",
    ) {
        return;
    }
    let body = std::str::from_utf8(&LARGE_BODY).unwrap();
    let mut case = Case::new(Kind::Recovered);
    for id in 31..38 {
        let packet = case.send(id, body, id == 31);
        checked(case.receive(&case.input(&packet)));
    }
    case.reopen();
    let before = snapshot(&case.model);
    let mut cursor = None;
    let mut ids = std::collections::BTreeSet::new();
    for large_count in [5, 2] {
        let query = checked(MessagePageRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            64,
            cursor,
        ));
        let mut page = reserved_case_page(&case, &query);
        assert!(page.plaintext_bytes() <= MAX_MESSAGE_PAGE_BYTES_V1);
        assert_eq!(
            check_recovered_page(&case, &page, body, &mut ids),
            large_count
        );
        cursor = page.take_next_cursor();
    }
    assert!(cursor.is_none());
    let expected: std::collections::BTreeSet<_> =
        (31..38).chain([151]).map(|id| [id; 32]).collect();
    assert_eq!(ids, expected);
    same_snapshot(&case.model, &before);
    println!("recovered projection byte limit passed");
}

fn seeded_full_peer_contact(history: &CanonicalIdentityHistoryV2, seed: u8) -> VerifiedContact {
    use ed25519_dalek::Signer;
    use wobbegong_secure_identity::{
        ExpiringContactInviteV1, InviteDirectionV1, expiring_contact_invite_statement_v1,
        verify_expiring_contact_v1,
    };
    let root = history.current_manifest().manifest().identity_root();
    let direction = InviteDirectionV1::Offer;
    let statement = expiring_contact_invite_statement_v1(root, [0x71; 32], 900, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        900,
        direction,
        crate::integration_evidence::tests::signing(seed)
            .sign(&statement)
            .to_bytes(),
    )
    .unwrap();
    verify_expiring_contact_v1(root, root.safety_code(), &invite, direction, 800).unwrap()
}

fn check_catalogue_byte_pages(case: &mut Case) {
    use crate::integration_evidence::device_bound_history::open_pinned_history_record_v2;
    use crate::integration_evidence::{
        ClientConversationV1, MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1,
    };
    let budget = MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1;
    assert_eq!(budget, 512 * 1024);
    let records: Vec<_> = case.model.pinned_contact_histories().collect();
    let costs: Vec<_> = records
        .iter()
        .map(|r| r.sealed_history().as_bytes().len())
        .collect();
    assert!(costs.iter().all(|cost| *cost < budget));
    assert!(costs.iter().sum::<usize>() > budget);
    let expected: Vec<_> = records
        .iter()
        .map(|r| {
            checked(open_pinned_history_record_v2(
                &case.model,
                r,
                &case.kind.keys(),
            ))
            .current_manifest()
            .manifest()
            .identity_root()
        })
        .collect();
    let mut prefix_bytes = 0;
    let mut split = 0;
    for cost in &costs {
        if prefix_bytes + cost > budget {
            break;
        }
        prefix_bytes += cost;
        split += 1;
    }
    assert!(split > 0 && split < records.len() && split < 32);
    assert!(prefix_bytes + costs[split] > budget);
    let before = snapshot(&case.model);
    let work = Working::begin().unwrap();
    let mut first = publish(
        work.bind_catalogue(projection_catalogue(case).unwrap())
            .unwrap(),
    );
    assert_eq!(first.history_bytes(), prefix_bytes);
    assert_eq!(first.conversations().len(), split);
    let cursor = first.take_next_cursor().unwrap();
    assert!(first.take_next_cursor().is_none());
    case.reopen();
    let work = Working::begin().unwrap();
    let query = checked(ClientConversationListRequestV1::new(32, Some(cursor)));
    let second = checked(client_conversation::list(
        &case.model,
        case.model.anchor(),
        case.owner.history(),
        case.owner.device(),
        &query,
        &case.kind.keys(),
    ));
    let mut second = publish(work.bind_catalogue(second).unwrap());
    assert_eq!(second.history_bytes(), costs[split..].iter().sum::<usize>());
    assert!(second.history_bytes() <= budget);
    assert_eq!(second.conversations().len(), expected.len() - split);
    assert!(second.take_next_cursor().is_none());
    let actual: Vec<_> = first
        .conversations()
        .iter()
        .chain(second.conversations())
        .map(ClientConversationV1::peer_identity)
        .collect();
    assert_eq!(actual, expected);
    same_snapshot(&case.model, &before);
}

#[test]
fn both_projection_catalogues_continue_at_actual_history_byte_limit() {
    use crate::integration_evidence::contact_capacity_fixture;
    if isolated(
        "WOBBEGONG_PROJECTION_CATALOGUE_BYTES_CHILD",
        concat!(
            module_path!(),
            "::both_projection_catalogues_continue_at_actual_history_byte_limit"
        ),
        "projection catalogue byte limit passed",
    ) {
        return;
    }
    let histories: Vec<_> = (101..109)
        .map(|seed| {
            let (_, history) = contact_capacity_fixture::histories_for_root(seed);
            assert_eq!(history.transitions().len(), 255);
            assert_eq!(history.current_manifest().manifest().devices().count(), 64);
            (seed, history)
        })
        .collect();
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        for (seed, history) in &histories {
            let anchor = case.model.anchor();
            checked(retain_pinned_contact_history_v2(
                &mut case.model,
                anchor,
                seeded_full_peer_contact(history, *seed),
                history,
                None,
                &kind.keys(),
            ));
        }
        case.reopen();
        check_catalogue_byte_pages(&mut case);
    }
    println!("projection catalogue byte limit passed");
}

fn local_history_before_final_enrollment(source: &Source) -> CanonicalIdentityHistoryV2 {
    use crate::integration_evidence::contact_capacity_fixture;
    use wobbegong_secure_identity::{
        DeviceBoundManifestV1, TransitionAction, apply_device_transition_v3,
    };
    let genesis = DeviceBoundManifestV1::from_genesis(source.owner.manifest().unwrap()).unwrap();
    let mut current = genesis.clone();
    let mut transitions = Vec::new();
    for index in 0..254 {
        let action = if index < 62 {
            TransitionAction::Enroll(Box::new(contact_capacity_fixture::credential(index)))
        } else {
            TransitionAction::SetRecoveryCapable {
                device_id: DeviceId::from_bytes([72; 32]),
                capable: index % 2 == 0,
            }
        };
        let manifest = current.manifest();
        let unsigned = DeviceTransitionV3::from_signed_parts(
            manifest.identity_root(),
            manifest.generation() + 1,
            manifest.manifest_hash(),
            source.owner.local_device().unwrap(),
            action,
            [0; 64],
            [0; 64],
        );
        let (recovery, author) = enrollment_signatures(&source.owner, &unsigned);
        let signed = DeviceTransitionV3::from_signed_parts(
            unsigned.identity_root(),
            unsigned.generation(),
            unsigned.predecessor(),
            unsigned.authorizing_device(),
            unsigned.action().clone(),
            recovery,
            author,
        );
        current = apply_device_transition_v3(&current, &signed).unwrap();
        transitions.push(signed);
    }
    let history = encode_identity_history_v2(&genesis, &transitions).unwrap();
    assert_eq!(history.transitions().len(), 254);
    assert_eq!(history.current_manifest().manifest().devices().count(), 63);
    history
}

fn local_history_source() -> Source {
    let source = Source::new();
    let history = local_history_before_final_enrollment(&source);
    let held = source.owner.unlocked.as_ref().unwrap();
    let manifest = history.current_manifest().manifest();
    let keys = storage_keys();
    let mut model = repository();
    let predecessor = manifest
        .predecessor()
        .map(|hash| OpaqueStateHandle::from_opaque_bytes(hash.to_bytes()).unwrap());
    let (sealed_manifest, manifest_nonce, digest) = checked(seal_identity_manifest(
        manifest,
        predecessor,
        held.roles.device,
        &keys,
    ));
    let identity = checked(identity_commitment(manifest.identity_root()));
    let device = checked(device_commitment(held.roles.device));
    let (plaintext, authority_nonce) = checked(encode_private(
        &held.roles,
        &model.anchor().writer_epoch().as_bytes(),
        &keys,
    ));
    let private_nonce = checked(state_aead_nonce());
    let sealed_private = checked(sealed_state(&checked(aead_seal(
        keys.ratchet,
        private_nonce.as_bytes(),
        &plaintext,
        &device_secrets_aad(identity, device, manifest.generation(), digest, predecessor),
    ))));
    let identity = checked(IdentityStateRecord::new(
        identity,
        device,
        manifest.generation(),
        digest,
        predecessor,
        sealed_manifest,
        sealed_private,
        manifest_nonce,
        private_nonce,
    ));
    let history = checked(seal_identity_history_record_v2(&history, &keys));
    let mut mutations: Vec<_> = [
        manifest_nonce,
        private_nonce,
        authority_nonce,
        history.history_nonce(),
    ]
    .into_iter()
    .map(RepositoryMutation::ClaimStateAeadNonce)
    .collect();
    mutations.push(RepositoryMutation::InitializeIdentityWithHistory { identity, history });
    let transaction = checked(RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        mutations,
    ));
    checked(model.transact(transaction));
    let mut source = Source::restored(&model);
    source.live(151, "public maximum local history fixture", true);
    source
}

fn restore_maximum_local_owner(
    model: &RepositoryContractModel,
    owner: &mut Owner,
    keys: &EvidenceStorageKeys<'_>,
    work: &Working,
) {
    match owner {
        Owner::First(owner) => {
            owner.unlocked = Some(checked(
                crate::integration_evidence::first_device::native_custody::restore_projection_roles(
                    model,
                    model.anchor(),
                    keys,
                    work,
                ),
            ));
        }
        Owner::Recovered(owner) => {
            checked(crate::integration_evidence::device_bound_recovery::install_native_projection_for_test(
                owner, model, model.anchor(), keys, work,
            ));
        }
    }
    assert_eq!(owner.history().transitions().len(), 255);
    assert_eq!(
        owner
            .history()
            .current_manifest()
            .manifest()
            .devices()
            .count(),
        64
    );
    assert!(native_role_admission::working().is_err());
}

fn project_maximum_local_text(
    model: &RepositoryContractModel,
    owner: &mut Owner,
    keys: &EvidenceStorageKeys<'_>,
    conversation: &crate::integration_evidence::ClientConversationV1,
    original_author: DeviceId,
) {
    let body = "é".repeat(crate::MAX_TEXT_BODY_BYTES / 2);
    let work = Working::begin().unwrap();
    restore_maximum_local_owner(model, owner, keys, &work);
    let draft = checked(client_message_draft::prepare(
        model,
        model.anchor(),
        owner.history(),
        owner.device(),
        checked(ClientMessageDraftRequestV1::new(conversation, &body)),
        keys,
    ));
    let draft = publish(work.bind_draft(draft).unwrap());
    assert_eq!(draft.body(), body);
    assert_eq!(draft.author_manifest_generation(), 256);
    assert_eq!(
        draft.author_manifest_hash(),
        owner
            .history()
            .current_manifest()
            .manifest()
            .manifest_hash()
    );
    let work = Working::begin().unwrap();
    restore_maximum_local_owner(model, owner, keys, &work);
    let query = checked(MessagePageRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        64,
        None,
    ));
    let messages = checked(message_page::read(
        model,
        model.anchor(),
        owner.history(),
        owner.device(),
        &query,
        keys,
    ));
    let mut messages = publish(work.bind_messages(messages).unwrap());
    assert_eq!(messages.messages().len(), 1);
    let message = &messages.messages()[0];
    assert_eq!(message.event_id(), EventId::from_bytes([151; 32]));
    assert_eq!(message.body(), "public maximum local history fixture");
    assert_eq!(message.author_device(), original_author);
    assert_eq!(message.author_manifest_generation(), 255);
    assert_eq!(
        message.author_identity(),
        owner
            .history()
            .current_manifest()
            .manifest()
            .identity_root()
    );
    assert!(messages.take_next_cursor().is_none());
}

fn project_maximum_local_model(
    kind: Kind,
    mut model: RepositoryContractModel,
    original_author: DeviceId,
) {
    let keys = kind.keys();
    let peer = Source::new();
    let contact = verified(&peer.owner);
    let anchor = model.anchor();
    checked(retain_pinned_contact_history_v2(
        &mut model,
        anchor,
        contact,
        peer.owner.identity_history().unwrap(),
        None,
        &keys,
    ));
    model = reopened(&model);
    let before = snapshot(&model);
    let mut owner = Owner::restored(kind, &model);
    let work = Working::begin().unwrap();
    restore_maximum_local_owner(&model, &mut owner, &keys, &work);
    let query = checked(ClientConversationListRequestV1::new(32, None));
    let catalogue = checked(client_conversation::list(
        &model,
        model.anchor(),
        owner.history(),
        owner.device(),
        &query,
        &keys,
    ));
    let mut catalogue = publish(work.bind_catalogue(catalogue).unwrap());
    assert_eq!(catalogue.conversations().len(), 1);
    assert_eq!(
        catalogue.conversations()[0].peer_identity(),
        contact.identity_root()
    );
    assert!(catalogue.take_next_cursor().is_none());
    let work = Working::begin().unwrap();
    restore_maximum_local_owner(&model, &mut owner, &keys, &work);
    let conversation = checked(client_conversation::resolve(
        &model,
        model.anchor(),
        owner.history(),
        owner.device(),
        contact,
        &keys,
    ));
    let conversation = publish(work.bind_conversation(conversation).unwrap());
    assert_eq!(conversation.peer_identity(), contact.identity_root());
    project_maximum_local_text(&model, &mut owner, &keys, &conversation, original_author);
    same_snapshot(&model, &before);
    owner.lock();
    available();
}

#[test]
fn both_projection_roles_restore_and_read_maximum_local_history_after_real_recovery() {
    if isolated(
        "WOBBEGONG_PROJECTION_MAX_LOCAL_CHILD",
        concat!(
            module_path!(),
            "::both_projection_roles_restore_and_read_maximum_local_history_after_real_recovery"
        ),
        "projection maximum local history passed",
    ) {
        return;
    }
    let mut source = local_history_source();
    let contact = verified(&source.owner);
    let original_author = source.owner.local_device().unwrap();
    let (mut target, offer, selection) = target();
    let export = source.export(&offer, &selection);
    assert_eq!(export.successor_history().transitions().len(), 255);
    assert_eq!(
        export
            .successor_history()
            .current_manifest()
            .manifest()
            .devices()
            .count(),
        64
    );
    let anchor = target.anchor();
    checked(import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        contact,
        &offer,
        &exact_chunks(&export),
        &target_keys(),
    ));
    project_maximum_local_model(Kind::First, source.repository, original_author);
    project_maximum_local_model(Kind::Recovered, reopened(&target), original_author);
    println!("projection maximum local history passed");
}
