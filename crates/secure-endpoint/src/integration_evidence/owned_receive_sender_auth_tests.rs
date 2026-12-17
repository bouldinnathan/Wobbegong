//! Genuine signed sender-history controls through both portable receive owners.
//! Private signing access is confined to these synthetic account fixtures.

use super::*;

fn extend_sender_history(
    sender: &Source,
    prior: &CanonicalIdentityHistoryV2,
    action: TransitionAction,
) -> CanonicalIdentityHistoryV2 {
    let held = sender.owner.unlocked.as_ref().unwrap();
    let current = prior.current_manifest().manifest();
    let unsigned = DeviceTransitionV3::from_signed_parts(
        current.identity_root(),
        current.generation() + 1,
        current.manifest_hash(),
        held.roles.device,
        action,
        [0; 64],
        [0; 64],
    );
    let recovery = held
        .roles
        .recovery
        .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
        .to_bytes();
    let recovered = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let authorization = held
        .roles
        .authorization
        .sign(&device_transition_author_signing_bytes_v3(&recovered))
        .to_bytes();
    let signed = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        authorization,
    );
    let mut transitions = prior.transitions().to_vec();
    transitions.push(signed);
    checked(encode_identity_history_v2(
        &checked(DeviceBoundManifestV1::from_genesis(
            prior.genesis_manifest(),
        )),
        &transitions,
    ))
}

fn pin_extension(case: &mut Case, history: &CanonicalIdentityHistoryV2) {
    assert_eq!(case.model.pinned_contact_histories().count(), 1);
    let prior = case
        .model
        .pinned_contact_histories()
        .next()
        .unwrap()
        .history_digest();
    let anchor = case.model.anchor();
    checked(retain_pinned_contact_history_v2(
        &mut case.model,
        anchor,
        verified(&case.sender.owner),
        history,
        Some(prior),
        &case.kind.keys(),
    ));
    case.reopen();
}

fn positive_on_independent_snapshot(case: &Case, input: &Input) {
    let before = snapshot(&case.model);
    let mut model = reopened(&case.model);
    let mut owner = Owner::restored(case.kind, &model);
    let anchor = model.anchor();
    checked(owner.receive(
        &mut model,
        anchor,
        &checked(input.request()),
        &case.kind.keys(),
    ));
    same_snapshot(&case.model, &before);
}

#[test]
fn current_revoked_sender_pin_refuses_initial_retry_and_next_event_for_both_owners() {
    for kind in [Kind::First, Kind::Recovered] {
        for received in [false, true] {
            let mut case = Case::new(kind);
            let packet = case.send(171, BODY, true);
            let alternate = Source::new();
            let alternate_device = alternate.owner.local_device().unwrap();
            let credential = alternate
                .owner
                .manifest()
                .unwrap()
                .device(alternate_device)
                .unwrap()
                .credential()
                .clone();
            let enrolled = extend_sender_history(
                &case.sender,
                case.sender.owner.identity_history().unwrap(),
                TransitionAction::Enroll(Box::new(credential)),
            );
            let active = extend_sender_history(
                &case.sender,
                &enrolled,
                TransitionAction::SetRecoveryCapable {
                    device_id: alternate_device,
                    capable: true,
                },
            );
            pin_extension(&mut case, &active);
            let input = case.input(&packet);
            // A historical generation remains valid under an authentic extension.
            positive_on_independent_snapshot(&case, &input);
            let next = if received {
                checked(case.receive(&input));
                Some(case.send(172, NEXT_BODY, false))
            } else {
                None
            };
            if let Some(next) = &next {
                positive_on_independent_snapshot(&case, &case.input(next));
            }
            let revoked = extend_sender_history(
                &case.sender,
                &active,
                TransitionAction::Revoke(input.sender),
            );
            assert!(
                revoked
                    .current_manifest()
                    .manifest()
                    .device(input.sender)
                    .unwrap()
                    .is_revoked()
            );
            pin_extension(&mut case, &revoked);
            case.assert_rejected(&input);
            case.reopen();
            case.inventory(1, usize::from(!received));
            assert_eq!(
                case.model.incoming_commit_handles().len(),
                usize::from(received)
            );
            if let Some(next) = next {
                case.assert_rejected(&case.input(&next));
                case.reopen();
                case.inventory(1, 0);
                assert_eq!(case.model.incoming_commit_handles().len(), 1);
            }
        }
    }
}

fn encrypt_signed_event(case: &Case, packet: &Packet, event: &DmTextEventV1) -> Input {
    let canonical = Zeroizing::new(encode_dm_text_event(event));
    let held = case.sender.owner.unlocked.as_ref().unwrap();
    let bundle = &case.bundles[0];
    let mut session = checked(held.roles.olm.create_outbound_session(
        SessionConfig::version_1(),
        Curve25519PublicKey::from_bytes(bundle.olm_identity_key),
        Curve25519PublicKey::from_bytes(bundle.one_time_key),
    ));
    let message = checked(session.encrypt(&canonical));
    let (kind, bytes) = message.to_parts();
    let frame = checked(encode_olm_message_frame_v1(kind, &bytes));
    rewrap_inner(case, packet, frame.as_bytes())
}

#[test]
fn valid_signature_cannot_authorize_generation_absent_from_pinned_history() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(173, BODY, true);
        let mut event = signed_event(&case.sender.owner, 173, BODY);
        positive_on_independent_snapshot(&case, &encrypt_signed_event(&case, &packet, &event));
        event.author_manifest_generation += 1;
        let statement = checked(dm_text_authorization_statement(
            event.conversation_id,
            event.event_id,
            event.author_identity,
            event.author_device,
            event.author_manifest_generation,
            event.body(),
        ));
        let held = case.sender.owner.unlocked.as_ref().unwrap();
        event.authorization_signature = held.roles.authorization.sign(&statement).to_bytes();
        // The cryptographic signature is genuine; the claimed history is not.
        checked(verify_device_authorization(
            case.sender.owner.manifest().unwrap(),
            event.author_device,
            &statement,
            event.authorization_signature,
        ));
        let invalid = encrypt_signed_event(&case, &packet, &event);
        case.assert_rejected(&invalid);
        case.reopen();
        case.inventory(1, 1);
        let applied = checked(case.receive(&case.input(&packet)));
        case.verify_stored(&packet, &applied);
    }
}
