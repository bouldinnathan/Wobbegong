//! Integrated limits using genuine messages from a disposable sender session.
use super::*;

// The initial committed packet occupied index zero. Advance a restored sender
// without committing thousands of irrelevant events. Only selected ciphertexts
// are retained; every selected event still passes the ordinary receive API.
fn at_indices(case: &Case, first: &Packet, selected: &[(usize, u8)]) -> Vec<Packet> {
    let held = case.sender.owner.unlocked.as_ref().unwrap();
    let mut endpoint = checked(crate::integration_evidence::owned_dm::discover(
        &case.sender.repository,
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
        case.owner.history(),
        &storage_keys(),
    ));
    let session = &mut endpoint
        .sessions
        .get_mut(&case.owner.device())
        .unwrap()
        .session;
    let mut packets = Vec::new();
    let last = selected.last().unwrap().0;
    assert!(selected.windows(2).all(|pair| pair[0].0 < pair[1].0));
    for index in 1..=last {
        let selected_id = selected.iter().find(|(position, _)| *position == index);
        let id = selected_id.map_or(199, |(_, id)| *id);
        let event = signed_event(&case.sender.owner, id, NEXT_BODY);
        let canonical = Zeroizing::new(encode_dm_text_event(&event));
        let message = checked(session.encrypt(&canonical));
        let actual_index = match &message {
            OlmMessage::PreKey(prekey) => prekey.message().chain_index(),
            OlmMessage::Normal(normal) => normal.chain_index(),
        };
        assert_eq!(actual_index, index as u64);
        if selected_id.is_some() {
            let (kind, bytes) = message.to_parts();
            let frame = checked(encode_olm_message_frame_v1(kind, &bytes));
            let input = rewrap_inner(case, first, frame.as_bytes());
            packets.push(Packet {
                operation: input.operation,
                bytes: input.bytes,
                event: EventId::from_bytes([id; 32]),
                body: NEXT_BODY,
                digest: Sha256::digest(canonical.as_slice()).into(),
            });
        }
    }
    packets
}

#[test]
fn gap_2000_admits_but_2001_refuses_without_consuming_state_for_both_owners() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let first = case.send(180, BODY, true);
        checked(case.receive(&case.input(&first)));
        // Receiver next index is one: indices 2001/2002 give gaps 2000/2001.
        let packets = at_indices(&case, &first, &[(2001, 181), (2002, 182)]);
        case.assert_rejected(&case.input(&packets[1]));
        case.reopen();
        case.inventory(1, 0);
        let accepted = checked(case.receive(&case.input(&packets[0])));
        case.verify_stored(&packets[0], &accepted);
        case.reopen();
        let before = snapshot(&case.model);
        same_outcome(&accepted, &checked(case.receive(&case.input(&packets[0]))));
        same_snapshot(&case.model, &before);
        // The formerly refused ciphertext is valid once the gap closes.
        let next = checked(case.receive(&case.input(&packets[1])));
        case.verify_stored(&packets[1], &next);
        assert_eq!(case.model.incoming_commit_handles().len(), 3);
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
    }
}

#[test]
fn skipped_key_40_boundary_survives_restart_and_eviction_for_both_owners() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let first = case.send(183, BODY, true);
        checked(case.receive(&case.input(&first)));
        let packets = at_indices(&case, &first, &[(1, 184), (2, 185), (41, 186), (42, 187)]);
        // Skipping indices 1..41 retains exactly 2..41; index one is evicted.
        let newest = checked(case.receive(&case.input(&packets[3])));
        case.verify_stored(&packets[3], &newest);
        case.reopen();
        case.assert_rejected(&case.input(&packets[0]));
        case.reopen();
        for packet in [&packets[1], &packets[2]] {
            let accepted = checked(case.receive(&case.input(packet)));
            case.verify_stored(packet, &accepted);
            case.reopen();
            let before = snapshot(&case.model);
            same_outcome(&accepted, &checked(case.receive(&case.input(packet))));
            same_snapshot(&case.model, &before);
        }
        assert_eq!(case.model.incoming_commit_handles().len(), 4);
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
        case.inventory(1, 0);
    }
}
