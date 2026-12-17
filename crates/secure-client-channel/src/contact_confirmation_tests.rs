use super::*;
#[cfg(feature = "tls-display-pair-v2-evidence")]
use crate::DisplayTlsPairV2;
use crate::{LocalTlsIdentityV1, TlsPublicIdentityV1};
use std::{format, io::Cursor};

const ATTEMPT: [u8; 16] = [0x41; 16];
const CHALLENGE: [u8; 32] = [0x52; 32];
const CONTEXT: [u8; 32] = [0x63; 32];
const LANES: [TlsLaneV1; 2] = [TlsLaneV1::Control, TlsLaneV1::Data];

#[cfg(feature = "tls-authentication-pair-v1-evidence")]
#[test]
fn password_transport_cannot_substitute_for_either_contact_role() {
    use crate::AuthenticationTlsPairV1;
    for contact_server in [false, true] {
        let (server, client) = materials();
        let (mut contact, mut password) = if contact_server {
            (
                ContactConfirmationTlsPairV1::core(server, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
                AuthenticationTlsPairV1::worker(client, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
            )
        } else {
            (
                ContactConfirmationTlsPairV1::prompt(client, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
                AuthenticationTlsPairV1::broker(server, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
            )
        };
        let result = (|| -> Result<(), TlsChannelErrorV1> {
            for _ in 0..128 {
                let mut progress = 0;
                for lane in LANES {
                    let mut bytes = [0; 4096];
                    let count = contact.drain_tls(lane, &mut bytes)?;
                    if count != 0 {
                        assert_eq!(password.ingest_tls(lane, &bytes[..count])?, count);
                    }
                    progress += count;
                    let count = password.drain_tls(lane, &mut bytes)?;
                    if count != 0 {
                        assert_eq!(contact.ingest_tls(lane, &bytes[..count])?, count);
                    }
                    progress += count;
                }
                assert!(progress > 0, "cross-profile transport silently stalled");
            }
            panic!("cross-profile transport did not refuse");
        })();
        assert!(result.is_err());
        assert!(contact.is_closed() || password.is_closed());
        assert!(!contact.is_paired() && !password.is_paired());
        for lane in LANES {
            assert!(!matches!(contact.take_application(lane), Ok(Some(_))));
            assert!(!matches!(password.take_application(lane), Ok(Some(_))));
        }
    }
}

#[test]
fn gui_server_certificate_cannot_be_relabelled_as_contact_core() {
    let core = LocalTlsIdentityV1::core().unwrap();
    let prompt = LocalTlsIdentityV1::contact_confirmation_prompt().unwrap();
    let core_public = copy(&core);
    let prompt_public = copy(&prompt);
    refused(
        ContactConfirmationTlsPairV1::core(
            core.bind_peer(prompt_public).unwrap(),
            ATTEMPT,
            CHALLENGE,
            CONTEXT,
        )
        .unwrap()
        .inner,
        ContactConfirmationTlsPairV1::prompt(
            prompt.bind_peer(core_public).unwrap(),
            ATTEMPT,
            CHALLENGE,
            CONTEXT,
        )
        .unwrap()
        .inner,
    );
}

#[cfg(feature = "tls-authentication-pair-v1-evidence")]
#[test]
fn password_server_certificate_cannot_be_relabelled_as_contact_core() {
    let core = LocalTlsIdentityV1::authentication_broker().unwrap();
    let prompt = LocalTlsIdentityV1::contact_confirmation_prompt().unwrap();
    let core_public = copy(&core);
    let prompt_public = copy(&prompt);
    refused(
        ContactConfirmationTlsPairV1::core(
            core.bind_peer(prompt_public).unwrap(),
            ATTEMPT,
            CHALLENGE,
            CONTEXT,
        )
        .unwrap()
        .inner,
        ContactConfirmationTlsPairV1::prompt(
            prompt.bind_peer(core_public).unwrap(),
            ATTEMPT,
            CHALLENGE,
            CONTEXT,
        )
        .unwrap()
        .inner,
    );
}

#[test]
fn profile_preserves_application_bounds_and_terminal_refusal() {
    for lane in LANES {
        let (mut core, mut prompt) = pair();
        pump(&mut core.inner, &mut prompt.inner, 4096).unwrap();
        let body = std::vec![0x71; lane.maximum()];
        assert_eq!(
            core.queue_application(lane, &body),
            Ok(TlsQueueResultV1::Queued)
        );
        pump(&mut core.inner, &mut prompt.inner, 4096).unwrap();
        assert_eq!(
            prompt.take_application(lane).unwrap().unwrap().as_bytes(),
            body
        );
        assert!(
            core.queue_application(lane, &std::vec![0x71; lane.maximum() + 1])
                .is_err()
        );
        assert!(core.is_closed());
        assert!(core.take_application(lane).is_err());
    }
}

fn copy(identity: &LocalTlsIdentityV1) -> TlsPublicIdentityV1 {
    let public = identity.public_identity();
    TlsPublicIdentityV1::new(public.root_der(), public.leaf_der()).unwrap()
}
fn materials() -> (TlsPeerMaterialV1, TlsPeerMaterialV1) {
    let broker = LocalTlsIdentityV1::contact_confirmation_core().unwrap();
    let worker = LocalTlsIdentityV1::contact_confirmation_prompt().unwrap();
    let public_broker = copy(&broker);
    let public_worker = copy(&worker);
    (
        broker.bind_peer(public_worker).unwrap(),
        worker.bind_peer(public_broker).unwrap(),
    )
}
fn pair() -> (ContactConfirmationTlsPairV1, ContactConfirmationTlsPairV1) {
    let (broker, worker) = materials();
    (
        ContactConfirmationTlsPairV1::core(broker, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
        ContactConfirmationTlsPairV1::prompt(worker, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
    )
}
fn transfer(
    from: &mut SecureClientTlsPairV1,
    to: &mut SecureClientTlsPairV1,
    lane: TlsLaneV1,
    fragment: usize,
) -> Result<usize, TlsChannelErrorV1> {
    let mut scratch = [0; 4096];
    let mut total = 0;
    for _ in 0..128 {
        let count = from.drain_tls(lane, &mut scratch)?;
        if count == 0 {
            return Ok(total);
        }
        assert!(
            !scratch[..count]
                .windows(17)
                .any(|w| w == b"public-body-guard")
        );
        total += count;
        for chunk in scratch[..count].chunks(fragment) {
            let mut used = 0;
            for _ in 0..=chunk.len() {
                if used == chunk.len() {
                    break;
                }
                let n = to.ingest_tls(lane, &chunk[used..])?;
                assert!(n > 0 && n <= chunk.len() - used);
                used += n;
            }
            assert_eq!(used, chunk.len());
        }
    }
    Err(TlsChannelErrorV1)
}
fn pump(
    broker: &mut SecureClientTlsPairV1,
    worker: &mut SecureClientTlsPairV1,
    fragment: usize,
) -> Result<(), TlsChannelErrorV1> {
    for _ in 0..128 {
        let mut count = 0;
        for lane in LANES {
            count += transfer(worker, broker, lane, fragment)?;
            count += transfer(broker, worker, lane, fragment)?;
        }
        if count == 0 {
            return if broker.is_paired() && worker.is_paired() {
                Ok(())
            } else {
                Err(TlsChannelErrorV1)
            };
        }
    }
    Err(TlsChannelErrorV1)
}
fn refused(mut broker: SecureClientTlsPairV1, mut worker: SecureClientTlsPairV1) {
    assert!(pump(&mut broker, &mut worker, 13).is_err());
    assert!(!broker.is_paired() && !worker.is_paired());
    for peer in [&mut broker, &mut worker] {
        for lane in LANES {
            assert!(!matches!(peer.take_application(lane), Ok(Some(_))));
        }
    }
}

#[test]
fn fresh_mutual_tls_exchanges_each_direction_and_lane_with_fragmentation() {
    for fragment in [1, 17, 4096] {
        let (mut broker, mut worker) = pair();
        assert!(
            worker
                .take_application(TlsLaneV1::Control)
                .unwrap()
                .is_none()
        );
        pump(&mut broker.inner, &mut worker.inner, fragment).unwrap();
        for lane in LANES {
            for broker_sends in [true, false] {
                let body = b"public-body-guard: opaque test only";
                let (sender, receiver) = if broker_sends {
                    (&mut broker, &mut worker)
                } else {
                    (&mut worker, &mut broker)
                };
                assert_eq!(
                    sender.queue_application(lane, body),
                    Ok(TlsQueueResultV1::Queued)
                );
                pump(&mut sender.inner, &mut receiver.inner, fragment).unwrap();
                assert!(
                    receiver
                        .take_application(lane)
                        .unwrap()
                        .unwrap()
                        .as_bytes()
                        .eq(body)
                );
                assert!(receiver.take_application(lane).unwrap().is_none());
            }
        }
        assert_eq!(
            format!("{broker:?}"),
            "ContactConfirmationTlsPairV1([redacted])"
        );
    }
}

#[test]
fn zero_fields_and_pre_pair_application_are_terminal() {
    for field in 0..3 {
        for server in [false, true] {
            let (broker, worker) = materials();
            let args = (
                if field == 0 { [0; 16] } else { ATTEMPT },
                if field == 1 { [0; 32] } else { CHALLENGE },
                if field == 2 { [0; 32] } else { CONTEXT },
            );
            assert!(
                if server {
                    ContactConfirmationTlsPairV1::core(broker, args.0, args.1, args.2)
                } else {
                    ContactConfirmationTlsPairV1::prompt(worker, args.0, args.1, args.2)
                }
                .is_err()
            );
        }
    }
    for lane in LANES {
        let (_, mut worker) = pair();
        assert!(worker.queue_application(lane, b"not paired").is_err());
        assert!(worker.is_closed());
        assert!(worker.ingest_tls(lane, b"later").is_err());
    }
}

#[test]
fn every_context_field_mismatch_refuses_application_release() {
    for field in 0..3 {
        let (broker, worker) = materials();
        let broker =
            ContactConfirmationTlsPairV1::core(broker, ATTEMPT, CHALLENGE, CONTEXT).unwrap();
        let worker = ContactConfirmationTlsPairV1::prompt(
            worker,
            if field == 0 { [9; 16] } else { ATTEMPT },
            if field == 1 { [9; 32] } else { CHALLENGE },
            if field == 2 { [9; 32] } else { CONTEXT },
        )
        .unwrap();
        refused(broker.inner, worker.inner);
    }
}

#[test]
fn gui_and_display_profiles_cannot_pair_in_either_direction() {
    for core_is_confirmation in [true, false] {
        let (broker, worker) = materials();
        if core_is_confirmation {
            refused(
                ContactConfirmationTlsPairV1::core(broker, ATTEMPT, CHALLENGE, CONTEXT)
                    .unwrap()
                    .inner,
                SecureClientTlsPairV1::gui(worker, ATTEMPT).unwrap(),
            );
        } else {
            refused(
                SecureClientTlsPairV1::core(broker, ATTEMPT).unwrap(),
                ContactConfirmationTlsPairV1::prompt(worker, ATTEMPT, CHALLENGE, CONTEXT)
                    .unwrap()
                    .inner,
            );
        }
        #[cfg(feature = "tls-display-pair-v2-evidence")]
        {
            let (broker, worker) = materials();
            if core_is_confirmation {
                refused(
                    ContactConfirmationTlsPairV1::core(broker, ATTEMPT, CHALLENGE, CONTEXT)
                        .unwrap()
                        .inner,
                    DisplayTlsPairV2::gui(worker, ATTEMPT, CHALLENGE, CONTEXT)
                        .unwrap()
                        .inner,
                );
            } else {
                refused(
                    DisplayTlsPairV2::core(broker, ATTEMPT, CHALLENGE, CONTEXT)
                        .unwrap()
                        .inner,
                    ContactConfirmationTlsPairV1::prompt(worker, ATTEMPT, CHALLENGE, CONTEXT)
                        .unwrap()
                        .inner,
                );
            }
        }
    }
}

#[test]
fn lane_swap_role_swap_and_wrong_exact_leaf_refuse() {
    let (broker, mut worker) = pair();
    let state = worker.inner.state.as_mut().unwrap();
    core::mem::swap(&mut state.control, &mut state.data);
    refused(broker.inner, worker.inner);
    let (broker, worker) = materials();
    refused(
        ContactConfirmationTlsPairV1::prompt(broker, ATTEMPT, CHALLENGE, CONTEXT)
            .unwrap()
            .inner,
        ContactConfirmationTlsPairV1::core(worker, ATTEMPT, CHALLENGE, CONTEXT)
            .unwrap()
            .inner,
    );
    for wrong_broker_pin in [true, false] {
        let (mut broker, mut worker) = materials();
        let (other_broker, other_worker) = materials();
        if wrong_broker_pin {
            broker.peer_certificate = other_worker.certificate;
        } else {
            worker.peer_certificate = other_broker.certificate;
        }
        refused(
            ContactConfirmationTlsPairV1::core(broker, ATTEMPT, CHALLENGE, CONTEXT)
                .unwrap()
                .inner,
            ContactConfirmationTlsPairV1::prompt(worker, ATTEMPT, CHALLENGE, CONTEXT)
                .unwrap()
                .inner,
        );
    }
}

#[test]
fn independent_exporter_record_has_exact_domain_context_and_distinct_roles() {
    let (mut broker, mut worker) = pair();
    pump(&mut broker.inner, &mut worker.inner, 4096).unwrap();
    let state = broker.inner.state.as_ref().unwrap();
    let mut context = ATTEMPT.to_vec();
    context.extend_from_slice(&CHALLENGE);
    context.extend_from_slice(&CONTEXT);
    for (role, value) in [
        (Role::ContactConfirmationCore, 5u8),
        (Role::ContactConfirmationPrompt, 6u8),
    ] {
        let data = state
            .data
            .connection
            .export_keying_material(
                [0u8; 32],
                b"EXPORTER-Wobbegong-contact-confirmation-data-v1",
                Some(&context),
            )
            .unwrap();
        let mut pair_context = data.to_vec();
        pair_context.extend_from_slice(&context);
        pair_context.push(value);
        let exported = state
            .control
            .connection
            .export_keying_material(
                [0u8; 32],
                b"EXPORTER-Wobbegong-contact-confirmation-pair-v1",
                Some(&pair_context),
            )
            .unwrap();
        let mut expected = b"org.wobbegong.contact-confirmation.tls-pair.v1".to_vec();
        expected.push(1);
        expected.extend_from_slice(&context);
        expected.push(value);
        expected.extend_from_slice(&exported);
        assert!(state.binding(role).unwrap().as_slice().eq(&expected));
        assert!(
            worker
                .inner
                .state
                .as_ref()
                .unwrap()
                .binding(role)
                .unwrap()
                .as_slice()
                .eq(&expected)
        );
    }
    assert!(
        !state
            .binding(Role::ContactConfirmationCore)
            .unwrap()
            .eq(&state.binding(Role::ContactConfirmationPrompt).unwrap())
    );
}

#[test]
fn other_session_ciphertext_and_exporters_differ_with_identical_context_and_leaves() {
    let (broker_material, worker_material) = materials();
    let duplicate = |m: &TlsPeerMaterialV1| {
        TlsPeerMaterialV1::new(
            &m.certificate,
            &m.private_key,
            &m.peer_root,
            &m.peer_certificate,
        )
        .unwrap()
    };
    let mut broker2 = ContactConfirmationTlsPairV1::core(
        duplicate(&broker_material),
        ATTEMPT,
        CHALLENGE,
        CONTEXT,
    )
    .unwrap();
    let mut worker2 = ContactConfirmationTlsPairV1::prompt(
        duplicate(&worker_material),
        ATTEMPT,
        CHALLENGE,
        CONTEXT,
    )
    .unwrap();
    let (mut broker1, mut worker1) = (
        ContactConfirmationTlsPairV1::core(broker_material, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
        ContactConfirmationTlsPairV1::prompt(worker_material, ATTEMPT, CHALLENGE, CONTEXT).unwrap(),
    );
    // Two genuine fresh TLS pairs with intentionally reused fixture keys and
    // context. No production private-key extraction/clone seam is exposed.
    pump(&mut broker2.inner, &mut worker2.inner, 4096).unwrap();
    pump(&mut broker1.inner, &mut worker1.inner, 4096).unwrap();
    let binding1 = broker1
        .inner
        .state
        .as_ref()
        .unwrap()
        .binding(Role::ContactConfirmationPrompt)
        .unwrap();
    let binding2 = broker2
        .inner
        .state
        .as_ref()
        .unwrap()
        .binding(Role::ContactConfirmationPrompt)
        .unwrap();
    assert!(!binding1.eq(&binding2));
    // TLS record replay from a different live session fails record protection.
    assert_eq!(
        worker2.queue_application(TlsLaneV1::Data, b"public splice fixture"),
        Ok(TlsQueueResultV1::Queued)
    );
    assert!(
        transfer(
            &mut worker2.inner,
            &mut broker1.inner,
            TlsLaneV1::Data,
            4096
        )
        .is_err()
    );
    assert!(broker1.is_closed());
}

fn authenticated_before_binding() -> (ContactConfirmationTlsPairV1, ContactConfirmationTlsPairV1) {
    let (mut broker, mut worker) = pair();
    for _ in 0..128 {
        for lane in LANES {
            let b = broker.inner.state.as_mut().unwrap().lane(lane);
            let w = worker.inner.state.as_mut().unwrap().lane(lane);
            let exchange = |from: &mut Lane, to: &mut Lane| {
                let mut bytes = [0; 4096];
                let n = from
                    .connection
                    .write_tls(&mut Cursor::new(&mut bytes[..]))
                    .unwrap();
                if n != 0 {
                    assert_eq!(
                        to.connection
                            .read_tls(&mut Cursor::new(&bytes[..n]))
                            .unwrap(),
                        n
                    );
                    to.connection.process_new_packets().unwrap();
                }
                from.check_tls().unwrap();
                to.check_tls().unwrap();
            };
            exchange(w, b);
            exchange(b, w);
        }
        if [&broker, &worker].iter().all(|p| {
            let s = p.inner.state.as_ref().unwrap();
            s.control.tls_authenticated && s.data.tls_authenticated
        }) {
            assert!(!broker.is_paired() && !worker.is_paired());
            return (broker, worker);
        }
    }
    panic!("bounded TLS-only contact-comparison fixture stalled");
}

#[test]
fn every_binding_byte_and_reflected_truncated_or_extended_record_refuses() {
    for mutation in 0..DOMAIN.len() + 118 {
        let (mut broker, mut worker) = authenticated_before_binding();
        let mut record = broker
            .inner
            .state
            .as_ref()
            .unwrap()
            .binding(Role::ContactConfirmationPrompt)
            .unwrap();
        match mutation.checked_sub(record.len()) {
            None => record[mutation] ^= 1,
            Some(0) => {
                record.pop();
            }
            Some(1) => record.push(0),
            Some(2) => {
                record = broker
                    .inner
                    .state
                    .as_ref()
                    .unwrap()
                    .binding(Role::ContactConfirmationCore)
                    .unwrap();
            }
            Some(3) => record = Zeroizing::new(b"org.wobbegong.secure-client.tls-pair".to_vec()),
            _ => unreachable!(),
        }
        // Actual authenticated TLS carries the hostile first binding; no
        // authentication booleans or application-ready state are injected.
        worker
            .inner
            .state
            .as_mut()
            .unwrap()
            .control
            .write_frame(&record)
            .unwrap();
        assert!(transfer(&mut worker.inner, &mut broker.inner, TlsLaneV1::Control, 29).is_err());
        assert!(broker.is_closed());
        for lane in LANES {
            assert!(broker.take_application(lane).is_err());
        }
    }
}

#[test]
fn genuine_handshakes_from_different_pairs_cannot_be_spliced() {
    let (broker, mut worker) = authenticated_before_binding();
    let (_, mut other_worker) = authenticated_before_binding();
    core::mem::swap(
        &mut worker.inner.state.as_mut().unwrap().data,
        &mut other_worker.inner.state.as_mut().unwrap().data,
    );
    refused(broker.inner, worker.inner);
}
