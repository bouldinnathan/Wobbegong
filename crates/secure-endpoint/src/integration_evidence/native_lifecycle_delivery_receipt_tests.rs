// Controlled lifecycle queue tests, never native receipt authentication evidence.
use super::*;
use crate::integration_evidence::client_dm_commit_evidence::{
    ClientDeliveryReceiptScanV1, ClientDmCommitMetadata,
};

type Read =
    Pin<Box<dyn Future<Output = Result<ClientDeliveryReceiptScanV1, NativeLifecycleErrorV1>>>>;

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[test]
fn receipt_restriction_checks_before_and_after_native_poll() {
    use crate::integration_evidence::client_dm_commit_evidence::{
        ReceiptRestriction, guard_receipt_read,
    };
    use std::{cell::Cell, rc::Rc};
    for initially_live in [false, true] {
        let live = Rc::new(Cell::new(initially_live));
        let checked = Rc::clone(&live);
        let restriction = Rc::new(ReceiptRestriction::new(move || {
            checked
                .get()
                .then_some(Duration::from_secs(1))
                .ok_or(crate::EndpointError::AuthorizationRejected)
        }));
        let polls = Cell::new(0);
        let mut operation = std::pin::pin!(std::future::poll_fn(|_| {
            polls.set(polls.get() + 1);
            live.set(false);
            Poll::Ready(Ok::<(), ()>(()))
        }));
        let mut guarded = std::pin::pin!(guard_receipt_read(
            Some(restriction),
            operation.as_mut(),
            || ()
        ));
        assert!(matches!(
            guarded
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(()))
        ));
        assert_eq!(polls.get(), usize::from(initially_live));
    }
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn receipt_scan_retains_restriction_until_queued_or_buffered_payload_drops() {
    use crate::integration_evidence::client_dm_commit_evidence::ReceiptRestriction;
    use std::rc::Rc;
    for buffered in [false, true] {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let backing = Rc::new(());
        let weak = Rc::downgrade(&backing);
        let mut scan = query();
        scan.restriction = Some(Rc::new(ReceiptRestriction::new(move || {
            assert_eq!(Rc::strong_count(&backing), 1);
            Ok(Duration::from_secs(1))
        })));
        let mut source = CatalogueRead::new(h.owner()).unwrap();
        let observed = Instant::now();
        tokio::time::advance(Duration::from_millis(500)).await;
        source
            .narrow_receipt_deadline(observed, Duration::from_secs(1))
            .unwrap();
        let deadline = observed + Duration::from_secs(1);
        let mut read: Read = Box::pin(source.execute_delivery_receipt(scan));
        pending(&mut read);
        if buffered {
            echo(&mut h, deadline);
            assert!(weak.upgrade().is_some());
            drop(read);
            assert!(weak.upgrade().is_none());
        } else {
            drop(read);
            assert!(weak.upgrade().is_some());
            let request = h.receiver.try_recv().unwrap();
            assert_eq!(request.deadline, deadline);
            assert!(request.reply.is_closed());
            drop(request);
            assert!(weak.upgrade().is_none());
        }
        h.finish(&local).await;
    }
}

fn query() -> ClientDeliveryReceiptScanV1 {
    use crate::integration_evidence::tests::{identity_fixture, repository, signing};
    use ed25519_dalek::Signer;
    use wobbegong_carrier_api::{
        DurableOperationId, ExactCiphertext, Expiry, Lane, OpaqueRouteHandle, SealedSubmission,
    };
    use wobbegong_secure_identity::{ContactInvite, verify_contact};
    use wobbegong_secure_repository::{
        OpaqueStateHandle, RepositoryMutation, RepositoryTransaction,
    };
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&[0x71; 16]);
    let invite = ContactInvite::from_signed_parts(
        root,
        vec![0x71; 16],
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    let peer_contact = verify_contact(root, root.safety_code(), &invite).unwrap();
    let mut model = repository();
    let content = OpaqueStateHandle::from_opaque_bytes([3; 32]).unwrap();
    let tx = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::ClaimReplay(content)],
    )
    .unwrap();
    let commit = model.transact(tx).unwrap();
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            [4; 32],
            vec![5; 64],
        )
        .unwrap(),
    )
    .unwrap();
    let op = DurableOperationId::from_opaque_bytes([7; 32]).unwrap();
    let submission = SealedSubmission::new(
        op,
        OpaqueRouteHandle::from_opaque_bytes([4; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap();
    // Synthetic compact metadata tests only queue/lifetime handling. The echo
    // responder never authenticates it or marks the scan complete.
    ClientDmCommitMetadata::consume(content, [6; 32], vec![submission])
        .unwrap()
        .finish(commit)
        .delivery_receipt_scan_v1(
            crate::EventId::from_bytes([8; 32]),
            peer_contact,
            peer.device_id,
            crate::ConversationId::from_bytes([9; 32]),
            op,
        )
        .unwrap()
}

fn pending(read: &mut Read) {
    assert!(
        read.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}
fn interrupted(read: &mut Read) {
    assert!(matches!(
        read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
    ));
}
fn echo(h: &mut Manual, deadline: Instant) {
    let request = h.receiver.try_recv().unwrap();
    assert_eq!(request.deadline, deadline);
    assert_eq!((request.revision, request.epoch), (3, 7));
    let Command::ReadDeliveryReceipt(scan) = request.command else {
        panic!("wrong query");
    };
    assert_eq!(scan.authenticated_receipt(), None);
    assert!(
        request
            .reply
            .send(Ok(Response::DeliveryReceipt(scan)))
            .is_ok()
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn receipt_scan_invocation_deadline_and_source_precede_first_poll() {
    for expired in [false, true] {
        let local = LocalSet::new();
        let h = Manual::new(&local);
        let mut read: Read = Box::pin(h.owner().read_delivery_receipt_v1(query()));
        if expired {
            tokio::time::advance(OPERATION_TIMEOUT).await;
        } else {
            h.observer
                .as_ref()
                .unwrap()
                .observe(NativeLifecycleObservationV1::SessionLocked);
            h.observer
                .as_ref()
                .unwrap()
                .observe(NativeLifecycleObservationV1::Active);
        }
        interrupted(&mut read);
        drop(read);
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn receipt_scan_pages_keep_original_deadline_despite_idle_renewal() {
    let local = LocalSet::new();
    let mut h = Manual::new(&local);
    let deadline = Instant::now() + OPERATION_TIMEOUT;
    h.status
        .as_ref()
        .unwrap()
        .send_modify(|s| s.idle_deadline = Some(deadline + OPERATION_TIMEOUT));
    let mut read: Read = Box::pin(h.owner().read_delivery_receipt_v1(query()));
    pending(&mut read);
    echo(&mut h, deadline);
    pending(&mut read); // first response, then explicit inter-page yield
    tokio::time::advance(Duration::from_secs(10)).await;
    pending(&mut read); // enqueue page two under the first deadline
    let request = h.receiver.try_recv().unwrap();
    assert_eq!(request.deadline, deadline);
    tokio::time::advance(
        OPERATION_TIMEOUT
            .checked_sub(Duration::from_secs(10))
            .unwrap(),
    )
    .await;
    interrupted(&mut read);
    drop(read);
    assert!(request.reply.is_closed());
    drop(request);
    h.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn receipt_scan_buffered_page_refuses_source_loss_and_owner_drop() {
    for owner_drop in [false, true] {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let mut read: Read = Box::pin(h.owner().read_delivery_receipt_v1(query()));
        pending(&mut read);
        echo(&mut h, deadline);
        if owner_drop {
            drop(h.owner.take());
        } else {
            h.observer
                .as_ref()
                .unwrap()
                .observe(NativeLifecycleObservationV1::SessionLocked);
        }
        interrupted(&mut read);
        drop(read);
        assert!(h.receiver.try_recv().is_err());
        h.finish(&local).await;
    }
}
