// Controlled queue/replies and actual portable authenticated pins. No native custody.
use super::*;
use crate::integration_evidence::{
    ClientConversationV1, client_conversation, initialize_first_device_v1,
    retain_pinned_contact_history_v2,
    tests::{identity_fixture, repository, signing, storage_keys},
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{ContactInvite, DeviceBoundManifestV1, verify_contact};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

fn resolved() -> (VerifiedContact, ClientConversationV1) {
    let fixture = identity_fixture(21, 22, 23, 31, [41; 32]);
    let root = fixture.manifest.identity_root();
    let material = vec![0x71; 16];
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&material);
    let invite = ContactInvite::from_signed_parts(root, material, signing(21).sign(&statement).to_bytes()).unwrap();
    let peer = verify_contact(root, root.safety_code(), &invite).unwrap();
    let history = encode_identity_history_v2(&DeviceBoundManifestV1::from_genesis(&fixture.manifest).unwrap(), &[]).unwrap();
    let mut model = repository();
    let keys = storage_keys();
    let anchor = model.anchor();
    initialize_first_device_v1(&mut model, anchor, &keys).unwrap();
    let anchor = model.anchor();
    retain_pinned_contact_history_v2(&mut model, anchor, peer, &history, None, &keys).unwrap();
    let mut session = NativeFirstDeviceSessionV1::locked();
    session.roles.unlock(&model, model.anchor(), Some(&keys)).unwrap();
    let conversation = client_conversation::resolve(&model, model.anchor(), session.roles.identity_history().unwrap(),
        session.roles.local_device().unwrap(), peer, &keys).unwrap();
    (peer, conversation)
}
type Read = Pin<Box<dyn Future<Output = Result<ClientConversationV1, NativeLifecycleErrorV1>>>>;
fn begin(h: &Manual, deadline: Instant) -> (CatalogueRead, Read, ClientConversationV1) {
    let (peer, response) = resolved();
    let (fence, operation) = h.owner().resolve_client_conversation_before(peer, deadline).unwrap();
    (fence, Box::pin(operation), response)
}
fn pending(read: &mut Read) {
    assert!(read.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
}
fn interrupted(read: &mut Read) {
    assert!(matches!(read.as_mut().poll(&mut Context::from_waker(Waker::noop())), Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn selected_resolution_captures_before_poll_and_only_shortens_admission() {
    for loss in 0..4 {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let cap = Instant::now() + Duration::from_secs(5);
        let (fence, mut read, _) = begin(&h, cap);
        assert_eq!(fence.deadline, cap);
        match loss {
            0 => tokio::time::advance(Duration::from_secs(5)).await,
            1 => { h.observer.as_ref().unwrap().observe(NativeLifecycleObservationV1::SessionLocked);
                h.observer.as_ref().unwrap().observe(NativeLifecycleObservationV1::Active); }
            2 => h.status.as_ref().unwrap().send_modify(|s| s.epoch += 1),
            _ => { h.observer = None; }
        }
        interrupted(&mut read);
        assert_eq!(h.owner().requests.capacity(), 1);
        drop(read);
        h.finish(&local).await;
    }
    let local = LocalSet::new();
    let h = Manual::new(&local);
    let now = Instant::now();
    let (fence, read, _) = begin(&h, now + Duration::from_secs(60));
    assert_eq!(fence.deadline, now + OPERATION_TIMEOUT);
    drop(read);
    assert_eq!(h.owner().requests.capacity(), 1);
    h.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn selected_resolution_checks_buffered_reply_epoch_source_idle_and_deadline() {
    for loss in 0..8 {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let cap = Instant::now() + Duration::from_secs(5);
        let (fence, mut read, response) = begin(&h, cap);
        let expected = response.peer_identity();
        pending(&mut read);
        let request = h.take_selected_conversation();
        assert_eq!(request.deadline, cap);
        let Command::ResolveClientConversation(peer) = request.command else { unreachable!() };
        assert_eq!(peer.identity_root(), expected);
        assert!(request.reply.send(Ok(Response::ClientConversation(Box::new(response)))).is_ok());
        match loss {
            0 => (),
            1 => h.status.as_ref().unwrap().send_modify(|s| s.epoch += 1),
            2 => h.status.as_ref().unwrap().send_modify(|s| s.revision -= 1),
            3 => h.status.as_ref().unwrap().send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked),
            4 => h.status.as_ref().unwrap().send_modify(|s| s.idle_deadline = Some(Instant::now())),
            5 => tokio::time::advance(Duration::from_secs(5)).await,
            6 => { h.observer.as_ref().unwrap().observe(NativeLifecycleObservationV1::SessionLocked); },
            _ => { h.status = None; }
        }
        if loss == 0 {
            let value = read.await.unwrap();
            assert_eq!(value.peer_identity(), expected);
            assert!(fence.check_response().is_ok());
            h.status.as_ref().unwrap().send_modify(|s| s.epoch += 1);
            assert!(fence.check_response().is_err());
        } else {
            interrupted(&mut read);
            drop(read);
        }
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn selected_resolution_drop_queue_pressure_and_wrong_family_do_not_replace_work() {
    let local = LocalSet::new();
    let mut h = Manual::new(&local);
    let cap = Instant::now() + Duration::from_secs(5);
    let (_, unpolled, _) = begin(&h, cap);
    drop(unpolled);
    assert_eq!(h.owner().requests.capacity(), 1);
    let (_, mut read, _) = begin(&h, cap);
    pending(&mut read);
    let (_, blocked, _) = begin(&h, cap);
    assert!(matches!(blocked.await, Err(NativeLifecycleErrorV1::Busy)));
    let request = h.take_selected_conversation();
    assert!(request.reply.send(Ok(Response::ClientConversations(Box::new(super::page())))).is_ok());
    interrupted(&mut read);
    drop(read);
    let (_, mut cancelled, _) = begin(&h, cap);
    pending(&mut cancelled);
    drop(cancelled);
    assert!(h.take_selected_conversation().reply.is_closed());
    h.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn selected_resolution_keeps_no_native_owner_alive() {
    for queued in [false, true] {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let (_, mut read, _) = begin(&h, Instant::now() + Duration::from_secs(5));
        if queued { pending(&mut read); }
        let owner = h.owner.take().unwrap();
        local.run_until(owner.shutdown()).await;
        assert!(h.task.is_finished());
        interrupted(&mut read);
        if queued { assert!(h.take_selected_conversation().reply.is_closed()); }
        drop(read);
        h.finish(&local).await;
    }
}
