// Controlled queue/replies with authenticated portable pins; no native custody.
use super::*;
use crate::integration_evidence::{
    ClientConversationV1, ClientMessageDraftRequestV1, ClientMessageDraftV1, client_conversation,
    client_message_draft, initialize_first_device_v1, retain_pinned_contact_history_v2,
    tests::{identity_fixture, repository, signing, storage_keys},
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{ContactInvite, DeviceBoundManifestV1, verify_contact};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_repository::RepositoryContractModel;

struct Fixture {
    model: RepositoryContractModel,
    owner: NativeFirstDeviceSessionV1,
    conversation: ClientConversationV1,
}
impl Fixture {
    fn new() -> Self {
        let peer = identity_fixture(21, 22, 23, 31, [41; 32]);
        let root = peer.manifest.identity_root();
        let material = vec![0x71; 16];
        let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
        statement.extend_from_slice(&root.to_bytes());
        statement.extend_from_slice(&16_u16.to_be_bytes());
        statement.extend_from_slice(&material);
        let invite = ContactInvite::from_signed_parts(
            root,
            material,
            signing(21).sign(&statement).to_bytes(),
        )
        .unwrap();
        let peer = verify_contact(root, root.safety_code(), &invite).unwrap();
        let identity = identity_fixture(21, 22, 23, 31, [41; 32]);
        let history = encode_identity_history_v2(
            &DeviceBoundManifestV1::from_genesis(&identity.manifest).unwrap(),
            &[],
        )
        .unwrap();
        let keys = storage_keys();
        let mut model = repository();
        let anchor = model.anchor();
        initialize_first_device_v1(&mut model, anchor, &keys).unwrap();
        let anchor = model.anchor();
        retain_pinned_contact_history_v2(&mut model, anchor, peer, &history, None, &keys).unwrap();
        let mut owner = NativeFirstDeviceSessionV1::locked();
        owner
            .roles
            .unlock(&model, model.anchor(), Some(&keys))
            .unwrap();
        let conversation = client_conversation::resolve(
            &model,
            model.anchor(),
            owner.roles.identity_history().unwrap(),
            owner.roles.local_device().unwrap(),
            peer,
            &keys,
        )
        .unwrap();
        Self {
            model,
            owner,
            conversation,
        }
    }
    fn request(&self) -> ClientMessageDraftRequestV1 {
        ClientMessageDraftRequestV1::new(&self.conversation, "queued literal \0 é").unwrap()
    }
    fn respond(&self, h: &mut Manual, deadline: Instant) {
        let request = h.receiver.try_recv().unwrap();
        assert_eq!((request.epoch, request.revision), (7, 3));
        assert_eq!(request.deadline, deadline);
        let Command::PrepareClientMessageDraft(query) = request.command else {
            panic!("wrong request")
        };
        let draft = client_message_draft::prepare(
            &self.model,
            self.model.anchor(),
            self.owner.roles.identity_history().unwrap(),
            self.owner.roles.local_device().unwrap(),
            *query,
            &storage_keys(),
        )
        .unwrap();
        assert_eq!(draft.body(), "queued literal \0 é");
        assert!(
            request
                .reply
                .send(Ok(Response::ClientMessageDraft(Box::new(draft))))
                .is_ok()
        );
    }
}
type Read = Pin<Box<dyn Future<Output = Result<ClientMessageDraftV1, NativeLifecycleErrorV1>>>>;
fn begin(h: &Manual, f: &Fixture) -> Read {
    Box::pin(h.owner().prepare_client_message_draft_v1(f.request()))
}
fn pending(r: &mut Read) {
    assert!(
        r.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}
fn interrupted(r: &mut Read) {
    assert!(matches!(
        r.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
    ));
}
fn change(h: &mut Manual, fault: u8) {
    match fault {
        0 => (),
        1 => drop(h.owner.take()),
        2 => drop(h.observer.take()),
        3 => drop(h.status.take()),
        4 => {
            h.observer
                .as_ref()
                .unwrap()
                .observe(NativeLifecycleObservationV1::SessionLocked);
            h.observer
                .as_ref()
                .unwrap()
                .observe(NativeLifecycleObservationV1::Active);
        }
        5 => h.status.as_ref().unwrap().send_modify(|s| s.epoch += 1),
        6 => h.status.as_ref().unwrap().send_modify(|s| s.revision += 1),
        7 => h
            .status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.idle_deadline = Some(Instant::now())),
        8 => h
            .status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked),
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn draft_buffered_success_requires_original_source_epoch_idle_and_owner() {
    let fixture = Fixture::new();
    for fault in 0..9 {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let mut read = begin(&h, &fixture);
        pending(&mut read);
        fixture.respond(&mut h, deadline);
        change(&mut h, fault);
        if fault == 0 {
            let result = read.await.unwrap();
            assert_eq!(result.body(), "queued literal \0 é");
            assert_eq!(
                result.conversation().conversation_id(),
                fixture.conversation.conversation_id()
            );
        } else {
            interrupted(&mut read);
            drop(read);
        }
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn draft_unpolled_and_pending_requests_cannot_adopt_a_later_source() {
    let fixture = Fixture::new();
    for queued in [false, true] {
        for fault in 1..9 {
            let local = LocalSet::new();
            let mut h = Manual::new(&local);
            let mut read = begin(&h, &fixture);
            if queued {
                pending(&mut read);
            }
            change(&mut h, fault);
            if fault == 8 {
                // State alone can precede native acknowledgement. Without an
                // epoch/revision change it may wait, but cannot publish success.
                // Actual lock/relock changes the source revision (fault 4).
                pending(&mut read);
                fixture.respond(&mut h, Instant::now() + OPERATION_TIMEOUT);
            }
            interrupted(&mut read);
            if queued && fault != 8 {
                assert!(h.receiver.try_recv().unwrap().reply.is_closed());
            } else {
                assert!(h.receiver.try_recv().is_err());
            }
            drop(read);
            h.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn draft_original_deadline_survives_delayed_poll_and_activity_renewal() {
    let fixture = Fixture::new();
    for stage in 0..3 {
        let local = LocalSet::new();
        let mut h = Manual::new(&local);
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let mut read = begin(&h, &fixture);
        tokio::time::advance(Duration::from_secs(10)).await;
        if stage > 0 {
            pending(&mut read);
        }
        if stage == 2 {
            fixture.respond(&mut h, deadline);
        }
        h.status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.idle_deadline = Some(deadline + Duration::from_secs(60)));
        tokio::time::advance(deadline - Instant::now()).await;
        interrupted(&mut read);
        if stage == 1 {
            assert!(h.receiver.try_recv().unwrap().reply.is_closed());
        }
        if stage == 0 {
            assert!(h.receiver.try_recv().is_err());
        }
        drop(read);
        h.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn draft_queue_pressure_wrong_family_and_drops_preserve_original_work() {
    let local = LocalSet::new();
    let mut h = Manual::new(&local);
    let f = Fixture::new();
    drop(begin(&h, &f));
    assert!(h.receiver.try_recv().is_err());
    let mut first = begin(&h, &f);
    pending(&mut first);
    assert!(matches!(
        begin(&h, &f).await,
        Err(NativeLifecycleErrorV1::Busy)
    ));
    let request = h.receiver.try_recv().unwrap();
    assert!(
        request
            .reply
            .send(Ok(Response::ClientConversations(Box::new(super::page()))))
            .is_ok()
    );
    interrupted(&mut first);
    drop(first);
    let mut next = begin(&h, &f);
    pending(&mut next);
    drop(next);
    assert!(h.receiver.try_recv().unwrap().reply.is_closed());
    h.finish(&local).await;
}

#[tokio::test(flavor = "current_thread")]
async fn draft_dispatch_preserves_each_locked_native_role_without_implicit_unlock() {
    let f = Fixture::new();
    for mut owner in [Session::first(), Session::recovered()] {
        let first = matches!(owner, Session::First(_));
        let result = owner
            .execute(Command::PrepareClientMessageDraft(Box::new(f.request())))
            .await;
        assert!(if first {
            matches!(result, Err(NativeLifecycleErrorV1::Session(_)))
        } else {
            matches!(result, Err(NativeLifecycleErrorV1::RecoveredSession(_)))
        });
        assert_eq!(matches!(owner, Session::First(_)), first);
        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked);
        owner.assert_cleared();
    }
}
