//! Private native draft-bound commit and interruption campaigns. Never GUI admission.
use super::*;
use crate::integration_evidence::{ClientMessageDraftRequestV1, ClientMessageDraftV1};

const DRAFT_ROUNDTRIP: &str = "native-draft-commit-roundtrip.ready";
const DRAFT_CANCELLATION: &str = "native-draft-commit-cancellation.ready";
impl Peer {
    fn decrypt_draft(
        &mut self,
        commit: &AtomicDmEvidenceCommit,
        fixture: &Fixture,
        id: u8,
        conversation: ConversationId,
    ) {
        assert!(!commit.may_report_local_durable());
        assert_eq!(commit.submissions().len(), 1);
        let submission = &commit.submissions()[0];
        let carrier = checked(decode_canonical_v1(
            submission.ciphertext().as_bytes(),
            CarrierDecodeLimits::default(),
        ));
        let path = checked(decode_canonical_path_hpke_frame_v1(
            carrier.envelope().exact_canonical_ciphertext_bytes(),
            MAX_PATH_HPKE_FRAME_BYTES_V1,
        ));
        let encapsulated = checked(<RouteKem as KemTrait>::EncappedKey::from_bytes(
            &path.encapsulated_key(),
        ));
        let held = self.owner.unlocked.as_mut().unwrap();
        let inner = Zeroizing::new(checked(single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            &held.roles.route,
            &encapsulated,
            &route_info(&self.routes[0]),
            path.ciphertext(),
            &route_aad(submission.durable_operation_id(), &self.routes[0]),
        )));
        let frame = checked(decode_canonical_olm_message_frame_v1(
            &inner,
            MAX_OLM_MESSAGE_FRAME_BYTES_V1,
        ));
        let message = checked(OlmMessage::from_parts(
            frame.message_type(),
            frame.native_bytes(),
        ));
        let manifest = fixture.history.current_manifest().manifest();
        let plaintext = if let Some(session) = self.inbound.as_mut() {
            checked(session.decrypt(&message))
        } else {
            let OlmMessage::PreKey(prekey) = message else {
                panic!("first native owned DM did not establish the fixture peer session");
            };
            let sender = manifest.device(fixture.device).unwrap();
            let inbound = checked(held.roles.olm.create_inbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(sender.credential().keys().olm_curve25519()),
                &prekey,
            ));
            self.inbound = Some(inbound.session);
            inbound.plaintext
        };
        let plaintext = Zeroizing::new(plaintext);
        let event = checked(decode_canonical_dm_text_v1(
            &plaintext,
            DmTextDecodeLimits::default(),
        ))
        .to_event();
        assert_eq!(event.conversation_id, conversation);
        assert_eq!(event.event_id, EventId::from_bytes([id; 32]));
        assert_eq!(event.author_identity, manifest.identity_root());
        assert_eq!(event.author_device, fixture.device);
        assert_eq!(event.author_manifest_generation, manifest.generation());
        assert_eq!(event.body(), BODY);
        let statement = checked(dm_text_authorization_statement(
            event.conversation_id,
            event.event_id,
            event.author_identity,
            event.author_device,
            event.author_manifest_generation,
            event.body(),
        ));
        checked(verify_device_authorization(
            manifest,
            fixture.device,
            &statement,
            event.authorization_signature,
        ));
        let digest: [u8; 32] = Sha256::digest(&plaintext).into();
        assert_eq!(digest, commit.canonical_event_digest());
        assert_eq!(
            checked(crate::integration_evidence::event_replay_claim(&event)),
            fixture.claim(id)
        );
    }
}
impl Owner {
    async fn draft(&mut self, peer: &Peer) -> ClientMessageDraftV1 {
        let contact = verified(&peer.owner);
        match self {
            Self::First(owner) => {
                let context = checked(owner.resolve_client_conversation_v1(contact).await);
                checked(
                    owner
                        .prepare_client_message_draft_v1(checked(ClientMessageDraftRequestV1::new(
                            &context, BODY,
                        )))
                        .await,
                )
            }
            Self::Recovered(owner) => {
                let context = checked(owner.resolve_client_conversation_v1(contact).await);
                checked(
                    owner
                        .prepare_client_message_draft_v1(checked(ClientMessageDraftRequestV1::new(
                            &context, BODY,
                        )))
                        .await,
                )
            }
        }
    }
    async fn send_draft(
        &mut self,
        draft: &ClientMessageDraftV1,
        request: &OwnedDmRequestV1<'_>,
    ) -> Result<AtomicDmEvidenceCommit, ()> {
        match self {
            Self::First(owner) => owner
                .prepare_and_commit_draft_v1(draft, request)
                .await
                .map_err(|_| ()),
            Self::Recovered(owner) => owner
                .prepare_and_commit_draft_v1(draft, request)
                .await
                .map_err(|_| ()),
        }
    }
}
fn request<'a>(
    peer: &'a Peer,
    draft: &'a ClientMessageDraftV1,
    event: u8,
    bootstrap: bool,
) -> OwnedDmRequestV1<'a> {
    checked(OwnedDmRequestV1::new(
        draft.conversation().conversation_id(),
        EventId::from_bytes([event; 32]),
        draft.author_manifest_generation(),
        draft.body(),
        verified(&peer.owner),
        checked(ExpiryBucket::new(800)),
        &peer.routes,
        if bootstrap { &peer.prekeys } else { &[] },
        800,
    ))
}

async fn roundtrip(root: &Path, id: u8, kind: Kind) {
    let mut peer = Box::pin(Peer::new(root, id)).await;
    let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
    let before = fixture.stored(231).await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    let draft = owner.draft(&peer).await;
    let first = checked(
        owner
            .send_draft(&draft, &request(&peer, &draft, 231, true))
            .await,
    );
    peer.decrypt_draft(
        &first,
        &fixture,
        231,
        draft.conversation().conversation_id(),
    );
    owner.lock();
    released(fixture.id).await;
    let stored = fixture.stored(231).await;
    assert_eq!(stored.versions, [1]);
    assert_eq!(
        stored.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    stored.retained.as_ref().unwrap().assert_exact(&first);
    let mut owner = Owner::open(kind, &fixture.config).await;
    let retry = checked(
        owner
            .send_draft(&draft, &request(&peer, &draft, 231, false))
            .await,
    );
    exact_commit(&first, &retry);
    owner.lock();
    released(fixture.id).await;
    unchanged(&stored, &fixture.stored(231).await);
    let mut owner = Owner::open(kind, &fixture.config).await;
    let next = owner.draft(&peer).await;
    let second = checked(
        owner
            .send_draft(&next, &request(&peer, &next, 232, false))
            .await,
    );
    peer.decrypt_draft(
        &second,
        &fixture,
        232,
        next.conversation().conversation_id(),
    );
    owner.lock();
    released(fixture.id).await;
    let after = fixture.stored(232).await;
    assert_eq!(after.versions, [2]);
    assert_eq!(
        after.anchor.generation().get(),
        stored.anchor.generation().get() + 1
    );
    after.retained.as_ref().unwrap().assert_exact(&second);
}
async fn cancellation(root: &Path, id: u8, kind: Kind, point: Point, committed: bool) {
    let mut peer = Box::pin(Peer::new(root, id)).await;
    let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
    let before = fixture.stored(233).await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    let draft = owner.draft(&peer).await;
    Box::pin(cancel_at(
        point,
        owner.send_draft(&draft, &request(&peer, &draft, 233, true)),
    ))
    .await;
    owner.assert_fenced();
    released(fixture.id).await;
    assert!(
        owner
            .send_draft(&draft, &request(&peer, &draft, 233, true))
            .await
            .is_err()
    );
    owner.assert_sticky(&fixture.config).await;
    let interrupted = fixture.stored(233).await;
    if committed {
        assert_eq!(interrupted.versions, [1]);
        assert!(interrupted.retained.is_some());
        assert_eq!(
            interrupted.anchor.generation().get(),
            before.anchor.generation().get() + 1
        );
    } else {
        unchanged(&before, &interrupted);
        assert!(interrupted.retained.is_none());
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    let result = checked(
        fresh
            .send_draft(&draft, &request(&peer, &draft, 233, !committed))
            .await,
    );
    if let Some(retained) = interrupted.retained.as_ref() {
        retained.assert_exact(&result);
    }
    peer.decrypt_draft(
        &result,
        &fixture,
        233,
        draft.conversation().conversation_id(),
    );
    fresh.lock();
    released(fixture.id).await;
    let after = fixture.stored(233).await;
    assert_eq!(after.versions, [1]);
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    after.retained.as_ref().unwrap().assert_exact(&result);
    unchanged(&after, &fixture.stored(233).await);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_draft_commit_roundtrip_restart_and_exact_retry() {
    let root = test_root(DRAFT_ROUNDTRIP).expect("private native campaign required");
    for (kind, id) in [(Kind::First, 180), (Kind::Recovered, 183)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip(&root, id, kind))).await);
    }
    complete(
        &root,
        DRAFT_ROUNDTRIP,
        b"native-draft-commit-roundtrip-v1:2\n",
    );
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires private native custody/recovery opt-ins and isolated storage"]
async fn native_draft_commit_cancellation_cut_matrix() {
    let root = test_root(DRAFT_CANCELLATION).expect("private native campaign required");
    let mut count = 0;
    for (kind, id, point, committed) in [
        (Kind::First, 190, Point::DmBegun, false),
        (Kind::First, 193, Point::DmPrepared, false),
        (Kind::First, 196, Point::DmCommitted, true),
        (Kind::First, 199, Point::DmChecked, true),
        (Kind::Recovered, 202, Point::DmBegun, false),
        (Kind::Recovered, 205, Point::DmPrepared, false),
        (Kind::Recovered, 208, Point::DmCommitted, true),
        (Kind::Recovered, 211, Point::DmChecked, true),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(cancellation(&root, id, kind, point, committed)),
            )
            .await,
        );
        count += 1;
    }
    assert_eq!(count, 8);
    complete(
        &root,
        DRAFT_CANCELLATION,
        b"native-draft-commit-cancellation-v1:8\n",
    );
}
