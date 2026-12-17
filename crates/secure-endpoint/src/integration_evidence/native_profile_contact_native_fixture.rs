//! Actual selected native owner; only authentication/desktop/renderer are controlled.
use super::*;
use crate::integration_evidence::{NativeFirstDeviceSessionV1, NativeLifecycleObservationV1};
use std::future::poll_fn;
use wobbegong_secure_repository::ContactConfirmationRecordV1;
use wobbegong_secure_repository_linux::LinuxEncryptedRepository;

pub(super) struct Live {
    pub core: Box<LinuxCoreSessionV1>,
    pub client: Box<LinuxRequestClientV1>,
    pub intent: CoreUnlockIntentV1,
    pub native: NativeProfileLifecycleV1,
    pub source: NativeLifecycleObserverV1,
    handoff: CoreConversationListHandoffV1,
    _pool: FixturePool,
    _registry: NativeProfileRegistryV1,
}

fn handle_bytes(id: u8) -> [u8; 32] {
    let mut bytes = [0xc7; 32];
    bytes[..14].copy_from_slice(b"contact-native");
    bytes[31] = id;
    bytes
}

pub(super) fn configuration(root: &Path, id: u8) -> NativeRepositoryConfig {
    NativeRepositoryConfig::new(
        root.join(format!("composed-contact-{id}.db")),
        SecretStoreHandle::from_opaque_bytes(handle_bytes(id)).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap()
}

pub(super) async fn released(id: u8) {
    use std::fmt::Write as _;
    let mut name = String::from("org.wobbegong.Repository.h");
    for byte in handle_bytes(id) {
        write!(&mut name, "{byte:02x}").unwrap();
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let connection = zbus::Connection::session().await.unwrap();
        let bus = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
        while bus
            .name_has_owner(name.as_str().try_into().unwrap())
            .await
            .unwrap()
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("native contact owner did not release");
}

pub(super) struct Stored {
    pub generation: u64,
    pub records: Vec<ContactConfirmationRecordV1>,
    pub pins: usize,
    pub bytes: Vec<u8>,
}

pub(super) async fn controls() -> zbus::Proxy<'static> {
    let connection = zbus::Connection::session().await.unwrap();
    zbus::Proxy::new(
        &connection,
        "org.freedesktop.secrets",
        "/org/freedesktop/secrets",
        "org.wobbegong.TestSecretService",
    )
    .await
    .unwrap()
}

pub(super) async fn late_state(proxy: &zbus::Proxy<'_>, generation: u32, wanted: u32) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let state: u32 = proxy.call("LateWriteState", &(generation,)).await.unwrap();
            if state == wanted {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("bounded native contact late-write observation");
}

pub(super) async fn stored(config: &NativeRepositoryConfig, id: u8) -> Stored {
    released(id).await;
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    repository
        .verify_secure_state(repository.anchor())
        .await
        .unwrap();
    let model = repository.contract_model().unwrap();
    let result = Stored {
        generation: model.anchor().generation().get(),
        records: model.contact_confirmations().cloned().collect(),
        pins: model.pinned_contact_histories().count(),
        bytes: wobbegong_secure_repository::encode_snapshot_v1(model)
            .unwrap()
            .as_bytes()
            .to_vec(),
    };
    drop(repository);
    released(id).await;
    result
}

fn select(
    local: &LocalSet,
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
) -> (NativeProfileLifecycleV1, NativeLifecycleObserverV1) {
    let profile = first_profile(core, client);
    queue(
        core,
        client,
        2,
        UntrustedCommandV1::SelectProfile {
            profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &profile).unwrap(),
        },
    );
    accepted(core, client, 2, CommandKindV1::SelectProfile);
    let mut selection = None;
    bounded(|| {
        core.poll_once().unwrap();
        selection = core.take_profile_selection().unwrap();
        selection.is_some()
    });
    let mut selection = selection.unwrap();
    let attachment = selection.take_attachment().unwrap().unwrap();
    let selected = NativeProfileLifecycleV1::prepare(
        local,
        Duration::from_secs(60),
        attachment,
        ProfileSlotV1::One,
    )
    .unwrap();
    selection.complete_selected().unwrap();
    completed(
        core,
        client,
        2,
        CommandKindV1::SelectProfile,
        ViewKindV1::Lifecycle,
    );
    ack(core, client, 2);
    selected
}

async fn unlock(
    core: &mut LinuxCoreSessionV1,
    client: &mut LinuxRequestClientV1,
    native: &NativeProfileLifecycleV1,
) -> (CoreUnlockIntentV1, CoreConversationListHandoffV1) {
    queue(core, client, 3, UntrustedCommandV1::Unlock);
    accepted(core, client, 3, CommandKindV1::Unlock);
    let mut intent = None;
    bounded(|| {
        core.poll_once().unwrap();
        intent = core.take_unlock_intent().unwrap();
        intent.is_some()
    });
    let intent = intent.unwrap();
    let attachment = &native.binding.as_ref().unwrap().attachment;
    native
        .controller
        .as_ref()
        .unwrap()
        .unlock_selected(attachment, RealInstant::now() + RealDuration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(native.state(), FirstDeviceUnlockStateV1::Unlocked);
    // Only authentication/renderer completion is synthetic. The selected native
    // worker above actually reopened and authenticated the SQLCipher repository.
    core.record_owned_unlock_completion(&intent, attachment)
        .unwrap();
    completed(
        core,
        client,
        3,
        CommandKindV1::Unlock,
        ViewKindV1::Lifecycle,
    );
    let scope = core
        .take_completed_unlock_scope(&intent, attachment)
        .unwrap()
        .unwrap();
    ack(core, client, 3);
    (
        intent,
        core.install_conversation_list_handoff(scope).unwrap(),
    )
}

impl Live {
    pub async fn new(local: &LocalSet, config: &NativeRepositoryConfig, id: u8) -> (Self, Stored) {
        let mut first = NativeFirstDeviceSessionV1::locked();
        first.create(config.clone()).await.unwrap();
        first.lock();
        drop(first);
        let before = stored(config, id).await;
        assert!(before.records.is_empty() && before.pins == 0);
        let registry = NativeProfileRegistryV1::new([
            Some((config.clone(), ProfileSlotIntentV1::OpenExisting)),
            None,
            None,
            None,
        ])
        .unwrap();
        let pool = FixturePool(Rc::new(std::cell::RefCell::new(
            StoragePoolV1::new().unwrap(),
        )));
        let (core, gui) = protocols();
        let mut core = LinuxCoreSessionV1::with_unlock_intent_handoff(
            core,
            pool.storage(),
            registry.attach().unwrap(),
        )
        .unwrap();
        let mut client = LinuxRequestClientV1::new(gui, pool.storage()).unwrap();
        let (native, source) = select(local, &mut core, &mut client);
        source.observe(NativeLifecycleObservationV1::Active);
        tokio::task::yield_now().await;
        let (intent, handoff) = unlock(&mut core, &mut client, &native).await;
        (
            Self {
                core: Box::new(core),
                client: Box::new(client),
                intent,
                handoff,
                native,
                source,
                _pool: pool,
                _registry: registry,
            },
            before,
        )
    }

    fn progress(
        &mut self,
        number: u64,
        command: UntrustedCommandV1<'_>,
        kind: CommandKindV1,
    ) -> [u8; 16] {
        queue(&mut self.core, &mut self.client, number, command);
        accepted(&mut self.core, &mut self.client, number, kind);
        completed(
            &mut self.core,
            &mut self.client,
            number,
            kind,
            ViewKindV1::HistoryImport,
        );
        assert_eq!(
            self.client.consume_view(number),
            Ok(ViewControlResultV1::Queued)
        );
        assert!(matches!(
            event(&mut self.core, &mut self.client),
            PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
        ));
        let name = self
            .client
            .with_peer_view(number, |view| match view {
                UntrustedViewV1::HistoryImport { candidate, .. } => *candidate.opaque(),
                _ => panic!("unexpected native contact input view"),
            })
            .unwrap()
            .unwrap();
        ack(&mut self.core, &mut self.client, number);
        name
    }

    pub async fn comparison(
        &mut self,
    ) -> (
        CoreContactComparisonHandoffV1,
        NativeProfileContactComparisonV1,
    ) {
        self.core
            .install_history_candidate_ingress(&self.handoff)
            .unwrap();
        let mut intake = self
            .core
            .install_contact_comparison_handoff(&self.handoff)
            .unwrap();
        let (invite, bytes, bucket) = inputs();
        let name = self.progress(
            4,
            UntrustedCommandV1::BeginHistoryImport {
                total_bytes: bytes.len().try_into().unwrap(),
            },
            CommandKindV1::BeginHistoryImport,
        );
        let same = self.progress(
            5,
            UntrustedCommandV1::AppendHistoryImport {
                candidate: history(&name),
                offset: 0,
                bytes: &bytes,
            },
            CommandKindV1::AppendHistoryImport,
        );
        assert!(same.eq(&name));
        let same = self.progress(
            6,
            UntrustedCommandV1::FinishHistoryImport {
                candidate: history(&name),
            },
            CommandKindV1::FinishHistoryImport,
        );
        assert!(same.eq(&name));
        queue(
            &mut self.core,
            &mut self.client,
            7,
            UntrustedCommandV1::VerifyContact {
                invite: &invite,
                history: history(&name),
            },
        );
        accepted(
            &mut self.core,
            &mut self.client,
            7,
            CommandKindV1::VerifyContact,
        );
        let mut work = None;
        bounded(|| {
            self.core.poll_once().unwrap();
            work = intake.take_request().unwrap();
            work.is_some()
        });
        let mut read = NativeProfileContactReadV1::prepare(
            &self.native,
            &self.intent,
            work.unwrap(),
            InviteDirectionV1::Offer,
            bucket,
        )
        .unwrap();
        let data = poll_fn(|cx| read.poll_native(cx, &self.native, &self.intent))
            .await
            .unwrap();
        (intake, read.finish(data).unwrap())
    }

    pub async fn prompt(
        &mut self,
        intake: &CoreContactComparisonHandoffV1,
        comparison: &mut NativeProfileContactComparisonV1,
    ) -> (
        CoreContactConfirmationHandoffV1,
        NativeProfileContactPromptV1,
    ) {
        let mut confirmation = self
            .core
            .install_contact_confirmation_handoff(intake)
            .unwrap();
        let safety = comparison
            .with_native_comparison(&self.native, &self.intent, |data| {
                data.candidate().safety_code().to_bytes()
            })
            .unwrap();
        comparison
            .record_core_completion(&mut self.core, &self.native, &self.intent)
            .unwrap();
        completed(
            &mut self.core,
            &mut self.client,
            7,
            CommandKindV1::VerifyContact,
            ViewKindV1::ContactComparison,
        );
        assert_eq!(self.client.consume_view(7), Ok(ViewControlResultV1::Queued));
        assert!(matches!(
            event(&mut self.core, &mut self.client),
            PeerRequestEventV1::View(PeerViewEventV1::Available {
                request_number: 7,
                ..
            })
        ));
        let name = self
            .client
            .with_peer_view(7, |view| {
                let UntrustedViewV1::ContactComparison {
                    intent,
                    safety_code,
                } = view
                else {
                    panic!("unexpected native comparison")
                };
                assert!(safety.eq(*safety_code));
                *intent.opaque()
            })
            .unwrap()
            .unwrap();
        queue(
            &mut self.core,
            &mut self.client,
            8,
            UntrustedCommandV1::ConfirmContact {
                intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &name).unwrap(),
            },
        );
        accepted(
            &mut self.core,
            &mut self.client,
            8,
            CommandKindV1::ConfirmContact,
        );
        let mut work = None;
        bounded(|| {
            self.core.poll_once().unwrap();
            work = confirmation.take_request().unwrap();
            work.is_some()
        });
        let ceremony = comparison
            .prepare_confirmation(&self.native, &self.intent, work.unwrap())
            .unwrap();
        let mut owner =
            NativeProfileContactPromptV1::prepare_native(ceremony, &self.native, &self.intent)
                .unwrap();
        owner
            .start_component(&self.native, &self.intent, &desktop(), peer())
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while owner.poll_component(&self.native, &self.intent).unwrap()
                != NativeContactPromptProgressV1::Reaped
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        (confirmation, owner)
    }

    pub async fn close(mut self) {
        self.core.close();
        self.client.close();
        self.native.begin_cleanup();
        self.native
            .wait_for_cleanup(Duration::from_secs(5))
            .await
            .unwrap();
        let detached = self.native.detach().await.unwrap();
        assert_eq!(detached.selection().unwrap(), None);
    }
}

fn inputs() -> (Vec<u8>, Vec<u8>, u64) {
    use crate::integration_evidence::native_contact_prompt::invite_time::ContactTime;
    let mut time = ContactTime::new(RealInstant::now() + RealDuration::from_secs(5)).unwrap();
    let request = time.invitation(InviteDirectionV1::Offer).unwrap();
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let statement = expiring_contact_invite_statement_v1(
        root,
        [0x71; 32],
        request.expiry_bucket().get(),
        InviteDirectionV1::Offer,
    )
    .unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        request.expiry_bucket().get(),
        InviteDirectionV1::Offer,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    let (_, history) = super::super::super::super::inputs();
    (
        encode_canonical_contact_invite_v1(&invite)
            .as_bytes()
            .to_vec(),
        history,
        request.current_bucket().get(),
    )
}
