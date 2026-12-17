//! Shared ordinary stages with real core/model work; no child/desktop acceptance.
use super::*;
use crate::integration_evidence::first_device::native_custody::lifecycle::{
    Command, Response,
    client_content::{
        drafts::{self, Draft, Job as DraftJob},
        sends::{self, Job, Scope},
    },
};
use wobbegong_secure_client_contract::response::{
    ApplicationDispositionV1, CompletionV1, DeliveryStateV1, EffectDispositionV1,
};

struct Driver {
    job: Option<Job>,
    draft: Option<DraftJob>,
    pages: [Option<Box<NativeProfileCatalogueV1>>; 8],
    drafts: CoreMessageDraftHandoffV1,
    intake: CoreMessageSendHandoffV1,
    deadline: Instant,
}
impl Driver {
    fn prepare(f: &mut Fixture) -> (Self, CoreMessageSendWorkV1) {
        let (drafts, intake, parent, draft, work, deadline) = prepare(f);
        let mut pages = std::array::from_fn(|_| None);
        pages[0] = Some(Box::new(parent));
        (
            Self {
                job: None,
                draft: Some(DraftJob::Recorded(Box::new(Draft::Catalogue {
                    parent: 0,
                    draft,
                }))),
                pages,
                drafts,
                intake,
                deadline,
            },
            work,
        )
    }
    fn start(&mut self, f: &mut Fixture, work: CoreMessageSendWorkV1) -> bool {
        sends::start(
            &mut self.job,
            &mut self.draft,
            work,
            &mut Scope::component(&self.pages, &f.native, &f.intent, &mut f.core),
        )
        .is_ok()
    }
    fn step(&mut self, f: &mut Fixture) -> bool {
        sends::advance(
            &mut self.job,
            &mut Scope::component(&self.pages, &f.native, &f.intent, &mut f.core),
            &mut Context::from_waker(std::task::Waker::noop()),
        )
        .is_ok()
    }
    fn collect(&mut self, f: &mut Fixture) -> bool {
        sends::collect(
            &mut self.job,
            &mut Scope::component(&self.pages, &f.native, &f.intent, &mut f.core),
        )
        .is_ok()
    }
    fn drain(&mut self, f: &mut Fixture) {
        assert_eq!(self.job.as_ref().unwrap().phase(), 0);
        assert!(self.draft.is_none());
        let mut invalidated = false;
        bounded(|| {
            if self.job.as_ref().unwrap().phase() == 0 {
                assert!(self.step(f));
            }
            if let Some(event) = f.client.with_next_event(|e| e).unwrap() {
                assert!(matches!(
                    event,
                    PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                        terminal: false,
                        ..
                    })
                ));
                assert!(!invalidated);
                invalidated = true;
            }
            f.replies.assert_empty(); // Construction/drain cannot queue a commit.
            self.job.as_ref().unwrap().phase() == 1 && invalidated
        });
    }
    fn commit(&mut self, f: &mut Fixture) -> Rc<crate::integration_evidence::PreparedSend> {
        assert!(self.step(f));
        assert_eq!(self.job.as_ref().unwrap().phase(), 1);
        let request = f.replies.take_stored_send(self.deadline);
        let Command::CommitStoredDraft(shared) = request.command else {
            panic!("wrong fixed command");
        };
        let prepared = f.replies.prepare_stored_send(&shared);
        let outcome = f.replies.commit_stored_send(prepared);
        assert!(!outcome.may_report_local_durable());
        assert!(
            request
                .reply
                .send(Ok(Response::CommittedClientDm(outcome)))
                .is_ok()
        );
        shared
    }
}
fn finish_output(f: &mut Fixture) {
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 6,
            command: CommandKindV1::SendDm,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::Committed,
            refusal: None,
        }
    ));
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::View(PeerViewEventV1::Ready {
            request_number: 6,
            kind: ViewKindV1::Operation
        })
    ));
    assert_eq!(
        f.client.consume_view(6).unwrap(),
        ViewControlResultV1::Queued
    );
    match event(&mut f.core, &mut f.client) {
        PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number: 6,
            kind: ViewKindV1::Operation,
        }) => {}
        PeerRequestEventV1::View(PeerViewEventV1::Unavailable { refusal, .. }) => {
            panic!("ordinary send view unavailable: {refusal:?}")
        }
        _ => panic!("wrong ordinary send transition"),
    }
    let name = f
        .client
        .with_peer_view(6, |v| {
            let UntrustedViewV1::Operation {
                operation,
                application,
                delivery,
            } = v
            else {
                panic!("wrong outcome");
            };
            assert_eq!(*application, ApplicationDispositionV1::Applied);
            assert_eq!(*delivery, DeliveryStateV1::LocalQueued);
            *operation.opaque()
        })
        .unwrap()
        .unwrap();
    ack(&mut f.core, &mut f.client, 6);
    f.client
        .release_resource(&UntrustedReferenceV1::new(ReferenceKindV1::Operation, &name).unwrap())
        .unwrap();
    let mut receipt = false;
    let mut invalidated = false;
    bounded(|| {
        match event(&mut f.core, &mut f.client) {
            PeerRequestEventV1::ResourceReleaseReceipt {
                disposition: ControlDispositionV1::Applied,
                ..
            } => {
                assert!(!receipt);
                receipt = true;
            }
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                terminal: false, ..
            }) => {
                assert!(!invalidated);
                invalidated = true;
            }
            _ => panic!("unexpected output disposal"),
        }
        receipt && invalidated
    });
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_send_drains_commits_records_disposes_and_admits_fresh_draft() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (mut driver, work) = Driver::prepare(&mut f);
    assert!(driver.start(&mut f, work));
    driver.drain(&mut f);
    drop(driver.commit(&mut f));
    assert!(driver.step(&mut f));
    assert_eq!(driver.job.as_ref().unwrap().phase(), 2);
    for _ in 0..2 {
        assert!(driver.collect(&mut f));
        assert!(driver.job.is_some()); // Unacknowledged output cannot free compose.
    }
    finish_output(&mut f);
    bounded(|| {
        f.core.poll_once().unwrap();
        assert!(driver.collect(&mut f));
        driver.job.is_none()
    });
    assert!(driver.draft.is_none());
    assert!(driver.intake.is_current().unwrap());
    assert!(driver.drafts.take_request().unwrap().is_none());
    let names = lookup_names(driver.pages[0].as_mut().unwrap(), &f);
    queue(
        &mut f.core,
        &mut f.client,
        7,
        UntrustedCommandV1::PrepareDraft {
            conversation: names[0].reference(),
            body: "fresh draft",
        },
    );
    accepted(&mut f.core, &mut f.client, 7, CommandKindV1::PrepareDraft);
    let mut next = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        next = driver.drafts.take_request().unwrap();
        next.is_some()
    });
    assert_eq!(
        drafts::catalogue_parent(&driver.pages, next.as_ref().unwrap()),
        Ok(Some(0))
    );
    f.replies.assert_empty();
    f.core.close();
    drop((next, driver));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_send_refuses_missing_draft_or_original_parent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for missing_draft in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (mut driver, work) = Driver::prepare(&mut f);
        if missing_draft {
            driver.draft = None;
        } else {
            driver.pages[0] = None;
        }
        assert!(!driver.start(&mut f, work));
        assert!(driver.job.is_none() && driver.draft.is_none());
        assert!(f.core.is_closed());
        f.replies.assert_empty();
        drop(driver);
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_send_native_loss_stops_drain_queue_and_recorded_output() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for phase in 0..4 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (mut driver, work) = Driver::prepare(&mut f);
        assert!(driver.start(&mut f, work));
        if phase > 0 {
            driver.drain(&mut f);
        }
        if phase == 2 {
            assert!(driver.step(&mut f));
        }
        if phase == 3 {
            drop(driver.commit(&mut f));
            assert!(driver.step(&mut f));
            assert_eq!(driver.job.as_ref().unwrap().phase(), 2);
        }
        f.replies.advance_epoch();
        if phase == 3 {
            // The enclosing ordinary Contents::check uses this same actual-core
            // retained-guard check; a bookkeeping observation grants no authority.
            let owner = &f.native.binding.as_ref().unwrap().attachment;
            assert!(f.core.check_owned_unlock_intent(&f.intent, owner).is_err());
            assert!(!driver.collect(&mut f));
        } else {
            assert!(!driver.step(&mut f));
        }
        assert!(f.core.is_closed());
        assert!(driver.job.is_none());
        drop(driver);
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_send_never_releases_live_worker_backing_for_publication() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (mut driver, work) = Driver::prepare(&mut f);
    assert!(driver.start(&mut f, work));
    driver.drain(&mut f);
    let worker = driver.commit(&mut f);
    let weak = Rc::downgrade(&worker);
    assert!(!driver.step(&mut f));
    assert!(driver.job.is_none() && f.core.is_closed());
    assert!(weak.upgrade().is_some());
    drop(worker);
    assert!(weak.upgrade().is_none());
    drop(driver);
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ordinary_send_cannot_overwrite_an_active_job_with_foreign_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(
        &files,
        &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ],
    );
    let local = LocalSet::new();
    let mut a = Fixture::new(&local, &registry);
    let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
    let (mut first, work) = Driver::prepare(&mut a);
    let (second, foreign) = Driver::prepare(&mut b);
    assert!(first.start(&mut a, work));
    assert!(!first.start(&mut a, foreign));
    assert!(first.job.is_none() && first.draft.is_none());
    assert!(a.core.is_closed());
    assert!(b.core.poll_once().is_err());
    a.replies.assert_empty();
    b.replies.assert_empty();
    drop((first, second));
    a.finish(&local).await;
    b.finish(&local).await;
}
