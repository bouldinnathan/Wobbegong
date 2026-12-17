//! Real encrypted drain with controlled unlock/native guards; no native send grant.
use super::*;
#[path = "core_message_send_backing_tests.rs"]
mod backing_tests;
#[path = "core_message_send_outcome_tests.rs"]
mod outcome_tests;
#[path = "core_message_send_source_tests.rs"]
mod source_tests;
use crate::core_session::profile_tests::unlock_intent_tests::catalogue_requests as catalogue_fixture;
use crate::core_session::{After, CONTROL_NS};
use crate::{CoreMessageSendDataChargeV1, ProtocolQueueResultV1};
use channel::{LinuxPipeDescriptorsV1, TlsPeerMaterialV1};
use rustix::{
    fd::OwnedFd,
    io::{Errno, dup, read, write},
    pipe::{PipeFlags, pipe_with},
};

#[allow(dead_code)]
#[allow(
    clippy::duplicate_mod,
    reason = "Independent test suites reuse fixed public certificate data."
)]
#[path = "../../secure-client-channel/src/tls_fixtures.rs"]
mod fixtures;

struct Prepared {
    drafts: CoreMessageDraftHandoffV1,
    intake: CoreMessageSendHandoffV1,
    draft: Option<CoreMessageDraftWorkV1>,
    resources: Option<CoreMessageDraftResourcesV1>,
    work: CoreMessageSendWorkV1,
    charge: CoreMessageSendDataChargeV1,
    name: [u8; 16],
    failed: [Rc<Cell<bool>>; 4],
}
fn prepare(f: &mut Fixture, lifetime: Option<u64>) -> Prepared {
    let mut drafts = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    let mut intake = f.core.install_message_send_handoff(&drafts).unwrap();
    accepted_draft(f, 5);
    let draft = take_draft(f, &mut drafts);
    let resources = draft.reserve_draft_resources().unwrap();
    let failed = flags();
    let name = stage(f, &resources, &failed).unwrap();
    ready(f);
    consume(f);
    accept(f, 6, &name);
    if let Some(lifetime) = lifetime {
        let state = f.core.state.as_mut().unwrap();
        let index = state.index(6).unwrap();
        state.requests[index].as_mut().unwrap().work_deadline = state.check().unwrap() + lifetime;
    }
    let mut work = take(f, &mut intake);
    let charge = work.reserve_native_data().unwrap();
    acknowledge(&mut f.core, &mut f.client, 5);
    Prepared {
        drafts,
        intake,
        draft: Some(draft),
        resources: Some(resources),
        work,
        charge,
        name,
        failed,
    }
}
impl Prepared {
    fn resources(&self) -> &CoreMessageDraftResourcesV1 {
        self.resources.as_ref().unwrap()
    }
    fn begin(&self, f: &mut Fixture) -> Result<()> {
        f.core
            .begin_message_send_output_retirement(&self.work, self.resources(), &self.charge)
    }
    fn poll(&self, f: &mut Fixture) -> Result<bool> {
        f.core
            .poll_message_send_output_retirement(&self.work, self.resources(), &self.charge)
    }
    fn drain(&self, f: &mut Fixture) {
        let mut invalidated = false;
        let mut drained = false;
        bounded(|| {
            drained |= self.poll(f).unwrap();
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
            invalidated && drained
        });
    }
}

#[test]
fn send_retirement_drains_original_preview_preserves_context_and_allows_checked_disposal() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for attempted in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut p = prepare(&mut f, None);
        let remaining = p.work.remaining().unwrap();
        let (event, time) = p
            .work
            .with_context(p.resources(), &p.charge, |id, now| Ok((*id, now)))
            .unwrap();
        assert!(p.work.check_retired_output().is_err());
        p.begin(&mut f).unwrap();
        assert!(p.work.check_retired_output().is_err());
        assert!(
            !f.core
                .state
                .as_ref()
                .unwrap()
                .draft_reference(ReferenceKindV1::Draft, &p.name)
        );
        assert!(
            !p.resources()
                .is_published_draft(
                    &UntrustedReferenceV1::new(ReferenceKindV1::Draft, &p.name).unwrap()
                )
                .unwrap()
        );
        p.drain(&mut f);
        p.work.check_retired_output().unwrap();
        p.work.check_completed_unlock(&f.intent).unwrap();
        p.work.check_draft_resources(p.resources()).unwrap();
        p.work.check_native_data(&p.charge).unwrap();
        p.work
            .with_context(p.resources(), &p.charge, |id, now| {
                assert_eq!(*id, event);
                assert!(now >= time);
                Ok(())
            })
            .unwrap();
        assert!(p.work.remaining().unwrap() <= remaining);
        assert!(!p.resources().is_core_current().unwrap());
        assert!(p.resources().with_references(|_, _| ()).is_err());
        assert!(p.draft.as_ref().unwrap().with_inputs(|_, _| ()).is_err());
        assert!(f.core.state.as_ref().unwrap().draft_completion.is_none());
        p.failed[3].set(true); // The old projection restriction is gone only after drain.
        p.work.check_retired_output().unwrap();
        queue_send(&mut f, 7, &p.name);
        assert!(matches!(
            next_event(&mut f.core, &mut f.client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Busy,
                ..
            }
        ));
        if attempted {
            p.work
                .begin_dispatch_attempt(p.resources.as_ref().unwrap(), &p.charge)
                .unwrap();
        }
        p.work.refuse_unavailable().unwrap();
        refused(&mut f, 6, attempted);
        assert!(
            f.core
                .state
                .as_ref()
                .unwrap()
                .send_output_retirement
                .is_none()
        );
        queue_send(&mut f, 8, &p.name);
        assert!(matches!(
            next_event(&mut f.core, &mut f.client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Stale,
                ..
            }
        ));
        drop((p.draft, p.resources, p.charge));
        f.core.poll_once().unwrap();
        accepted_draft(&mut f, 9);
        take_draft(&mut f, &mut p.drafts)
            .refuse_unavailable()
            .unwrap();
        refused_draft(&mut f, 9);
        f.core.close();
        drop((p.intake, p.drafts));
        f.finish();
    }
}

#[test]
fn send_retirement_rejects_foreign_core_draft_and_native_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign in 0..3 {
        let (_files, registry) = registry(&[0, 1]);
        let mut a = Fixture::new(&registry, true, 0);
        let mut b = Fixture::new(&registry, true, 1);
        let p = prepare(&mut a, None);
        let q = prepare(&mut b, None);
        let result = match foreign {
            0 => b
                .core
                .begin_message_send_output_retirement(&p.work, p.resources(), &p.charge),
            1 => a
                .core
                .begin_message_send_output_retirement(&p.work, q.resources(), &p.charge),
            _ => a
                .core
                .begin_message_send_output_retirement(&p.work, p.resources(), &q.charge),
        };
        assert!(result.is_err());
        assert!(if foreign == 0 {
            b.core.is_closed()
        } else {
            a.core.is_closed()
        });
        assert!(p.work.check_retired_output().is_err());
        assert!(q.work.check_retired_output().is_err());
        a.core.close();
        b.core.close();
        drop((p, q));
        a.finish();
        b.finish();
    }
}

#[test]
fn send_retirement_refuses_not_started_repeat_prior_attempt_and_another_pending_request() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..5 {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let mut p = prepare(&mut f, None);
        match case {
            0 => {
                assert!(p.poll(&mut f).is_err());
            }
            1 | 2 => {
                p.begin(&mut f).unwrap();
                if case == 2 {
                    p.drain(&mut f);
                }
                assert!(p.begin(&mut f).is_err());
            }
            3 => {
                p.work
                    .begin_dispatch_attempt(p.resources.as_ref().unwrap(), &p.charge)
                    .unwrap();
                assert!(p.begin(&mut f).is_err());
            }
            _ => {
                // A second real admitted page read cannot be silently retired.
                f.accepted(7);
                assert!(p.begin(&mut f).is_err());
            }
        }
        assert!(f.core.is_closed());
        assert!(p.work.check_retired_output().is_err());
        drop(p);
        f.finish();
    }
}

#[test]
fn send_retirement_retains_original_parent_draft_resources_unlock_and_pool_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for complete in [false, true] {
        for loss in 0..6 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            let mut p = prepare(&mut f, None);
            p.begin(&mut f).unwrap();
            if complete {
                p.drain(&mut f);
            }
            match loss {
                0 => f
                    .core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_catalogue_reference(ReferenceKindV1::Conversation, &f.names[0])
                    .unwrap(),
                1 => drop(p.draft.take()),
                2 => drop(p.resources.take()),
                3 => f.intent.cancel(),
                4 => f.pool.close(),
                _ => f.core.close(),
            }
            assert!(p.work.check_current().is_err());
            assert!(p.work.check_retired_output().is_err());
            f.core.close();
            drop(p);
            f.finish();
        }
    }
}

#[test]
fn send_retirement_cannot_renew_original_deadline_before_or_after_drain() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for complete in [false, true] {
        let (_files, registry) = registry(&[0]);
        let mut f = Fixture::new(&registry, true, 0);
        let p = prepare(&mut f, Some(300_000_000));
        p.begin(&mut f).unwrap();
        if complete {
            p.drain(&mut f);
        }
        let remaining = p.work.remaining().unwrap();
        assert!(remaining <= Duration::from_millis(300));
        std::thread::sleep(remaining + Duration::from_millis(5));
        assert!(p.poll(&mut f).is_err());
        assert!(f.core.is_closed());
        assert!(p.work.check_retired_output().is_err());
        drop(p);
        f.finish();
    }
}

#[test]
fn remaining_rejects_original_loss_before_and_after_send_output_drain() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for drained in [false, true] {
        for loss in 0..6 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            let mut p = prepare(&mut f, (loss == 5).then_some(300_000_000));
            if drained {
                p.begin(&mut f).unwrap();
                p.drain(&mut f);
            }
            let original = p.work.remaining().unwrap();
            p.work.check_current().unwrap();
            assert!(p.work.remaining().unwrap() <= original);
            match loss {
                0 => drop(p.draft.take()),
                1 => drop(p.resources.take()),
                2 => f.intent.cancel(),
                3 => f.pool.close(),
                4 => f.core.close(),
                _ => std::thread::sleep(original + Duration::from_millis(5)),
            }
            assert!(p.work.remaining().is_err());
            assert!(p.work.check_current().is_err());
            assert!(p.work.remaining().is_err());
            f.core.close();
            drop(p);
            f.finish();
        }
    }
}

#[test]
fn refusing_during_send_drain_closes_without_converting_to_a_drained_source() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let p = prepare(&mut f, None);
    p.begin(&mut f).unwrap();
    p.work.refuse_unavailable().unwrap();
    assert!(f.core.poll_once().is_err());
    assert!(f.core.is_closed());
    drop((p.draft, p.resources, p.charge, p.intake, p.drafts));
    f.finish();
}

#[test]
fn original_preview_restriction_is_required_until_the_send_drain_finishes() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let p = prepare(&mut f, None);
    p.begin(&mut f).unwrap();
    p.failed[3].set(true);
    assert!(p.poll(&mut f).is_err());
    assert!(f.core.is_closed());
    assert!(p.work.check_retired_output().is_err());
    drop(p);
    f.finish();
}

// Test-only descriptor aliases inject exact filler, then remove it before the
// peer can read. Actual encrypted output remains in its original writer.
struct BlockedLane {
    writer: OwnedFd,
    reader: OwnedFd,
}
impl BlockedLane {
    fn fill(&self) -> usize {
        let mut total = 0;
        loop {
            match write(&self.writer, &[0xa7; 4096]) {
                Ok(n) => total += n,
                Err(Errno::AGAIN) => break,
                _ => panic!("fixture fill failed"),
            }
        }
        assert!(total > 0);
        total
    }
    fn remove(&self, mut bytes: usize) {
        let mut buffer = [0; 4096];
        while bytes != 0 {
            let n = read(&self.reader, &mut buffer[..bytes.min(4096)]).unwrap();
            assert!(n > 0 && buffer[..n].iter().all(|b| *b == 0xa7));
            bytes -= n;
        }
    }
}
fn blocked(registry: &NativeProfileRegistryV1, data: bool) -> (Fixture, BlockedLane) {
    let pipe = || pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    let (ci, go) = pipe();
    let (gi, co) = pipe();
    let (di, gdo) = pipe();
    let (gdi, dout) = pipe();
    let lane = BlockedLane {
        writer: dup(if data { &dout } else { &co }).unwrap(),
        reader: dup(if data { &gdi } else { &gi }).unwrap(),
    };
    let material = |core| {
        let (own, seed, peer) = if core {
            (fixtures::CORE_DER, 34, fixtures::GUI_DER)
        } else {
            (fixtures::GUI_DER, 51, fixtures::CORE_DER)
        };
        TlsPeerMaterialV1::new(
            own,
            &fixtures::public_test_pkcs8(seed),
            fixtures::CA_DER,
            peer,
        )
        .unwrap()
    };
    let mut protocol = LinuxProtocolOwnerV1::core(
        material(true),
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(ci, co, di, dout).unwrap(),
    )
    .unwrap();
    let mut peer = LinuxProtocolOwnerV1::gui(
        material(false),
        ATTACHMENT,
        LinuxPipeDescriptorsV1::new(gi, go, gdi, gdo).unwrap(),
    )
    .unwrap();
    bounded(|| {
        protocol.poll_once().unwrap();
        peer.poll_once().unwrap();
        protocol.is_ready().unwrap() && peer.is_ready().unwrap()
    });
    let mut pool = StoragePoolV1::test_isolated();
    let mut core = LinuxCoreSessionV1::with_unlock_intent_handoff(
        protocol,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    )
    .unwrap();
    let mut client = LinuxRequestClientV1::new(peer, pool.attach().unwrap()).unwrap();
    let selected = select_index(&mut core, &mut client, 0);
    let (intent, mut catalogue) = install(&mut core, &mut client, &selected);
    let messages = Some(core.install_message_page_handoff(&catalogue).unwrap());
    let deadline = catalogue_fixture::accepted(&mut core, &mut client, 4, 1);
    let page = catalogue_fixture::take(&mut core, &mut catalogue)
        .reserve_catalogue_resources()
        .unwrap();
    let names = publish_page(&mut core, &mut client, &page, 4);
    (
        Fixture {
            pool,
            core: Box::new(core),
            client: Box::new(client),
            selected,
            intent,
            catalogue,
            messages,
            page,
            names,
            deadline,
        },
        lane,
    )
}

#[test]
fn send_retirement_waits_for_both_actual_output_lanes_and_preserves_restrictions() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for data in [false, true] {
        for revoke in [false, true] {
            let (_files, registry) = registry(&[0]);
            let (mut f, lane) = blocked(&registry, data);
            let p = prepare(&mut f, None);
            let filler = lane.fill();
            if data {
                let state = f.core.state.as_mut().unwrap();
                let deadline = state.check().unwrap() + CONTROL_NS;
                let output = state
                    .encode(
                        contract::response::UntrustedResponseV1::RequestRejected {
                            request_number: 7,
                            command: CommandKindV1::ExportDiagnostics,
                            refusal: RefusalV1::Busy,
                        },
                        BufferClassV1::Data,
                        deadline,
                        After::None,
                    )
                    .unwrap();
                state
                    .storage
                    .with_bytes(&output.bytes, |bytes| {
                        assert_eq!(
                            state
                                .protocol
                                .queue_retained_response(bytes, deadline)
                                .unwrap(),
                            ProtocolQueueResultV1::Queued
                        );
                        Ok(())
                    })
                    .unwrap();
            }
            p.begin(&mut f).unwrap();
            for _ in 0..16 {
                assert!(!p.poll(&mut f).unwrap());
                assert!(p.work.check_retired_output().is_err());
                assert!(p.resources().is_core_current().unwrap());
            }
            if revoke {
                p.failed[3].set(true);
                assert!(p.poll(&mut f).is_err());
                assert!(f.core.is_closed());
            } else {
                lane.remove(filler);
                bounded(|| p.poll(&mut f).unwrap());
                p.work.check_retired_output().unwrap();
                assert!(!p.resources().is_core_current().unwrap());
            }
            f.core.close();
            drop((p, lane));
            f.finish();
        }
    }
}
